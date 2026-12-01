#!/usr/bin/env sh
set -eu
# `set -e` ignores a command negated with `!`, so `! grep ...` never fails the script. refute runs the
# check and fails when it succeeds.
refute() {
  if "$@" >/dev/null; then
    printf 'unexpected match: %s\n' "$*" >&2
    exit 1
  fi
}
chart_dir=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
values="$chart_dir/tests/production-values.yaml"
out=$(mktemp)
in_cluster=$(mktemp)
trap 'rm -f "$out" "$in_cluster"' EXIT

helm lint --strict "$chart_dir" -f "$values"
# Production default is execution.mode=externalNative: the control plane runs on k8s, the hardened
# execution tier (worker + root egress-broker) runs on native EC2. Render the opt-in in-cluster
# execution mode (inClusterBroker) separately so the worker + privileged broker DaemonSet posture is
# covered. The production values file pins execution.mode=externalNative.
helm template synapse "$chart_dir" -f "$values" --kube-version 1.29.0 >"$out"
helm template synapse "$chart_dir" -f "$values" --kube-version 1.29.0 \
  --set execution.mode=inClusterBroker \
  --set egressBroker.enabled=true \
  --set egressBroker.grantAuthorityURL=https://grant.internal.example \
  --set egressBroker.grantPublicKey=Zm9vYmFyZm9vYmFyZm9vYmFyZm9vYmFyMzJieXRlcw== \
  `# The broker mounts /run/netns with bidirectional propagation, which the kubelet allows only on a` \
  `# privileged container, so the capability-scoped default renders a DaemonSet the API server rejects.` \
  `# A render guard now refuses that combination; this leg has to ask for the posture it is testing.` \
  --set egressBroker.privileged=true >"$in_cluster"

# The worker's stop timeout must exceed SYNAPSE_WORKER_DRAIN_TIMEOUT plus SYNAPSE_WORKER_CLEANUP_TIMEOUT
# (#1559 section 5). The schema refuses a grace period below the 90s the worker validates against.
grep -q 'terminationGracePeriodSeconds: 90$' "$in_cluster"
refute helm template synapse "$chart_dir" -f "$values" --set worker.terminationGracePeriodSeconds=30

# controlPlaneOnly must BOOT on any node (managed EKS / kind): non-production, sandbox off, in-process,
# no worker, no broker, and it does NOT require the grant authority. This is the portable/offline posture.
cpo=$(mktemp); trap 'rm -f "$out" "$in_cluster" "$cpo"' EXIT
helm template synapse "$chart_dir" -f "$chart_dir/values-dev.yaml" --kube-version 1.29.0 \
  --set execution.mode=controlPlaneOnly >"$cpo"

# Optional worker scrape endpoint: private by default, explicitly scoped
# to the monitoring namespace when enabled; never routed through the ingress.
worker_metrics=$(mktemp)
trap 'rm -f "$out" "$in_cluster" "$cpo" "$worker_metrics"' EXIT
refute grep -Eq 'name: [^ ]*worker-metrics$' "$in_cluster"
helm template synapse "$chart_dir" -f "$values" --kube-version 1.29.0 \
  --set execution.mode=inClusterBroker \
  --set egressBroker.enabled=true \
  --set egressBroker.grantAuthorityURL=https://grant.internal.example \
  --set egressBroker.grantPublicKey=Zm9vYmFyZm9vYmFyZm9vYmFyZm9vYmFyMzJieXRlcw== \
  `# inClusterBroker renders only with a privileged broker; see the guard's reason on the leg above.` \
  --set egressBroker.privileged=true \
  --set worker.metrics.enabled=true \
  --set worker.metrics.port=9091 \
  --set worker.metrics.monitoringNamespace=monitoring >"$worker_metrics"
grep -q 'containerPort: 9091' "$worker_metrics"
grep -q 'value: "0.0.0.0:9091"' "$worker_metrics"
awk '
  /^---$/ {kind=""; policy=0}
  /^kind: Service$/ {kind="svc"}
  /^kind: NetworkPolicy$/ {kind="np"}
  /name: [^ ]*worker-metrics$/ {
    if (kind=="svc") service=1
    if (kind=="np") policy=1
  }
  policy && /app.kubernetes.io\/component: worker/ {selector=1}
  policy && /kubernetes.io\/metadata.name: "monitoring"/ {monitor=1}
  policy && /port: 9091/ {port=1}
  END {exit service && selector && monitor && port ? 0 : 1}
' "$worker_metrics"
refute awk '/^kind: Ingress$/{ingress=1} /^---$/{ingress=0} ingress && /9091|worker-metrics/{found=1} END{exit found ? 0 : 1}' "$worker_metrics"
grep -q 'value: development' "$cpo"
awk '/name: SYNAPSE_SANDBOX_ENABLED/{getline; if ($0 ~ /value: "false"/) ok=1} END{exit ok?0:1}' "$cpo"
refute grep -q 'app.kubernetes.io/component: worker' "$cpo"
refute grep -q 'app.kubernetes.io/component: egress-broker' "$cpo"
refute grep -q 'SYNAPSE_EGRESS_GRANT_AUTHORITY_ADDR' "$cpo"

# The kind smoke overlay must satisfy the schema as shipped (#1805): it once set objectStore.useSSL=false,
# which the schema pins to true, so `make kind-smoke` failed at helm install. The overlay keeps TLS on and
# trusts its throwaway CA through SSL_CERT_DIR; plaintext stays refused in controlPlaneOnly too.
kind_values="$chart_dir/../../kind/values-kind.yaml"
kind_out=$(mktemp); trap 'rm -f "$out" "$in_cluster" "$cpo" "$worker_metrics" "$kind_out"' EXIT
helm template synapse "$chart_dir" -f "$chart_dir/values-dev.yaml" -f "$kind_values" --kube-version 1.29.0 >"$kind_out"
awk '/name: SYNAPSE_BLOB_USE_SSL/{getline; if ($0 ~ /value: "true"/) ok=1} END{exit ok?0:1}' "$kind_out"
awk '/name: SSL_CERT_DIR/{getline; if ($0 ~ /value: \/etc\/synapse\/database-ca$/) ok=1} END{exit ok?0:1}' "$kind_out"
refute helm template synapse "$chart_dir" -f "$chart_dir/values-dev.yaml" -f "$kind_values" --kube-version 1.29.0 \
  --set objectStore.useSSL=false

# Production policy: only digest-qualified images, no privileged containers/capability additions,
# a private metrics listener, and migrations as an ordered Helm hook.
refute grep -E 'image: .+:(latest|[[:alnum:]._-]+)$' "$out"
grep -q 'helm.sh/hook": pre-install,pre-upgrade' "$out"
# The migration hook runs before normal resources, so its service account must be a hook with a
# lower weight. Otherwise the Job is never scheduled: the API server refuses pod creation for a
# service account that does not exist yet.
hook_weight_for_kind() {
  # Print the hook-weight of the pre-install/pre-upgrade hook whose kind is $1.
  awk -v want="$1" '
    /^---$/ { kind=""; hook=0; weight="" ; next }
    /^kind:[[:space:]]*/ { k=$0; sub(/^kind:[[:space:]]*/, "", k); kind=k }
    /"helm\.sh\/hook":[[:space:]]*pre-install,pre-upgrade/ { hook=1 }
    /"helm\.sh\/hook-weight":/ {
      # Split on the quote character so the dash in "hook-weight" cannot leak into the value.
      n=split($0, parts, "\""); if (n >= 4) { weight=parts[4] }
    }
    { if (kind == want && hook == 1 && weight != "") { print weight; exit } }
  ' "$2"
}
sa_weight=$(hook_weight_for_kind ServiceAccount "$out")
job_weight=$(hook_weight_for_kind Job "$out")
if [ -z "$sa_weight" ]; then
  printf '%s\n' 'ServiceAccount must be a pre-install/pre-upgrade hook so the migration Job can be scheduled' >&2
  exit 1
fi
if [ -z "$job_weight" ]; then
  printf '%s\n' 'migration Job must be a pre-install/pre-upgrade hook' >&2
  exit 1
fi
if [ "$sa_weight" -ge "$job_weight" ]; then
  printf '%s\n' "ServiceAccount hook-weight ($sa_weight) must be lower than the migration Job's ($job_weight)" >&2
  exit 1
fi
grep -q 'SYNAPSE_DB_AUTO_MIGRATE' "$out"
grep -q 'value: "false"' "$out"
grep -q 'SYNAPSE_SANDBOX_ENABLED' "$out"
grep -q 'value: "true"' "$out"
# The pod user-namespace posture is explicit on every workload. Regardless of this setting, the
# application performs a live bwrap namespace/mount/seccomp startup probe and fails closed.
if [ "$(grep -c 'hostUsers: true' "$out")" -ne 3 ]; then
  printf '%s\n' 'expected explicit hostUsers posture on API, web, and migration workloads' >&2
  exit 1
fi
# The control plane (externalNative) must never carry a privileged container or SYS_ADMIN.
refute grep -E 'privileged: true|SYS_ADMIN' "$out"
# In inClusterBroker, elevated capabilities appear ONLY on the egress-broker DaemonSet, never on the
# api/web/worker. Assert every SYS_ADMIN/NET_ADMIN line belongs to the broker block.
awk '
  /^---$/ { comp="" }
  /app\.kubernetes\.io\/component:/ { comp=$NF }
  /SYS_ADMIN|NET_ADMIN|privileged: true/ { if (comp != "egress-broker") { print "elevated privilege outside the broker: comp="comp; bad=1 } }
  END { exit bad?1:0 }
' "$in_cluster"
# Metrics use a dedicated API listener and ClusterIP port, never the public ingress. The aggregate
# collectors have fixed low-cardinality labels and the runtime NetworkPolicy keeps this unauthenticated
# endpoint private to explicitly allowed monitoring clients.
grep -q 'name: SYNAPSE_METRICS_ENABLED' "$out"
grep -q 'name: SYNAPSE_METRICS_ADDR' "$out"
grep -q 'name: metrics' "$out"
grep -q 'containerPort: 9090' "$out"
grep -q 'kubernetes.io/metadata.name: "monitoring"' "$out"
refute awk '/^kind: Ingress$/{ingress=1} /^---$/{ingress=0} ingress && /9090|metrics/{found=1} END{exit found ? 0 : 1}' "$out"
grep -Fq 'nginx.ingress.kubernetes.io/ssl-redirect: "false"' "$out"
grep -q 'kind: NetworkPolicy' "$out"
# Grant issuance has a separate machine-only API listener. AWS Load Balancer Controller owns
# an internal TLS-terminating NLB with a dedicated frontend security group. Its dedicated
# subnet CIDRs are the only NetworkPolicy sources, and the browser Ingress never publishes it.
grep -q 'name: SYNAPSE_EGRESS_GRANT_AUTHORITY_ADDR' "$out"
# The halt writer is an API-only narrow database identity; workers receive only the normal runtime DSN.
grep -q 'name: SYNAPSE_DB_HALT_WRITER_DSN' "$out"
if awk '/app\.kubernetes\.io\/component: worker/{worker=1} /^---$/{worker=0} worker && /SYNAPSE_DB_HALT_WRITER_DSN/{found=1} END{exit found ? 0 : 1}' "$in_cluster"; then
  printf '%s\n' 'worker must not receive SYNAPSE_DB_HALT_WRITER_DSN' >&2
  exit 1
fi
# Fleet ingestion, bounded correlation, and signed live response use only configuration values
# and existing-Secret references. The command signing key is an API-only read-only volume.
for name in SYNAPSE_FLEET_ENABLED SYNAPSE_FLEET_ASSETS_ENABLED SYNAPSE_FLEET_HOST_INGEST_ENABLED SYNAPSE_FLEET_TELEMETRY_INGEST_ENABLED SYNAPSE_FLEET_DETECTION_INGEST_ENABLED SYNAPSE_FLEET_KEY_REGISTRATION_ENABLED SYNAPSE_FLEET_STALE_AFTER SYNAPSE_FLEET_CORRELATION_ENABLED SYNAPSE_FLEET_CORRELATION_WINDOW SYNAPSE_FLEET_CORRELATION_ALLOWED_LATENESS SYNAPSE_FLEET_CORRELATION_MAX_PER_INCIDENT SYNAPSE_RESPONSE_EXECUTION_ENABLED SYNAPSE_RESPONSE_COMMAND_SIGNING_KEY_FILE SYNAPSE_RESPONSE_COMMAND_TTL SYNAPSE_RESPONSE_EXECUTION_POLL_INTERVAL; do
  grep -q "name: $name" "$out"
done
grep -q 'mountPath: /etc/synapse/response-command-signing' "$out"
grep -q 'readOnly: true' "$out"
grep -q 'secretName: synapse-response-command-signing' "$out"
refute awk '/^kind: (Secret|SealedSecret|ExternalSecret)$/{bad=1} END{exit bad?0:1}' "$out"
grep -q 'name: SYNAPSE_EGRESS_GRANT_ISSUER_TOKEN' "$out"
grep -q 'name: SYNAPSE_EGRESS_GRANT_SIGNING_SEED' "$out"
grep -q 'name: grant-authority' "$out"
grep -q 'containerPort: 8082' "$out"
grep -qE 'name: .+-egress-grant-authority' "$out"
grep -q 'type: LoadBalancer' "$out"
grep -q 'service.beta.kubernetes.io/aws-load-balancer-type: external' "$out"
grep -q 'service.beta.kubernetes.io/aws-load-balancer-scheme: internal' "$out"
grep -q 'service.beta.kubernetes.io/aws-load-balancer-security-groups: sg-0123456789abcdef0' "$out"
grep -q 'service.beta.kubernetes.io/aws-load-balancer-manage-backend-security-group-rules: "true"' "$out"
grep -q 'service.beta.kubernetes.io/aws-load-balancer-subnets:' "$out"
grep -q 'service.beta.kubernetes.io/aws-load-balancer-private-ipv4-addresses:' "$out"
grep -q 'service.beta.kubernetes.io/aws-load-balancer-ssl-cert:' "$out"
grep -q 'cidr: "10.64.255.0/28"' "$out"
grep -q 'cidr: "10.64.255.16/28"' "$out"
grep -q 'cidr: "10.64.255.32/28"' "$out"
refute grep -q 'loadBalancerSourceRanges:' "$out"
refute awk '/^kind: Ingress$/{ingress=1} /^---$/{ingress=0} ingress && /8082|grant-authority|egress-grant/{found=1} END{exit found ? 0 : 1}' "$out"
if helm template synapse "$chart_dir" -f "$values" --set api.grantAuthority.networkPolicySourceCIDRs=null >/dev/null 2>&1; then
  printf '%s\n' 'expected an egress grant authority without dedicated NLB subnet sources to be refused' >&2
  exit 1
fi
if helm template synapse "$chart_dir" -f "$values" --set-string 'api.grantAuthority.annotations.service\.beta\.kubernetes\.io/aws-load-balancer-scheme=internet-facing' >/dev/null 2>&1; then
  printf '%s\n' 'expected a public egress grant authority load balancer to be refused' >&2
  exit 1
fi
if helm template synapse "$chart_dir" -f "$values" --set 'api.grantAuthority.annotations.service\.beta\.kubernetes\.io/aws-load-balancer-security-groups=null' >/dev/null 2>&1; then
  printf '%s\n' 'expected an authority without a dedicated frontend security group to be refused' >&2
  exit 1
fi
if helm template synapse "$chart_dir" -f "$values" --set 'api.grantAuthority.annotations.service\.beta\.kubernetes\.io/aws-load-balancer-subnets=null' >/dev/null 2>&1; then
  printf '%s\n' 'expected an authority without dedicated NLB subnets to be refused' >&2
  exit 1
fi
if helm template synapse "$chart_dir" -f "$values" --set 'api.grantAuthority.annotations.service\.beta\.kubernetes\.io/aws-load-balancer-ssl-cert=null' >/dev/null 2>&1; then
  printf '%s\n' 'expected an egress grant authority without private TLS to be refused' >&2
  exit 1
fi
# Immutable image and explicitly scoped egress: no writable root filesystem, no shell in any
# probe, and every runtime egress rule carries a destination rather than only a port.
refute grep -q 'readOnlyRootFilesystem: false' "$out"
refute grep -qE '"/bin/sh"|/bin/sh -c' "$out"
grep -q 'ipBlock' "$out"
# Both long-lived workloads and the migration hook receive the operator-supplied database trust
# anchor read-only. DSNs use sslmode=verify-full and point sslrootcert at this mounted path.
if [ "$(grep -c 'mountPath: /tmp' "$out")" -ne 2 ]; then
  printf '%s\n' 'expected an explicit writable /tmp emptyDir on API and web workloads' >&2
  exit 1
fi
if [ "$(grep -c 'mountPath: /etc/synapse/database-ca' "$out")" -ne 2 ]; then
  printf '%s\n' 'expected the database CA bundle on API and migration workloads' >&2
  exit 1
fi
if [ "$(grep -c 'secretName: synapse-database-ca' "$out")" -ne 2 ]; then
  printf '%s\n' 'expected all database CA volumes to reference the configured external Secret' >&2
  exit 1
fi
if helm template synapse "$chart_dir" -f "$values" --set networkPolicy.runtimeEgress.database=null >/dev/null 2>&1; then
  printf '%s\n' 'expected unrestricted runtime egress to be refused' >&2
  exit 1
fi
grep -q 'kind: PodDisruptionBudget' "$out"
# Every spread rule must select its own workload component; a null/empty selector matches no pods on
# current Kubernetes and silently defeats the intended HA topology.
for component in api web; do
  grep -q "app.kubernetes.io/component: $component" "$out"
done
refute grep -q 'labelSelector: {}' "$out"
grep -q 'kind: Ingress' "$out"
# The production render must not contain an in-cluster execution worker. API scheduling remains
# independent, while the optional development worker preserves its own selector and hardening.
refute grep -q 'app.kubernetes.io/component: worker' "$out"
grep -q 'synapse.example/runtime: control-plane' "$out"
refute grep -q 'synapse.example/runtime: execution' "$out"
grep -q 'app.kubernetes.io/component: worker' "$in_cluster"
# The worker and broker co-schedule onto execution-capable nodes via the broker's node selector.
grep -q 'synapse.dev/execution-node' "$in_cluster"
# The startupProbe tests the launch gate's ready file instead of running the conformance suite a second
# time; the worker gets the same path to write (#1559 section 5).
worker_probe=$(awk '
  /^---$/ { worker=0; next }
  /app\.kubernetes\.io\/component: worker/ { worker=1 }
  worker && /startupProbe:/ { probe=1 }
  worker && probe { print; if (/timeoutSeconds:/) probe=0 }
' "$in_cluster")
case "$worker_probe" in
  *'exec: {command: ["/usr/bin/test", "-f", "/var/lib/synapse/launch-gate.ready"]}'*) ;;
  *) printf 'worker startupProbe must test the launch ready file:\n%s\n' "$worker_probe" >&2; exit 1 ;;
esac
case "$worker_probe" in
  *synapse-sandbox-check*) printf '%s\n' 'worker startupProbe must not run the conformance suite again' >&2; exit 1 ;;
esac
for setting in 'initialDelaySeconds: 5' 'periodSeconds: 10' 'failureThreshold: 120' 'timeoutSeconds: 5'; do
  case "$worker_probe" in
    *"$setting"*) ;;
    *) printf 'worker startupProbe is missing %s\n' "$setting" >&2; exit 1 ;;
  esac
done
grep -A1 -F 'name: SYNAPSE_WORKER_LAUNCH_READY_FILE' "$in_cluster" | grep -qF 'value: "/var/lib/synapse/launch-gate.ready"'
grep -q 'mountPath: /var/lib/synapse}' "$in_cluster"
# A probe budget below the database wait, one database attempt and the gate is refused, and so is a
# ready file off the synapse-data emptyDir.
in_cluster_args='--set execution.mode=inClusterBroker --set egressBroker.enabled=true --set egressBroker.grantAuthorityURL=https://grant.internal.example --set egressBroker.grantPublicKey=Zm9vYmFyZm9vYmFyZm9vYmFyZm9vYmFyMzJieXRlcw== --set egressBroker.privileged=true'
# shellcheck disable=SC2086
helm template synapse "$chart_dir" -f "$values" $in_cluster_args --set worker.startupProbe.failureThreshold=101 >/dev/null 2>&1 &&
  { printf '%s\n' 'a startupProbe budget below 1020s must be refused' >&2; exit 1; }
# shellcheck disable=SC2086
helm template synapse "$chart_dir" -f "$values" $in_cluster_args --set worker.startupProbe.failureThreshold=102 >/dev/null
# shellcheck disable=SC2086
helm template synapse "$chart_dir" -f "$values" $in_cluster_args --set worker.startupProbe.launchReadyFile=/etc/ready >/dev/null 2>&1 &&
  { printf '%s\n' 'a launch ready file off the synapse-data volume must be refused' >&2; exit 1; }
# The privileged per-run egress broker renders as a DaemonSet with hostPID and reaches the worker over a
# node-local socket; the worker carries the broker socket + grant-authority env.
grep -q 'app.kubernetes.io/component: egress-broker' "$in_cluster"
grep -q 'kind: DaemonSet' "$in_cluster"
grep -q 'hostPID: true' "$in_cluster"
grep -q 'SYNAPSE_EGRESS_BROKER_SOCKET' "$in_cluster"
grep -q 'SYNAPSE_EGRESS_GRANT_AUTHORITY_URL' "$in_cluster"
# The control-plane (externalNative) render never contains the execution tier.
refute grep -q 'app.kubernetes.io/component: worker' "$out"
refute grep -q 'app.kubernetes.io/component: egress-broker' "$out"
worker_strategy=$(awk '
  /^---$/ { worker=0; next }
  /app\.kubernetes\.io\/component: worker/ { worker=1 }
  worker && /maxSurge:|maxUnavailable:/ { print }
' "$in_cluster")
case "$worker_strategy" in
  *"maxSurge: 0"*) ;;
  *) printf '%s\n' 'the optional in-cluster worker must roll out with maxSurge: 0' >&2; exit 1 ;;
esac
case "$worker_strategy" in
  *"maxUnavailable: 1"*) ;;
  *) printf '%s\n' 'the optional in-cluster worker must allow one unavailable replica' >&2; exit 1 ;;
esac

if helm lint "$chart_dir" -f "$chart_dir/tests/invalid-tag-values.yaml" >/dev/null 2>&1; then
  printf '%s\n' 'expected tag-only image values to fail schema validation' >&2
  exit 1
fi

# /var/lib/synapse holds the Code view's captured source, project uploads and engagement sources. On a
# per-pod emptyDir a second replica cannot read what the first one captured, which the console reported
# as "source artifact is missing from this server's storage". The production posture therefore binds a
# shared claim, and the render refuses the combination that cannot work.
grep -q 'kind: PersistentVolumeClaim' "$out"
grep -q 'claimName: synapse-synapse-data' "$out"
awk '
  /^---$/ { pvc=0; next }
  /^kind: PersistentVolumeClaim$/ { pvc=1 }
  pvc && /- ReadWriteMany/ { ok=1 }
  END { exit ok ? 0 : 1 }
' "$out" || {
  printf '%s\n' 'the production data claim must be ReadWriteMany so every API replica reads the same captures' >&2
  exit 1
}

if helm template synapse "$chart_dir" -f "$chart_dir/values-dev.yaml" --kube-version 1.29.0 \
  --set api.persistence.acknowledgeEphemeral=false >/dev/null 2>&1; then
  printf '%s\n' 'expected multi-replica pod-local /var/lib/synapse to fail the render' >&2
  exit 1
fi

if helm template synapse "$chart_dir" -f "$chart_dir/tests/production-values.yaml" --kube-version 1.29.0 \
  --set 'api.persistence.accessModes[0]=ReadWriteOnce' >/dev/null 2>&1; then
  printf '%s\n' 'expected a ReadWriteOnce data claim with several API replicas to fail the render' >&2
  exit 1
fi

# The documented escape hatch still renders, and it renders the emptyDir it describes.
ephemeral=$(mktemp)
trap 'rm -f "$out" "$in_cluster" "$cpo" "$worker_metrics" "$ephemeral"' EXIT
helm template synapse "$chart_dir" -f "$chart_dir/values-dev.yaml" --kube-version 1.29.0 >"$ephemeral"
refute grep -q 'kind: PersistentVolumeClaim' "$ephemeral"
awk '
  /- name: synapse-data/ { data=1; next }
  data && /emptyDir:/ { ok=1 }
  data && /^ *- name:/ { data=0 }
  END { exit ok ? 0 : 1 }
' "$ephemeral" || {
  printf '%s\n' 'api.persistence.acknowledgeEphemeral must still render the per-pod emptyDir' >&2
  exit 1
}

# Worker roles (#1559). The control role runs no tool, so its pod carries no broker socket, no grant
# token and no sandbox conformance run, and it schedules on worker.nodeSelector; the default role keeps
# all three. Its startupProbe tests the ready file the worker writes once composed (#1559 section 6).
control_worker=$(mktemp)
trap 'rm -f "$out" "$in_cluster" "$cpo" "$worker_metrics" "$ephemeral" "$control_worker"' EXIT
helm template synapse "$chart_dir" -f "$values" --kube-version 1.29.0 \
  --set execution.mode=inClusterBroker \
  --set egressBroker.enabled=true \
  --set egressBroker.grantAuthorityURL=https://grant.internal.example \
  --set egressBroker.grantPublicKey=Zm9vYmFyZm9vYmFyZm9vYmFyZm9vYmFyMzJieXRlcw== \
  --set egressBroker.privileged=true \
  --set worker.profile=control \
  --set worker.nodeSelector.tier=control \
  --set 'worker.nodeSelector.topology\.kubernetes\.io/region=us-east-1' \
  --show-only templates/worker.yaml >"$control_worker"
grep -q 'value: "control"' "$control_worker"
grep -q 'tier: control' "$control_worker"
refute grep -q 'synapse-sandbox-check' "$control_worker"
grep -qF 'exec: {command: ["/usr/bin/test", "-f", "/var/lib/synapse/launch-gate.ready"]}' "$control_worker"
grep -A1 -F 'name: SYNAPSE_WORKER_LAUNCH_READY_FILE' "$control_worker" | grep -qF 'value: "/var/lib/synapse/launch-gate.ready"'
refute grep -q 'egress-broker-socket' "$control_worker"
refute grep -q 'SYNAPSE_EGRESS_GRANT_AUTHORITY_TOKEN' "$control_worker"
grep -q 'egress-broker-socket' "$in_cluster"
grep -q 'SYNAPSE_EGRESS_GRANT_AUTHORITY_TOKEN' "$in_cluster"
helm template synapse "$chart_dir" -f "$values" --kube-version 1.29.0 \
  --set execution.mode=inClusterBroker \
  --set egressBroker.enabled=true \
  --set egressBroker.grantAuthorityURL=https://grant.internal.example \
  --set egressBroker.grantPublicKey=Zm9vYmFyZm9vYmFyZm9vYmFyZm9vYmFyMzJieXRlcw== \
  --set egressBroker.privileged=true \
  --set worker.profile=integrations \
  --set 'worker.nodeSelector.topology\.kubernetes\.io/region=us-east-1' \
  --show-only templates/worker.yaml >"$control_worker"
refute grep -q 'SYNAPSE_EGRESS_GRANT_AUTHORITY_TOKEN' "$control_worker"
refute grep -q 'egress-broker-socket' "$control_worker"
if helm template synapse "$chart_dir" -f "$values" --kube-version 1.29.0 --set worker.profile=bogus >/dev/null 2>&1; then
  printf '%s\n' 'worker.profile must be validated by values.schema.json' >&2
  exit 1
fi

# ---------------------------------------------------------------------------------------------------
# Control image, migration credential and role split (#1559 section 6, AC03, AC18).
# ---------------------------------------------------------------------------------------------------
# objects_matching prints "kind:component" for every rendered object whose text matches the ERE $1.
objects_matching() {
  awk -v pat="$1" '
    function flush() { if (hit) print kind ":" comp; kind = ""; comp = ""; hit = 0 }
    /^---$/ { flush(); next }
    /^kind:/ { kind = $2 }
    /^    app\.kubernetes\.io\/component:/ && comp == "" { comp = $2 }
    $0 ~ pat { hit = 1 }
    END { flush() }
  ' "$2" | sort -u
}
expect_objects() {
  # expect_objects <description> <ERE> <file> <expected kind:component lines, sorted>
  got=$(objects_matching "$2" "$3")
  if [ "$got" != "$4" ]; then
    printf '%s\nwant:\n%s\ngot:\n%s\n' "$1" "$4" "$got" >&2
    exit 1
  fi
}

# The final topology: tests/production-values.yaml as the site, values-production.yaml as the
# topology overlay, and tests/control-topology-values.yaml for the control image digest.
final=$(mktemp)
trap 'rm -f "$out" "$in_cluster" "$cpo" "$worker_metrics" "$ephemeral" "$control_worker" "$final"' EXIT
helm lint --strict "$chart_dir" -f "$values" -f "$chart_dir/values-production.yaml" \
  -f "$chart_dir/tests/control-topology-values.yaml" >/dev/null
helm template synapse "$chart_dir" -f "$values" -f "$chart_dir/values-production.yaml" \
  -f "$chart_dir/tests/control-topology-values.yaml" --kube-version 1.29.0 >"$final"

# Only the migration Job references the DDL credential, in every posture the chart renders.
for render in "$out" "$in_cluster" "$cpo" "$final"; do
  expect_objects 'only the migration Job may reference the owner DSN' \
    'synapse-db-migration|SYNAPSE_DB_MIGRATION_DSN' "$render" 'Job:migrate'
done
# The Job receives the runtime DSN for grants and nothing else it does not use.
migrate_job=$(awk '/^# Source: synapse\/templates\/migration.yaml$/{on=1} on && /^---$/{on=0} on' "$final")
for secret in SYNAPSE_API_TOKEN SYNAPSE_VAULT_MASTER_KEY SYNAPSE_EVIDENCE_SIGNING_SEED SYNAPSE_BLOB_ACCESS_KEY SYNAPSE_BLOB_SECRET_KEY SYNAPSE_MEASURE_CURSOR_SECRET SYNAPSE_FLEET_SIGNER_KEY SYNAPSE_OIDC_CLIENT_SECRET; do
  case "$migrate_job" in
    *"name: $secret"*) printf 'the migration Job must not receive %s\n' "$secret" >&2; exit 1 ;;
  esac
done
case "$migrate_job" in
  *'name: SYNAPSE_DB_DSN'*) ;;
  *) printf '%s\n' 'the migration Job needs the runtime DSN to grant the runtime role' >&2; exit 1 ;;
esac
# The Job also grants the halt writer and checks the three roles apart.
case "$migrate_job" in
  *'name: SYNAPSE_DB_HALT_WRITER_DSN'*) ;;
  *) printf '%s\n' 'the migration Job must grant the halt writer' >&2; exit 1 ;;
esac
# The API opens the halt-writer pool in every posture and the kill switch writes through it whether or
# not live response is on, so the Job must grant that role in every render where the API has the DSN.
# The response execution switch itself still reaches the Job only with live response.
noexec=$(mktemp)
trap 'rm -f "$out" "$in_cluster" "$cpo" "$worker_metrics" "$ephemeral" "$control_worker" "$final" "$noexec"' EXIT
helm template synapse "$chart_dir" -f "$values" --kube-version 1.29.0 \
  --set responseExecution.enabled=false >"$noexec"
for render in "$out" "$cpo" "$final" "$noexec"; do
  expect_objects 'the API and the migration Job both carry the halt-writer DSN' \
    'name: SYNAPSE_DB_HALT_WRITER_DSN' "$render" "$(printf 'Deployment:api\nJob:migrate')"
done
for render in "$cpo" "$noexec"; do
  case "$(awk '/^# Source: synapse\/templates\/migration.yaml$/{on=1} on && /^---$/{on=0} on' "$render")" in
    *'name: SYNAPSE_RESPONSE_EXECUTION_ENABLED'*)
      printf '%s\n' 'the migration Job must not enable response execution without live response' >&2; exit 1 ;;
  esac
done
# chart-wide extraEnv reaches the runtime workloads, never the Job.
extra=$(helm template synapse "$chart_dir" -f "$values" --kube-version 1.29.0 \
  --set 'extraEnv[0].name=SYNAPSE_RUNTIME_ONLY' --set 'extraEnv[0].value=x' \
  --set 'migration.extraEnv[0].name=SYNAPSE_MIGRATE_ONLY' --set 'migration.extraEnv[0].value=y')
printf '%s\n' "$extra" >"$control_worker"
expect_objects 'extraEnv belongs to the runtime workloads' 'SYNAPSE_RUNTIME_ONLY' "$control_worker" 'Deployment:api'
expect_objects 'migration.extraEnv belongs to the Job' 'SYNAPSE_MIGRATE_ONLY' "$control_worker" 'Job:migrate'

# Control workloads run from the control image; nothing in the final topology runs the all-in-one image.
expect_objects 'the API, the control worker and the Job run the control image' \
  'image: "registry\.example\.invalid/synapse-control@sha256:' "$final" "$(printf 'Deployment:api\nDeployment:worker\nJob:migrate')"
expect_objects 'no control workload runs the all-in-one image' \
  'image: "registry\.example\.invalid/synapse@sha256:' "$final" ''
# Compatibility: without controlImage.digest every workload keeps `image`, and an in-cluster execution
# worker always runs the all-in-one image because it needs the sandbox helpers and scanners.
expect_objects 'an install without controlImage keeps image' \
  'image: "registry\.example\.invalid/synapse@sha256:' "$out" "$(printf 'Deployment:api\nJob:migrate')"
refute grep -q 'synapse-control' "$out"
# shellcheck disable=SC2086
helm template synapse "$chart_dir" -f "$values" -f "$chart_dir/tests/control-topology-values.yaml" \
  --kube-version 1.29.0 $in_cluster_args >"$control_worker"
expect_objects 'the execution worker runs the all-in-one image' \
  'image: "registry\.example\.invalid/synapse@sha256:' "$control_worker" "$(printf 'DaemonSet:egress-broker\nDeployment:worker')"

# The control worker: profile control, owner control, its own budget, readiness and disruption budget,
# placed with the API, and no execution-only mount, socket, token or host path.
worker_doc=$(awk '/^# Source: synapse\/templates\/worker.yaml$/{on=1} on && /^---$/{on=0} on' "$final")
for want in 'name: SYNAPSE_WORKER_PROFILE' 'value: "control"' 'name: SYNAPSE_SINGLETON_OWNER' \
  'name: SYNAPSE_DB_MAX_CONNS' 'value: "10"' 'replicas: 2' 'synapse.example/runtime: control-plane' \
  'exec: {command: ["/usr/bin/test", "-f", "/var/lib/synapse/launch-gate.ready"]}'; do
  case "$worker_doc" in
    *"$want"*) ;;
    *) printf 'control worker is missing %s\n' "$want" >&2; exit 1 ;;
  esac
done
grep -A1 -F 'name: SYNAPSE_WORKER_PROFILE' "$final" | grep -qF 'value: "control"'
for forbidden in egress-broker-socket hostPath SYNAPSE_EGRESS_BROKER_SOCKET SYNAPSE_EGRESS_GRANT_AUTHORITY_TOKEN \
  SYNAPSE_EGRESS_GRANT_AUTHORITY_URL synapse-sandbox-check SYNAPSE_DB_HALT_WRITER_DSN 'synapse.example/runtime: execution'; do
  case "$worker_doc" in
    *"$forbidden"*) printf 'control worker must not carry %s\n' "$forbidden" >&2; exit 1 ;;
  esac
done
refute grep -q 'app.kubernetes.io/component: egress-broker' "$final"
grep -q 'name: synapse-synapse-worker$' "$final"
awk '/^kind: PodDisruptionBudget$/{pdb=1} /^---$/{pdb=0} pdb && /name: synapse-synapse-worker$/{ok=1} END{exit ok?0:1}' "$final"
api_doc=$(awk '/^# Source: synapse\/templates\/api.yaml$/{on=1} on && /^---$/{on=0} on' "$final")
for want in 'name: SYNAPSE_SINGLETON_OWNER' 'name: SYNAPSE_LEADER_ENABLED' 'name: SYNAPSE_DB_MAX_CONNS' 'value: "20"' \
  'value: dispatch-only'; do
  case "$api_doc" in
    *"$want"*) ;;
    *) printf 'API is missing %s\n' "$want" >&2; exit 1 ;;
  esac
done
# legacy is the binary default and is not rendered, so an owner set through extraEnv is not overridden.
refute grep -q 'SYNAPSE_SINGLETON_OWNER' "$out"
refute grep -q 'SYNAPSE_DB_MAX_CONNS' "$out"

# The migration Job's egress is DNS and PostgreSQL only, and the runtime egress policy excludes it.
migrate_policy=$(awk '/name: synapse-synapse-migrate-egress$/{on=1} on && /^---$/{on=0} on' "$final")
case "$migrate_policy" in
  *'port: 5432'*) ;;
  *) printf '%s\n' 'the migration Job egress policy must admit PostgreSQL' >&2; exit 1 ;;
esac
case "$migrate_policy" in
  *'port: 443'*) printf '%s\n' 'the migration Job must not reach the object store or OIDC' >&2; exit 1 ;;
esac
grep -qF '{key: app.kubernetes.io/component, operator: NotIn, values: [migrate]}' "$final"
grep -qF '{key: app.kubernetes.io/component, operator: In, values: [api, web]}' "$final"

# Role guards fail the render instead of shipping a pod that refuses to start.
must_fail() {
  if helm template synapse "$chart_dir" "$@" --kube-version 1.29.0 >/dev/null 2>&1; then
    printf 'expected the render to fail: %s\n' "$*" >&2
    exit 1
  fi
}
must_fail -f "$values" --set singletonOwner=control
must_fail -f "$values" -f "$chart_dir/values-production.yaml" -f "$chart_dir/tests/control-topology-values.yaml" \
  --set worker.enabled=false
must_fail -f "$values" -f "$chart_dir/values-production.yaml" -f "$chart_dir/tests/control-topology-values.yaml" \
  --set worker.profile=integrations
must_fail -f "$chart_dir/values-dev.yaml" --set singletonOwner=control --set worker.profile=control
# inClusterBroker renders one worker: a control worker there leaves no tool-running worker.
# shellcheck disable=SC2086
must_fail -f "$values" -f "$chart_dir/values-production.yaml" -f "$chart_dir/tests/control-topology-values.yaml" \
  $in_cluster_args
# The control worker never receives dispatch-only, which synapse-worker refuses.
case "$worker_doc" in
  *'value: dispatch-only'*) printf '%s\n' 'the worker must not receive SYNAPSE_TOOL_EXECUTION_MODE=dispatch-only' >&2; exit 1 ;;
esac
must_fail -f "$values" --set singletonOwner=bogus
must_fail -f "$values" --set 'extraEnv[0].name=SYNAPSE_DB_MIGRATION_DSN' --set 'extraEnv[0].value=x'
# The control worker holds the vault key and, under the control owner, the signing keys: the recon rule
# never selects it, and its provider egress is the explicit CIDR list.
helm template synapse "$chart_dir" -f "$values" -f "$chart_dir/values-production.yaml" \
  -f "$chart_dir/tests/control-topology-values.yaml" --kube-version 1.29.0 \
  --set networkPolicy.allowInternetEgress=true --set 'networkPolicy.controlWorkerEgress[0]=203.0.113.0/24' >"$control_worker"
refute grep -q 'worker-recon-egress' "$control_worker"
grep -q 'name: synapse-synapse-worker-control-egress' "$control_worker"
grep -q 'cidr: "203.0.113.0/24"' "$control_worker"
refute grep -q 'worker-control-egress' "$final"
# shellcheck disable=SC2086
helm template synapse "$chart_dir" -f "$values" --kube-version 1.29.0 $in_cluster_args \
  --set worker.enabled=true --set networkPolicy.allowInternetEgress=true >"$control_worker"
grep -q 'worker-recon-egress' "$control_worker"
must_fail -f "$values" --set controlImage.digest=sha256:short
# A control worker processes tenant data, so it stays in the governed region.
must_fail -f "$values" -f "$chart_dir/values-production.yaml" -f "$chart_dir/tests/control-topology-values.yaml" \
  --set 'worker.nodeSelector.topology\.kubernetes\.io/region=eu-west-1'
# externalNative renders no worker for a tool-running profile: the execution tier runs on native hosts.
helm template synapse "$chart_dir" -f "$values" --kube-version 1.29.0 \
  --set worker.enabled=true --set worker.profile=execution >"$control_worker"
refute grep -q 'app.kubernetes.io/component: worker' "$control_worker"
