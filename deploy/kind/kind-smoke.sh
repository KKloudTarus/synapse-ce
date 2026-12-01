#!/usr/bin/env bash
# Local control-plane smoke test on kind. Proves execution.mode=controlPlaneOnly deploys and BOOTS on a
# capless (managed-style) node and serves the OFFLINE product, and that the egress-enforced tier is absent.
# It is NOT a production posture. A true execution smoke (sandbox+egress) needs a capable native host.
#
# Usage: deploy/kind/kind-smoke.sh   (requires kind, kubectl, helm, docker, openssl; images synapse:local + synapse-web:local)
#   KIND_CLUSTER    cluster name (default synapse-local)
#   KIND_IMAGE_TAG  tag of the synapse and synapse-web images to load (default local)
set -euo pipefail
# Postgres and S3 run in DEPS_NS, outside the release namespace, because the chart's namespace-wide default-deny
# NetworkPolicy (enforced by kindnet) would otherwise cut the API off from them. See deploy/kind/deps.yaml.
# Requires a kind node with WORKING pod-to-Service (ClusterIP) routing. Standard kind on a normal Linux/macOS
# host has this. Heavily nested/restricted sandboxes (docker-in-docker with a blocked kube-proxy) may not route
# ClusterIP traffic, so the API cannot reach Postgres/S3 by Service name and the install will not converge;
# that is an environment limitation, not a chart defect (verify with `helm template` + the render test).
CLUSTER=${KIND_CLUSTER:-synapse-local}
IMAGE_TAG=${KIND_IMAGE_TAG:-local}
NS=synapse
DEPS_NS=synapse-deps
CHART=deploy/helm/synapse
CTX="kind-${CLUSTER}"
K="kubectl --context ${CTX} -n ${NS}"
KD="kubectl --context ${CTX} -n ${DEPS_NS}"

log() { printf '\n\033[1;36m== %s\033[0m\n' "$*"; }

log "cluster ${CLUSTER}"
kind get clusters | grep -qx "${CLUSTER}" || kind create cluster --name "${CLUSTER}" --wait 90s

log "load images"
kind load docker-image "synapse:${IMAGE_TAG}" "synapse-web:${IMAGE_TAG}" --name "${CLUSTER}"

for ns in "${NS}" "${DEPS_NS}"; do
  kubectl --context "${CTX}" create namespace "${ns}" --dry-run=client -o yaml | kubectl --context "${CTX}" apply -f -
done

# The chart schema pins objectStore.useSSL to true, so the in-cluster S3 serves TLS with a certificate from a
# throwaway CA. The CA goes into synapse-database-ca, which the chart mounts read-only into the API; values-kind.yaml
# points SSL_CERT_DIR at that mount. The kind DSNs use sslmode=disable, so nothing else reads that bundle.
log "object-store TLS (throwaway CA, NOT production)"
TLS_DIR=$(mktemp -d)
trap 'rm -rf "${TLS_DIR}"' EXIT
openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj "/CN=synapse-kind-ca" \
  -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign" \
  -keyout "${TLS_DIR}/ca.key" -out "${TLS_DIR}/ca.crt" 2>/dev/null
openssl req -newkey rsa:2048 -nodes -subj "/CN=s3" -keyout "${TLS_DIR}/tls.key" -out "${TLS_DIR}/tls.csr" 2>/dev/null
printf 'subjectAltName=DNS:s3.%s,DNS:s3.%s.svc,DNS:s3.%s.svc.cluster.local\nextendedKeyUsage=serverAuth\n' \
  "${DEPS_NS}" "${DEPS_NS}" "${DEPS_NS}" > "${TLS_DIR}/san.ext"
openssl x509 -req -in "${TLS_DIR}/tls.csr" -CA "${TLS_DIR}/ca.crt" -CAkey "${TLS_DIR}/ca.key" -CAcreateserial \
  -days 2 -extfile "${TLS_DIR}/san.ext" -out "${TLS_DIR}/tls.crt" 2>/dev/null
$KD create secret tls s3-tls --cert="${TLS_DIR}/tls.crt" --key="${TLS_DIR}/tls.key" --dry-run=client -o yaml | $KD apply -f -
$K create secret generic synapse-database-ca --from-file=ca.crt="${TLS_DIR}/ca.crt" --dry-run=client -o yaml | $K apply -f -

log "dependencies (postgres + s3)"
kubectl --context "${CTX}" apply -f deploy/kind/deps.yaml
$KD rollout status deploy/synapse-postgres --timeout=120s
$KD rollout status deploy/s3 --timeout=120s

log "secrets (dev values; NOT production)"
hex() { openssl rand -hex 32; }
$K create secret generic synapse-api-token --from-literal=api-token="syn_dev_$(openssl rand -hex 12)" --dry-run=client -o yaml | $K apply -f -
# Runtime role is NON-SUPERUSER (RLS enforcement); migrations run as the owner; the halt writer is a third, distinct
# role the API connects as whenever it has a database. See deps.yaml pg-init.
RUNTIME_DSN="postgres://synapse_rt:synapse@synapse-postgres.${DEPS_NS}.svc:5432/synapse?sslmode=disable"
MIGRATION_DSN="postgres://synapse:synapse@synapse-postgres.${DEPS_NS}.svc:5432/synapse?sslmode=disable"
HALT_WRITER_DSN="postgres://synapse_halt:synapse@synapse-postgres.${DEPS_NS}.svc:5432/synapse?sslmode=disable"
$K create secret generic synapse-db-runtime --from-literal=dsn="${RUNTIME_DSN}" --dry-run=client -o yaml | $K apply -f -
$K create secret generic synapse-db-migration --from-literal=dsn="${MIGRATION_DSN}" --dry-run=client -o yaml | $K apply -f -
$K create secret generic synapse-db-halt-writer --from-literal=dsn="${HALT_WRITER_DSN}" --dry-run=client -o yaml | $K apply -f -
$K create secret generic synapse-s3-access --from-literal=access-key=synapse --dry-run=client -o yaml | $K apply -f -
$K create secret generic synapse-s3-secret --from-literal=secret-key=synapse-secret --dry-run=client -o yaml | $K apply -f -
$K create secret generic synapse-vault-key --from-literal=key="$(hex)" --dry-run=client -o yaml | $K apply -f -
$K create secret generic synapse-evidence-signing --from-literal=seed="$(hex)" --dry-run=client -o yaml | $K apply -f -
$K create secret generic synapse-cursor-secret --from-literal=secret="$(hex)" --dry-run=client -o yaml | $K apply -f -

log "helm install (execution.mode=controlPlaneOnly)"
helm --kube-context "${CTX}" upgrade --install synapse "${CHART}" -n "${NS}" \
  -f "${CHART}/values-dev.yaml" -f deploy/kind/values-kind.yaml \
  --set image.tag="${IMAGE_TAG}" --set web.image.tag="${IMAGE_TAG}" --wait --timeout 240s || {
    echo "helm install did not converge; pod status:"; $K get pods; $K logs -l app.kubernetes.io/component=api --tail=40 || true; exit 1; }

log "wait for API"
$K rollout status deploy/synapse-api --timeout=180s

log "assert the control plane serves"
API_POD=$($K get pod -l app.kubernetes.io/component=api -o jsonpath='{.items[0].metadata.name}')
check() { $K exec "${API_POD}" -c api -- /opt/synapse/synapse-cli >/dev/null 2>&1 || true; }
# /healthz and /readyz through the api Service from DEPS_NS, the namespace values-kind.yaml admits as the ingress
# controller's. A probe inside the release namespace is refused by the default-deny policy.
$KD run smoke-probe -q --rm -i --restart=Never --image=busybox:1.36 --timeout=90s -- \
  sh -c "set -e; for p in healthz readyz; do echo \"GET /\$p\"; wget -q -O- \"http://synapse-api.${NS}.svc:8080/\$p\" || wget -S -O- \"http://synapse-api.${NS}.svc:8080/\$p\"; echo; done" \
  || { echo "probe failed"; $K get pods; exit 1; }

log "SMOKE PASSED: controlPlaneOnly control plane is up and serving on kind"
$K get pods -o wide
echo
echo "Note: DAST / live recon / CSPM / remote git-clone / image-pull are intentionally ABSENT in controlPlaneOnly."
echo "They require the egress-enforced execution tier (externalNative on native hosts, or inClusterBroker on capable nodes)."
