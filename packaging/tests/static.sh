#!/usr/bin/env bash
set -euo pipefail

root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd -P)
cd -- "$root"

bash -n packaging/scripts/build-worker-package.sh packaging/scripts/render-worker-runtime-env.sh
sh -n packaging/scripts/worker-preinstall.sh packaging/scripts/worker-preremove.sh packaging/scripts/worker-postremove.sh
grep -Fq 'install -d -o root -g root -m 0755 /run/netns' packaging/scripts/worker-preinstall.sh

grep -Fq 'User=synapse-worker' packaging/systemd/synapse-worker.service
grep -Fq 'Delegate=yes' packaging/systemd/synapse-worker.service
grep -Fxq 'KillMode=mixed' packaging/systemd/synapse-worker.service
grep -Fq 'CapabilityBoundingSet=' packaging/systemd/synapse-worker.service
grep -Fq 'Requires=synapse-worker-runtime-env.service synapse-egress-broker.service synapse-worker-sandbox-check.service' packaging/systemd/synapse-worker.service
grep -Fq 'User=synapse-worker' packaging/systemd/synapse-worker-sandbox-check.service
grep -Fq 'ExecStart=/opt/synapse/synapse-sandbox-check -mode=full -strict' packaging/systemd/synapse-worker-sandbox-check.service
grep -Fq 'Delegate=yes' packaging/systemd/synapse-worker-sandbox-check.service
grep -Fq 'CapabilityBoundingSet=' packaging/systemd/synapse-worker-sandbox-check.service
grep -Fq 'Before=synapse-worker.service' packaging/systemd/synapse-worker-sandbox-check.service
if grep -Ev '^[[:space:]]*#' packaging/systemd/synapse-worker-sandbox-check.service | grep -Eq '(^|[[:space:]])(sudo|CAP_SYS_ADMIN|CAP_NET_ADMIN|SYS_ADMIN|NET_ADMIN)([[:space:]]|$)'; then
    printf '%s\n' 'sandbox-check unit grants a forbidden privilege' >&2
    exit 1
fi
grep -Fq 'EnvironmentFile=/etc/synapse-worker/runtime.env' packaging/systemd/synapse-worker.service

if grep -Ev '^[[:space:]]*#' packaging/systemd/synapse-worker.service | grep -Eq '(^|[[:space:]])(sudo|CAP_SYS_ADMIN|CAP_NET_ADMIN|SYS_ADMIN|NET_ADMIN)([[:space:]]|$)'; then
    printf '%s\n' 'worker unit grants a forbidden privilege' >&2
    exit 1
fi

grep -Fq '/usr/libexec/synapse/render-worker-runtime-env' packaging/nfpm-worker.yaml
grep -Fq '/etc/synapse-worker/bootstrap.env' packaging/nfpm-worker.yaml
grep -Fq 'synapse-egress-broker.service' packaging/nfpm-worker.yaml
grep -Fq 'synapse-worker-sandbox-check.service' packaging/nfpm-worker.yaml
grep -Fq 'synapse-egress-broker' packaging/scripts/build-worker-package.sh
grep -Fq 'User=root' packaging/systemd/synapse-egress-broker.service
grep -Fq 'Group=synapse-worker' packaging/systemd/synapse-egress-broker.service
grep -Fq 'RuntimeDirectoryMode=0750' packaging/systemd/synapse-egress-broker.service
grep -Fq 'CapabilityBoundingSet=CAP_CHOWN CAP_DAC_READ_SEARCH CAP_NET_ADMIN CAP_SYS_ADMIN CAP_SYS_PTRACE' packaging/systemd/synapse-egress-broker.service
grep -Fq 'SystemCallFilter=@system-service mount umount2 setns' packaging/systemd/synapse-egress-broker.service
grep -Fq 'SystemCallErrorNumber=EPERM' packaging/systemd/synapse-egress-broker.service
grep -Fq 'NoNewPrivileges=true' packaging/systemd/synapse-egress-broker.service
grep -Fq 'ExecStart=/opt/synapse/synapse-egress-broker' packaging/systemd/synapse-egress-broker.service
grep -Fq 'RuntimeDirectory=synapse-egress-broker netns' packaging/systemd/synapse-egress-broker.service
grep -Fq 'StateDirectory=synapse-egress-broker' packaging/systemd/synapse-egress-broker.service
grep -Fq 'StateDirectoryMode=0700' packaging/systemd/synapse-egress-broker.service
grep -Fq 'Requires=synapse-worker-runtime-env.service' packaging/systemd/synapse-egress-broker.service
grep -Fq 'EnvironmentFile=/etc/synapse-worker/egress-broker.env' packaging/systemd/synapse-egress-broker.service
if grep -Fq 'EnvironmentFile=/etc/synapse-worker/runtime.env' packaging/systemd/synapse-egress-broker.service; then
    printf '%s\n' 'egress broker must not load worker runtime secrets' >&2
    exit 1
fi
grep -Fq 'Before=synapse-egress-broker.service synapse-worker.service' packaging/systemd/synapse-worker-runtime-env.service
grep -Fq 'grant-replay-journal=/var/lib/synapse-egress-broker/grant-replays.jsonl' packaging/systemd/synapse-egress-broker.service
grep -Fq 'grant-public-key=${SYNAPSE_EGRESS_GRANT_PUBLIC_KEY}' packaging/systemd/synapse-egress-broker.service
grep -Fq 'ReadWritePaths=/run/synapse-egress-broker /run/netns /var/lib/synapse-egress-broker' packaging/systemd/synapse-egress-broker.service
grep -Fq 'SYNAPSE_EGRESS_BROKER_SOCKET=/run/synapse-egress-broker/egress-broker.sock' packaging/worker.env.example
grep -Fq 'SYNAPSE_EGRESS_GRANT_AUTHORITY_URL=' packaging/worker.env.example
grep -Fq '"SYNAPSE_EGRESS_GRANT_AUTHORITY_TOKEN"' packaging/scripts/render-worker-runtime-env.sh
grep -Fq '"SYNAPSE_EGRESS_GRANT_AUTHORITY_URL"' packaging/scripts/render-worker-runtime-env.sh
if grep -Fq 'SYNAPSE_EGRESS_GRANT_SIGNING_SEED' packaging/scripts/render-worker-runtime-env.sh; then
    printf '%s\n' 'worker renderer must not accept the private egress grant signing seed' >&2
    exit 1
fi
grep -Fq 'systemctl stop synapse-worker synapse-egress-broker' packaging/scripts/worker-preremove.sh
grep -Fq 'systemctl disable synapse-worker synapse-egress-broker' packaging/scripts/worker-preremove.sh
if grep -Eq '(^|[[:space:]])(sudo|NOPASSWD|ALL=\(ALL\))([[:space:]]|$)' packaging/systemd/synapse-egress-broker.service; then
    printf '%s\n' 'egress broker unit contains unrestricted privilege delegation' >&2
    exit 1
fi
grep -Fq 'CapabilityBoundingSet=CAP_CHOWN CAP_DAC_OVERRIDE CAP_FOWNER' packaging/systemd/synapse-worker-runtime-env.service
grep -Fq 'awscli-2' packaging/nfpm-worker.yaml
grep -Fq 'iproute' packaging/nfpm-worker.yaml
grep -Fq 'iptables-nft' packaging/nfpm-worker.yaml
grep -Fq 'libpcap' packaging/nfpm-worker.yaml
grep -Fq 'python3' packaging/nfpm-worker.yaml
grep -Fq 'CGO_ENABLED=1 go build -trimpath -o dist/worker/synapse-ast' packaging/scripts/build-worker-package.sh
for tool in subfinder httpx naabu; do
    grep -Fq "SYNAPSE_${tool^^}_BIN" packaging/scripts/build-worker-package.sh
    grep -Fq "dist/worker/$tool" packaging/scripts/build-worker-package.sh
done

# The launch gate must name every unit the worker unit requires, and every tool the package ships.
launch_units=$(sed -n 's/^SYNAPSE_WORKER_LAUNCH_UNITS=//p' packaging/worker.env.example)
for unit in $(sed -n 's/^Requires=//p' packaging/systemd/synapse-worker.service); do
    case ",$launch_units," in
        *",$unit,"*) ;;
        *) printf 'SYNAPSE_WORKER_LAUNCH_UNITS is missing %s\n' "$unit" >&2; exit 1 ;;
    esac
done
launch_tools=$(sed -n 's/^SYNAPSE_WORKER_LAUNCH_REQUIRED_TOOLS=//p' packaging/worker.env.example)
# Engine binaries are derived from the *_BIN settings; only the recon tools, which have no enable
# switch, are declared, by the bare name the worker runs them by.
for tool in subfinder httpx naabu; do
    case ",$launch_tools," in
        *",$tool,"*) ;;
        *) printf 'SYNAPSE_WORKER_LAUNCH_REQUIRED_TOOLS is missing %s\n' "$tool" >&2; exit 1 ;;
    esac
done
for setting in SYNAPSE_AST_BIN=/opt/synapse/synapse-ast SYNAPSE_SYFT_BIN=/opt/synapse/syft SYNAPSE_GRYPE_BIN=/opt/synapse/grype SYNAPSE_CSPM_HELPER_BIN=/opt/synapse/synapse-cspm; do
    grep -Fqx "$setting" packaging/worker.env.example
done
grep -Fq 'SYNAPSE_SANDBOX_CHECK_BIN=/opt/synapse/synapse-sandbox-check' packaging/worker.env.example

# The package pins every binary it ships at build time, and the renderer merges those pins into
# SYNAPSE_TOOL_HASHES, refusing a secret that contradicts one.
grep -Fq 'dist/worker-tool-hashes' packaging/scripts/build-worker-package.sh
grep -Fq "grep -Fq '/opt/synapse/synapse-sandbox-check=' dist/worker-tool-hashes" packaging/scripts/build-worker-package.sh
grep -Fq 'src: ./dist/worker-tool-hashes' packaging/nfpm-worker.yaml
grep -Fq 'dst: /usr/share/synapse/worker-tool-hashes' packaging/nfpm-worker.yaml
render_tmp=$(mktemp -d)
trap 'rm -rf "$render_tmp"' EXIT
sed -n "/<<'PY'$/,/^PY$/p" packaging/scripts/render-worker-runtime-env.sh | sed '1d;$d' >"$render_tmp/render.py"
printf '/opt/synapse/synapse-sandbox-check=aa\n/opt/synapse/naabu=bb\n' >"$render_tmp/pins"
render_secret() {
    printf '{"SYNAPSE_API_TOKEN":"t","SYNAPSE_BLOB_BUCKET":"b","SYNAPSE_BLOB_ENDPOINT":"e","SYNAPSE_DB_DSN":"d","SYNAPSE_EGRESS_GRANT_AUTHORITY_TOKEN":"g","SYNAPSE_EGRESS_GRANT_AUTHORITY_URL":"u","SYNAPSE_EGRESS_GRANT_PUBLIC_KEY":"k","SYNAPSE_EVIDENCE_SIGNING_SEED":"s","SYNAPSE_MEASURE_CURSOR_SECRET":"c","SYNAPSE_TOOL_HASHES":"%s","SYNAPSE_VAULT_MASTER_KEY":"v"}' "$1" >"$render_tmp/secret.json"
    python3 -I "$render_tmp/render.py" "$render_tmp/secret.json" "$render_tmp/worker.env" "$render_tmp/broker.env" "$render_tmp/pins"
}
render_secret 'naabu=cc'
grep -Fqx "SYNAPSE_TOOL_HASHES='/opt/synapse/naabu=bb,/opt/synapse/synapse-sandbox-check=aa,naabu=cc'" "$render_tmp/worker.env"
if render_secret '/opt/synapse/synapse-sandbox-check=ff' 2>/dev/null; then
    printf '%s\n' 'renderer accepted a secret pin that contradicts a packaged digest' >&2
    exit 1
fi
printf '/opt/synapse/naabu=bb\n' >"$render_tmp/pins"
if render_secret '' 2>/dev/null; then
    printf '%s\n' 'renderer accepted package pins without the conformance helper' >&2
    exit 1
fi

# Bounded restarts (#1559 section 5, AC14). The worker's numbers are checked against its exit statuses
# and the database wait in cmd/synapse-worker/restart_contract_test.go; these lines pin the wiring.
unit_section() { # print the [Unit] section of $1
    awk '/^\[/ { section=$0; next } section == "[Unit]" { print }' "$1"
}
for unit in synapse-worker synapse-egress-broker synapse-worker-sandbox-check; do
    unit_section "packaging/systemd/$unit.service" | grep -Fqx 'OnFailure=synapse-host-unhealthy@%N.service' ||
        { printf '%s.service must report a persistent failure through the health hook\n' "$unit" >&2; exit 1; }
done
for unit in synapse-worker synapse-egress-broker; do
    unit_section "packaging/systemd/$unit.service" | grep -Eqx 'StartLimitIntervalSec=[0-9]+(s|min)?' ||
        { printf '%s.service must bound its restarts with StartLimitIntervalSec in [Unit]\n' "$unit" >&2; exit 1; }
    unit_section "packaging/systemd/$unit.service" | grep -Eqx 'StartLimitBurst=[1-9][0-9]*' ||
        { printf '%s.service must bound its restarts with StartLimitBurst in [Unit]\n' "$unit" >&2; exit 1; }
    grep -Fqx 'Restart=on-failure' "packaging/systemd/$unit.service"
    # The hook tells a refused restart from a failed stop by a gap of at least 1s.
    grep -Fqx 'RestartSec=5s' "packaging/systemd/$unit.service"
done
hook_unit='packaging/systemd/synapse-host-unhealthy@.service'
grep -Fqx 'ExecStart=/usr/libexec/synapse/mark-host-unhealthy %i' "$hook_unit"
grep -Fqx 'User=synapse-health' "$hook_unit"
grep -Fq 'useradd --system --gid synapse-health' packaging/scripts/worker-preinstall.sh
grep -Fqx 'CapabilityBoundingSet=' "$hook_unit"
grep -Fqx 'NoNewPrivileges=true' "$hook_unit"
grep -Fqx 'EnvironmentFile=-/etc/synapse-worker/bootstrap.env' "$hook_unit"
grep -Fq 'src: ./packaging/systemd/synapse-host-unhealthy@.service' packaging/nfpm-worker.yaml
grep -Fq 'dst: /usr/libexec/synapse/mark-host-unhealthy' packaging/nfpm-worker.yaml
grep -Fqx 'SYNAPSE_HOST_HEALTH_REPORT=off' packaging/worker-bootstrap.env.example
bash -n packaging/scripts/mark-host-unhealthy.sh

# Drive the hook with fake systemctl, python3 (instance metadata) and aws commands. The states come from
# a real systemd 257 run of a unit with Restart=on-failure and StartLimitBurst=4 whose ExecStart exits
# 3: OnFailure= fires after every failed run; runs 1 to 4 leave activating/auto-restart, and the refused
# fifth start leaves failed/failed with Result=exit-code (not start-limit-hit) and NRestarts=4.
hook_tmp=$(mktemp -d)
trap 'rm -rf "$render_tmp" "$hook_tmp"' EXIT
mkdir "$hook_tmp/bin"
cat >"$hook_tmp/bin/systemctl" <<'SH'
#!/usr/bin/env bash
[[ "$1" == show && "$3" == --value && "$4" == -- ]] || exit 1
case "$2" in
    --property=Result) printf '%s\n' "$FAKE_RESULT" ;;
    --property=ExecMainStatus) printf '%s\n' "$FAKE_STATUS" ;;
    --property=ActiveState) printf '%s\n' "${FAKE_STATE%/*}" ;;
    --property=SubState) printf '%s\n' "${FAKE_STATE#*/}" ;;
    --property=NRestarts) printf '%s\n' "$FAKE_RESTARTS" ;;
    --property=StartLimitBurst) printf '%s\n' 4 ;;
    --property=ExecMainExitTimestampMonotonic) printf '%s\n' 100000000 ;;
    --property=InactiveEnterTimestampMonotonic) printf '%s\n' "${FAKE_INACTIVE:-$((100000000 + ${FAKE_GAP:-5000000}))}" ;;
    *) exit 1 ;;
esac
SH
cat >"$hook_tmp/bin/python3" <<'SH'
#!/usr/bin/env bash
cat >/dev/null
printf '%s\n' "$FAKE_IDENTITY"
SH
cat >"$hook_tmp/bin/aws" <<'SH'
#!/usr/bin/env bash
printf '%s\n' "$@" >"$FAKE_AWS_LOG"
SH
chmod 0755 "$hook_tmp/bin/systemctl" "$hook_tmp/bin/python3" "$hook_tmp/bin/aws"
# run_hook UNIT STATE RESULT STATUS RESTARTS REPORT IDENTITY: the hook's exit status; aws argv lands in
# $hook_tmp/aws.
run_hook() {
    rm -f "$hook_tmp/aws"
    PATH="$hook_tmp/bin:$PATH" FAKE_STATE=$2 FAKE_RESULT=$3 FAKE_STATUS=$4 FAKE_RESTARTS=$5 \
        SYNAPSE_HOST_HEALTH_REPORT=$6 FAKE_IDENTITY=$7 FAKE_AWS_LOG="$hook_tmp/aws" \
        bash packaging/scripts/mark-host-unhealthy.sh "$1" 2>/dev/null
}
expect_marked() {
    run_hook "$@" || { printf 'hook failed for %s\n' "$*" >&2; exit 1; }
    [[ -f "$hook_tmp/aws" ]] || { printf 'hook did not mark the host for %s\n' "$*" >&2; exit 1; }
}
expect_not_marked() {
    run_hook "$@" || true
    if [[ -f "$hook_tmp/aws" ]]; then
        printf 'hook marked the host for %s\n' "$*" >&2
        exit 1
    fi
}
ident='i-0123456789abcdef0 us-east-1'
final=failed/failed
retrying=activating/auto-restart
# The refused start after a launch gate loop, a crash loop, and a broker loop replace the host; so does a
# failed conformance suite (a oneshot without restarts).
expect_marked synapse-worker "$final" exit-code 3 4 asg "$ident"
[[ "$(tr '\n' ' ' <"$hook_tmp/aws")" == 'autoscaling set-instance-health --region us-east-1 --instance-id i-0123456789abcdef0 --health-status Unhealthy --no-should-respect-grace-period ' ]] ||
    { printf 'unexpected aws argv: %s\n' "$(cat "$hook_tmp/aws")" >&2; exit 1; }
expect_marked synapse-worker "$final" signal 0 4 asg "$ident"
expect_marked synapse-worker "$final" start-limit-hit 1 4 asg "$ident"
expect_marked synapse-egress-broker "$final" exit-code 1 4 asg "$ident"
expect_marked synapse-worker-sandbox-check "$final" exit-code 1 0 asg "$ident"
# Every run the restart loop retries keeps the host.
for restarts in 0 1 2 3; do
    expect_not_marked synapse-worker "$retrying" exit-code 3 "$restarts" asg "$ident"
done
# A shared outage at the start limit, a stop that failed outside a restart loop, and garbage keep it too.
expect_not_marked synapse-worker "$final" exit-code 75 4 asg "$ident"
expect_not_marked synapse-worker "$final" timeout 0 0 asg "$ident"
expect_not_marked synapse-worker "$final" exit-code 1 3 asg "$ident"
expect_not_marked synapse-worker "$final" exit-code 1 '' asg "$ident"
# NRestarts counts every automatic restart since the last manual start, across start-limit windows, so a
# host that crashed now and then over days can exceed the burst while it is still restarting.
expect_not_marked synapse-worker "$retrying" exit-code 1 7 asg "$ident"
# A stop that failed after restarts which never hit the limit (old exit-75 restarts, then a stuck run at
# shutdown): systemd 257 left failed/failed with NRestarts=4, but the unit went inactive 215us after the
# last run exited instead of RestartSec later.
FAKE_GAP=215 expect_not_marked synapse-worker "$final" exit-code 1 4 asg "$ident"
FAKE_GAP=215 expect_not_marked synapse-worker "$final" signal 9 4 asg "$ident"
FAKE_INACTIVE='exited*2' expect_not_marked synapse-worker "$final" exit-code 1 4 asg "$ident"
# A non-numeric property must never reach bash arithmetic, where a name evaluates as a variable.
expect_not_marked synapse-worker "$final" exit-code 1 burst asg "$ident"
expect_not_marked synapse-worker-sandbox-check inactive/dead success 0 0 asg "$ident"
# Reporting is opt-in, the unit name is allowlisted, and bad metadata is refused.
expect_not_marked synapse-worker "$final" exit-code 3 4 off "$ident"
expect_not_marked sshd "$final" exit-code 3 4 asg "$ident"
expect_not_marked '--help' "$final" exit-code 3 4 asg "$ident"
expect_not_marked synapse-worker "$final" exit-code 3 4 asg 'i-0123;id us-east-1'
expect_not_marked synapse-worker "$final" exit-code 3 4 asg 'i-0123456789abcdef0 us-east-1;id'

printf '%s\n' 'native worker packaging static checks passed'
