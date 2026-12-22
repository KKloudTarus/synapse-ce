#!/usr/bin/env bash
set -euo pipefail

# Never pipe into grep -q here: it exits at the first match, and with pipefail a producer that is still
# writing then dies of SIGPIPE and turns the match into a failure. Use grep -q PATTERN <(producer).

root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd -P)
cd -- "$root"

for script in packaging/scripts/build-worker-package.sh packaging/scripts/render-worker-runtime-env.sh; do
    bash -n "$script"
done
for script in packaging/scripts/worker-preinstall.sh packaging/scripts/worker-preremove.sh packaging/scripts/worker-postremove.sh; do
    sh -n "$script"
done
sh packaging/tests/worker-removal.sh
sh packaging/tests/worker-upgrade.sh
bash packaging/tests/worker-build.sh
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
if grep -Eq '(^|[[:space:]=])(sudo|CAP_SYS_ADMIN|CAP_NET_ADMIN|SYS_ADMIN|NET_ADMIN)([[:space:]]|$)' <(grep -Ev '^[[:space:]]*#' packaging/systemd/synapse-worker-sandbox-check.service); then
    printf '%s\n' 'sandbox-check unit grants a forbidden privilege' >&2
    exit 1
fi
grep -Fq 'EnvironmentFile=/etc/synapse-worker/runtime.env' packaging/systemd/synapse-worker.service

if grep -Eq '(^|[[:space:]=])(sudo|CAP_SYS_ADMIN|CAP_NET_ADMIN|SYS_ADMIN|NET_ADMIN)([[:space:]]|$)' <(grep -Ev '^[[:space:]]*#' packaging/systemd/synapse-worker.service); then
    printf '%s\n' 'worker unit grants a forbidden privilege' >&2
    exit 1
fi

grep -Fq '/usr/libexec/synapse/render-worker-runtime-env' packaging/nfpm-worker.yaml
grep -Fq '/etc/synapse-worker/bootstrap.env' packaging/nfpm-worker.yaml
grep -Fq 'synapse-egress-broker.service' packaging/nfpm-worker.yaml
# The broker refuses to start with net.ipv4.ip_forward=0, and nothing else on the host sets it (#1559
# AWS drill): the package ships the drop-in and the AMI build proves it applies.
grep -Fxq 'net.ipv4.ip_forward = 1' packaging/sysctl/90-synapse-worker.conf
grep -Fq 'dst: /usr/lib/sysctl.d/90-synapse-worker.conf' packaging/nfpm-worker.yaml
python3 -I packaging/tests/forwarding.py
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
grep -Fq 'systemctl stop synapse-asg-lifecycle synapse-worker-drain.path synapse-worker synapse-egress-broker' packaging/scripts/worker-preremove.sh
grep -Fq 'systemctl disable synapse-asg-lifecycle synapse-worker synapse-egress-broker' packaging/scripts/worker-preremove.sh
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
# The renderer reads the host role and source store from its environment; start from none.
unset SYNAPSE_WORKER_PROFILE SYNAPSE_PROJECT_SOURCE_STORE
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
# Role rendering (#1559 section 6): the package default is execution; bootstrap.env may override it with
# execution or all, written with the matching owner into runtime.env; anything else is refused, and the
# secret payload cannot carry the role.
grep -Fqx 'SYNAPSE_WORKER_PROFILE=execution' packaging/worker.env.example
grep -Fqx 'SYNAPSE_SINGLETON_OWNER=control' packaging/worker.env.example
if grep -Eq '^SYNAPSE_WORKER_PROFILE=(all|control)$' packaging/worker.env.example; then
    printf '%s\n' 'the native package must default to the execution role' >&2
    exit 1
fi
grep -Fqx 'SYNAPSE_WORKER_PROFILE=' packaging/worker-bootstrap.env.example
if grep -Eq '^SYNAPSE_(WORKER_PROFILE|SINGLETON_OWNER)=' "$render_tmp/worker.env"; then
    printf '%s\n' 'renderer wrote a role without one in bootstrap.env' >&2
    exit 1
fi
SYNAPSE_WORKER_PROFILE=execution render_secret 'naabu=cc'
grep -Fqx "SYNAPSE_WORKER_PROFILE='execution'" "$render_tmp/worker.env"
grep -Fqx "SYNAPSE_SINGLETON_OWNER='control'" "$render_tmp/worker.env"
SYNAPSE_WORKER_PROFILE=all render_secret 'naabu=cc'
grep -Fqx "SYNAPSE_WORKER_PROFILE='all'" "$render_tmp/worker.env"
grep -Fqx "SYNAPSE_SINGLETON_OWNER='legacy'" "$render_tmp/worker.env"
for role in control notifications 'execution;id' EXECUTION; do
    if SYNAPSE_WORKER_PROFILE=$role render_secret 'naabu=cc' 2>/dev/null; then
        printf 'renderer accepted host role %s\n' "$role" >&2
        exit 1
    fi
done
printf '{"SYNAPSE_API_TOKEN":"t","SYNAPSE_BLOB_BUCKET":"b","SYNAPSE_BLOB_ENDPOINT":"e","SYNAPSE_DB_DSN":"d","SYNAPSE_EGRESS_GRANT_AUTHORITY_TOKEN":"g","SYNAPSE_EGRESS_GRANT_AUTHORITY_URL":"u","SYNAPSE_EGRESS_GRANT_PUBLIC_KEY":"k","SYNAPSE_EVIDENCE_SIGNING_SEED":"s","SYNAPSE_MEASURE_CURSOR_SECRET":"c","SYNAPSE_TOOL_HASHES":"","SYNAPSE_VAULT_MASTER_KEY":"v","SYNAPSE_WORKER_PROFILE":"all"}' >"$render_tmp/secret.json"
if python3 -I "$render_tmp/render.py" "$render_tmp/secret.json" "$render_tmp/worker.env" "$render_tmp/broker.env" "$render_tmp/pins" 2>/dev/null; then
    printf '%s\n' 'renderer accepted a role from the secret payload' >&2
    exit 1
fi
# Captured source store (#1559 section 3): bootstrap.env may set object or the legacy local, written into
# runtime.env; empty leaves worker.env in charge; anything else is refused, and so is the secret payload.
grep -Fqx 'SYNAPSE_PROJECT_SOURCE_STORE=' packaging/worker-bootstrap.env.example
render_secret 'naabu=cc'
if grep -Eq '^SYNAPSE_PROJECT_SOURCE_STORE=' "$render_tmp/worker.env"; then
    printf '%s\n' 'renderer wrote a source store without one in bootstrap.env' >&2
    exit 1
fi
for store in object local; do
    SYNAPSE_PROJECT_SOURCE_STORE=$store render_secret 'naabu=cc'
    grep -Fqx "SYNAPSE_PROJECT_SOURCE_STORE='$store'" "$render_tmp/worker.env"
done
for store in s3 OBJECT 'object;id' 'object local'; do
    if SYNAPSE_PROJECT_SOURCE_STORE=$store render_secret 'naabu=cc' 2>/dev/null; then
        printf 'renderer accepted source store %s\n' "$store" >&2
        exit 1
    fi
done
printf '{"SYNAPSE_API_TOKEN":"t","SYNAPSE_BLOB_BUCKET":"b","SYNAPSE_BLOB_ENDPOINT":"e","SYNAPSE_DB_DSN":"d","SYNAPSE_EGRESS_GRANT_AUTHORITY_TOKEN":"g","SYNAPSE_EGRESS_GRANT_AUTHORITY_URL":"u","SYNAPSE_EGRESS_GRANT_PUBLIC_KEY":"k","SYNAPSE_EVIDENCE_SIGNING_SEED":"s","SYNAPSE_MEASURE_CURSOR_SECRET":"c","SYNAPSE_TOOL_HASHES":"","SYNAPSE_VAULT_MASTER_KEY":"v","SYNAPSE_PROJECT_SOURCE_STORE":"object"}' >"$render_tmp/secret.json"
if python3 -I "$render_tmp/render.py" "$render_tmp/secret.json" "$render_tmp/worker.env" "$render_tmp/broker.env" "$render_tmp/pins" 2>/dev/null; then
    printf '%s\n' 'renderer accepted a source store from the secret payload' >&2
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
    grep -Fqx 'OnFailure=synapse-host-unhealthy@%N.service' <(unit_section "packaging/systemd/$unit.service") ||
        { printf '%s.service must report a persistent failure through the health hook\n' "$unit" >&2; exit 1; }
done
for unit in synapse-worker synapse-egress-broker; do
    grep -Eqx 'StartLimitIntervalSec=[0-9]+(s|min)?' <(unit_section "packaging/systemd/$unit.service") ||
        { printf '%s.service must bound its restarts with StartLimitIntervalSec in [Unit]\n' "$unit" >&2; exit 1; }
    grep -Eqx 'StartLimitBurst=[1-9][0-9]*' <(unit_section "packaging/systemd/$unit.service") ||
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
# The start limit also counts the boot start and manual starts, so a loop that begins within 30 minutes
# of one hits the limit with fewer restarts than the burst. On AWS (AL2023, systemd 252) a loop after a
# manual restart left failed/failed, NRestarts=3, 5.2s from the last exit to inactive.
expect_marked synapse-worker "$final" exit-code 3 3 asg "$ident"
expect_marked synapse-worker "$final" exit-code 3 1 asg "$ident"
expect_marked synapse-egress-broker "$final" exit-code 1 2 asg "$ident"
expect_not_marked synapse-worker "$final" exit-code 75 3 asg "$ident"
# A failed unit that never restarted is outside a restart loop.
expect_not_marked synapse-worker "$final" exit-code 1 0 asg "$ident"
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

# Auto Scaling lifecycle hooks (#1559 section 5, AC13, AC14). The agent runs unprivileged; its only path
# to stopping the worker is a file in its own runtime directory that a root-managed path unit turns into
# the fixed drain unit, which conflicts with the worker.
lifecycle_unit='packaging/systemd/synapse-asg-lifecycle.service'
drain_path='packaging/systemd/synapse-worker-drain.path'
drain_unit='packaging/systemd/synapse-worker-drain.service'
lifecycle_script='packaging/scripts/asg-lifecycle.sh'
bash -n "$lifecycle_script"
for line in 'ExecStart=/usr/libexec/synapse/asg-lifecycle' 'User=synapse-lifecycle' 'Group=synapse-lifecycle' \
    'CapabilityBoundingSet=' 'AmbientCapabilities=' 'NoNewPrivileges=true' 'ProtectSystem=strict' 'ProtectHome=true' \
    'PrivateDevices=true' 'RestrictSUIDSGID=true' 'RestrictNamespaces=true' 'SystemCallFilter=@system-service' \
    'RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6' 'RuntimeDirectory=synapse-lifecycle' 'RuntimeDirectoryMode=0700' \
    'EnvironmentFile=-/etc/synapse-worker/bootstrap.env' 'Environment=AWS_MAX_ATTEMPTS=1' 'RestartPreventExitStatus=2' \
    'ProtectProc=invisible' 'PrivateIPC=true' 'RemoveIPC=true'; do
    grep -Fqx "$line" "$lifecycle_unit" || { printf '%s is missing %s\n' "$lifecycle_unit" "$line" >&2; exit 1; }
done
grep -Fqx 'Wants=network-online.target synapse-worker-drain.path' <(unit_section "$lifecycle_unit") ||
    { printf '%s must pull in the drain path unit\n' "$lifecycle_unit" >&2; exit 1; }
grep -Fqx 'PathExists=/run/synapse-lifecycle/drain-requested' "$drain_path"
grep -Fqx 'Unit=synapse-worker-drain.service' "$drain_path"
grep -Fqx 'readonly drain_request=/run/synapse-lifecycle/drain-requested' "$lifecycle_script"
grep -Fqx 'Conflicts=synapse-worker.service' "$drain_unit"
grep -Fqx 'After=synapse-worker.service' "$drain_unit"
grep -Fqx 'ExecStart=/usr/bin/true' "$drain_unit"
grep -Fqx 'RemainAfterExit=yes' "$drain_unit"
grep -Fqx 'CapabilityBoundingSet=' "$drain_unit"
grep -Fqx 'PrivateNetwork=true' "$drain_unit"
[[ $(grep -c '^Exec' "$drain_unit") == 1 ]] || { printf '%s must run nothing but /usr/bin/true\n' "$drain_unit" >&2; exit 1; }
for unit in "$lifecycle_unit" "$drain_path" "$drain_unit"; do
    if grep -Eq '(^|[[:space:]=])(sudo|pkexec|User=root|CAP_[A-Z_]+|PermissionsStartOnly)' <(grep -Ev '^[[:space:]]*#' "$unit"); then
        printf '%s grants a forbidden privilege\n' "$unit" >&2
        exit 1
    fi
done
if grep -Fq 'polkit' packaging/nfpm-worker.yaml; then
    printf '%s\n' 'the lifecycle agent must not rely on a polkit rule' >&2
    exit 1
fi
if grep -Eq 'record-lifecycle-action-heartbeat|systemctl +(stop|start|kill|restart)' <(grep -Ev '^[[:space:]]*#' "$lifecycle_script"); then
    printf '%s\n' 'the lifecycle agent must not heartbeat a hook or drive units itself' >&2
    exit 1
fi
grep -Fq 'useradd --system --gid synapse-lifecycle' packaging/scripts/worker-preinstall.sh
for path in /usr/lib/systemd/system/synapse-asg-lifecycle.service /usr/lib/systemd/system/synapse-worker-drain.path \
    /usr/lib/systemd/system/synapse-worker-drain.service /usr/libexec/synapse/asg-lifecycle; do
    grep -Fqx "    dst: $path" packaging/nfpm-worker.yaml || { printf 'the package does not install %s\n' "$path" >&2; exit 1; }
done
grep -Fqx 'SYNAPSE_ASG_LIFECYCLE=off' packaging/worker-bootstrap.env.example
# The agent and the worker agree on the launch ready file, and it lives in the worker's RuntimeDirectory,
# so a stopped worker leaves none behind.
grep -Fqx 'SYNAPSE_WORKER_LAUNCH_READY_FILE=/run/synapse/launch-ready' packaging/worker.env.example
grep -Fqx 'readonly launch_ready_file=/run/synapse/launch-ready' "$lifecycle_script"
grep -Fqx 'RuntimeDirectory=synapse' packaging/systemd/synapse-worker.service
if grep -Eq '^RuntimeDirectoryPreserve=(yes|restart)' packaging/systemd/synapse-worker.service; then
    printf '%s\n' 'a preserved worker runtime directory would keep a stale launch ready file' >&2
    exit 1
fi
# The termination wait must outlast the worker's stop timeout.
stop_seconds=$(sed -n 's/^TimeoutStopSec=\([0-9]*\)s$/\1/p' packaging/systemd/synapse-worker.service)
drain_wait=$(sed -n 's/^readonly drain_wait_seconds=\([0-9]*\)$/\1/p' "$lifecycle_script")
if [[ -z "$stop_seconds" || -z "$drain_wait" ]] || ((drain_wait <= stop_seconds)); then
    printf 'drain wait %ss must exceed TimeoutStopSec=%ss\n' "$drain_wait" "$stop_seconds" >&2
    exit 1
fi

# Drive the agent with fake python3 (instance metadata), systemctl, aws and sleep. A copy of the script
# writes its drain request and reads its ready file in a temporary directory.
life_tmp=$(mktemp -d)
trap 'rm -rf "$render_tmp" "$hook_tmp" "$life_tmp"' EXIT
mkdir "$life_tmp/bin" "$life_tmp/run"
sed -e 's|^readonly drain_request=.*|readonly drain_request="$FAKE_DIR/run/drain-requested"|' \
    -e 's|^readonly complete_attempt_seconds=.*|readonly complete_attempt_seconds=1|' \
    -e 's|^readonly launch_ready_file=.*|readonly launch_ready_file="$FAKE_DIR/run/launch-ready"|' \
    "$lifecycle_script" >"$life_tmp/asg-lifecycle.sh"
# python3 prints the identity for the identity call, then one target state per call from FAKE_STATES,
# repeating the last one. ERR fails the call.
cat >"$life_tmp/bin/python3" <<'SH'
#!/usr/bin/env bash
cat >/dev/null
[[ "$1" == -I && "$2" == - && "$3" == 2 ]] || exit 1
if [[ "$4" == instance-id && "$5" == placement/region ]]; then
    printf '%s\n' "$FAKE_IDENTITY"
    exit 0
fi
[[ "$4" == autoscaling/target-lifecycle-state ]] || exit 1
n=$(cat "$FAKE_DIR/polls" 2>/dev/null || echo 0)
printf '%s\n' $((n + 1)) >"$FAKE_DIR/polls"
read -r -a states <<<"$FAKE_STATES"
((n < ${#states[@]})) || n=$((${#states[@]} - 1))
[[ "${states[n]}" == ERR ]] && exit 1
printf '%s\n' "${states[n]}"
SH
# systemctl: the worker is active until the drain request exists, then FAKE_WORKER_AFTER; the drain unit
# is active once the request exists, unless FAKE_DRAIN says otherwise.
cat >"$life_tmp/bin/systemctl" <<'SH'
#!/usr/bin/env bash
[[ "$1" == show && "$2" == --property=ActiveState && "$3" == --value && "$4" == -- ]] || exit 1
requested=0
[[ -e "$FAKE_DIR/run/drain-requested" ]] && requested=1
case "$5" in
    synapse-worker.service) if ((requested)); then printf '%s\n' "${FAKE_WORKER_AFTER:-inactive}"; else printf 'active\n'; fi ;;
    synapse-worker-drain.service) if ((requested)); then printf '%s\n' "${FAKE_DRAIN:-active}"; else printf 'inactive\n'; fi ;;
    *) exit 1 ;;
esac
SH
# aws appends one argv line per call and answers with the next word of FAKE_AWS (ok, gone, err).
cat >"$life_tmp/bin/aws" <<'SH'
#!/usr/bin/env bash
printf '%s\n' "$*" >>"$FAKE_DIR/aws"
n=$(cat "$FAKE_DIR/aws-calls" 2>/dev/null || echo 0)
printf '%s\n' $((n + 1)) >"$FAKE_DIR/aws-calls"
read -r -a answers <<<"${FAKE_AWS:-ok}"
((n < ${#answers[@]})) || n=$((${#answers[@]} - 1))
case "${answers[n]}" in
    ok) exit 0 ;;
    # Outlives the 1s attempt bound of the test copy; without the bound it would count as a success.
    slow) /bin/sleep 4; exit 0 ;;
    gone) printf 'An error occurred (ValidationError) when calling the CompleteLifecycleAction operation: No active Lifecycle Action found\n' >&2; exit 254 ;;
    *) printf 'An error occurred (Throttling) when calling the CompleteLifecycleAction operation\n' >&2; exit 254 ;;
esac
SH
printf '#!/usr/bin/env bash\nexit 0\n' >"$life_tmp/bin/sleep"
chmod 0755 "$life_tmp/bin/python3" "$life_tmp/bin/systemctl" "$life_tmp/bin/aws" "$life_tmp/bin/sleep"
# run_agent STATES [ready]: runs the agent to its exit; aws argv lines land in $life_tmp/aws.
run_agent() {
    rm -f "$life_tmp/aws" "$life_tmp/aws-calls" "$life_tmp/polls" "$life_tmp/run/drain-requested" "$life_tmp/run/launch-ready"
    if [[ "${2:-}" == ready ]]; then : >"$life_tmp/run/launch-ready"; fi
    PATH="$life_tmp/bin:$PATH" FAKE_DIR="$life_tmp" FAKE_STATES=$1 \
        FAKE_IDENTITY="${FAKE_IDENTITY_OVERRIDE:-$'i-0123456789abcdef0\nus-east-1'}" \
        SYNAPSE_ASG_LIFECYCLE="${LIFECYCLE-asg}" SYNAPSE_ASG_NAME="${GROUP-syn-staging-execution-worker}" \
        SYNAPSE_ASG_LAUNCH_HOOK=syn-staging-worker-launch-gate SYNAPSE_ASG_TERMINATE_HOOK=syn-staging-worker-drain \
        timeout 20 bash "$life_tmp/asg-lifecycle.sh" 2>"$life_tmp/log"
}
aws_calls() { if [[ -f "$life_tmp/aws" ]]; then wc -l <"$life_tmp/aws"; else echo 0; fi; }
life_fail() { printf 'lifecycle agent: %s\n' "$1" >&2; cat "$life_tmp/log" >&2; exit 1; }
complete_argv() {
    printf 'autoscaling complete-lifecycle-action --region us-east-1 --auto-scaling-group-name syn-staging-execution-worker --lifecycle-hook-name %s --instance-id i-0123456789abcdef0 --lifecycle-action-result CONTINUE --cli-connect-timeout 5 --cli-read-timeout 10' "$1"
}

# Launch gate passed in Pending:Wait, then a scale-in: one launch acknowledgement, the drain request, and
# one termination acknowledgement after the worker stopped.
run_agent 'InService InService Terminated' ready || life_fail 'launch then terminate exited non-zero'
[[ "$(sed -n 1p "$life_tmp/aws")" == "$(complete_argv syn-staging-worker-launch-gate)" ]] || life_fail 'launch acknowledgement argv'
[[ "$(sed -n 2p "$life_tmp/aws")" == "$(complete_argv syn-staging-worker-drain)" ]] || life_fail 'termination acknowledgement argv'
[[ $(aws_calls) == 2 ]] || life_fail 'the launch hook must be acknowledged once'
[[ -e "$life_tmp/run/drain-requested" ]] || life_fail 'no drain request'
# No ready file: the launch hook is never acknowledged.
run_agent 'InService InService InService Terminated' || life_fail 'no ready file exited non-zero'
[[ "$(cat "$life_tmp/aws")" == "$(complete_argv syn-staging-worker-drain)" ]] || life_fail 'launch acknowledged without a passed gate'
# The worker never stops: no acknowledgement; the hook timeout decides.
FAKE_WORKER_AFTER=deactivating run_agent 'Terminated' || life_fail 'stuck worker exited non-zero'
[[ $(aws_calls) == 0 ]] || life_fail 'acknowledged termination while the worker was still stopping'
grep -Fq 'acknowledging nothing' "$life_tmp/log" || life_fail 'stuck worker not logged'
# The worker unit reads inactive but the drain unit has not started: no acknowledgement.
FAKE_DRAIN=activating run_agent 'Terminated' || life_fail 'pending drain exited non-zero'
[[ $(aws_calls) == 0 ]] || life_fail 'acknowledged termination before the drain unit started'
# A worker killed at TimeoutStopSec ends failed; it has stopped all the same.
FAKE_WORKER_AFTER=failed run_agent 'Terminated' || life_fail 'failed worker exited non-zero'
[[ $(aws_calls) == 1 ]] || life_fail 'a worker stopped by SIGKILL must be acknowledged'
# Throttled acknowledgements retry a bounded number of times.
FAKE_AWS='err err err err' run_agent 'Terminated' || life_fail 'throttled acknowledgement exited non-zero'
[[ $(aws_calls) == 3 ]] || life_fail "termination acknowledgement must try 3 times, tried $(aws_calls)"
FAKE_AWS='slow ok' run_agent 'Terminated' || life_fail 'slow acknowledgement exited non-zero'
[[ $(aws_calls) == 2 ]] || life_fail 'an acknowledgement attempt must be cut off at complete_attempt_seconds'
FAKE_AWS='err ok' run_agent 'Terminated' || life_fail 'retried acknowledgement exited non-zero'
[[ $(aws_calls) == 2 ]] || life_fail 'a retried acknowledgement must stop at the first success'
# A launch action that is no longer waiting (ValidationError) ends the launch path; a throttled one retries.
FAKE_AWS='gone ok' run_agent 'InService InService InService Terminated' ready || life_fail 'gone launch exited non-zero'
[[ $(aws_calls) == 2 ]] || life_fail 'a launch action that is gone must not be retried'
grep -Fq '(ValidationError)' "$life_tmp/log" || life_fail 'the ValidationError text must reach the journal'
FAKE_AWS='err ok ok' run_agent 'InService InService InService Terminated' ready || life_fail 'throttled launch exited non-zero'
[[ $(aws_calls) == 3 ]] || life_fail 'a throttled launch acknowledgement must retry once and stop'
# Metadata errors and garbage states are ignored until a valid Terminated arrives.
run_agent 'ERR In;Service Terminated' ready || life_fail 'metadata errors exited non-zero'
[[ "$(cat "$life_tmp/aws")" == "$(complete_argv syn-staging-worker-drain)" ]] || life_fail 'a garbage state was acted on'
# Off by default; bad configuration and bad metadata are refused before any call.
for lifecycle in off ''; do
    LIFECYCLE=$lifecycle run_agent 'Terminated' || life_fail 'disabled agent exited non-zero'
    [[ $(aws_calls) == 0 && ! -e "$life_tmp/run/drain-requested" ]] || life_fail "agent acted with SYNAPSE_ASG_LIFECYCLE='$lifecycle'"
done
for group in 'grp;id' '--help' ''; do
    rc=0
    GROUP=$group run_agent 'Terminated' || rc=$?
    [[ $rc == 2 ]] || life_fail "group name '$group' exited $rc, want 2"
    [[ $(aws_calls) == 0 && ! -e "$life_tmp/run/drain-requested" ]] || life_fail "acted on group name '$group'"
done
for identity in $'i-0123;id\nus-east-1' $'i-0123456789abcdef0\nus-east-1;id' 'i-0123456789abcdef0'; do
    if FAKE_IDENTITY_OVERRIDE=$identity run_agent 'Terminated'; then life_fail "accepted identity '$identity'"; fi
    [[ $(aws_calls) == 0 && ! -e "$life_tmp/run/drain-requested" ]] || life_fail "acted on identity '$identity'"
done

printf '%s\n' 'native worker packaging static checks passed'
