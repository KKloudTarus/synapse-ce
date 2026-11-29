#!/usr/bin/env bash
# Answers this EC2 instance's Auto Scaling lifecycle hooks (#1559 section 5, AC13, AC14).
# synapse-asg-lifecycle.service runs it as the unprivileged synapse-lifecycle user.
#
# Launch: the instance waits in Pending:Wait until the worker's launch gate passed and wrote
# /run/synapse/launch-ready; the script then completes the launch hook with CONTINUE. A host whose gate
# never passes is abandoned at the hook timeout, so an instance refresh keeps the old capacity.
#
# Termination: once IMDSv2 reports the target lifecycle state Terminated, the script creates the drain
# request file. synapse-worker-drain.path then starts synapse-worker-drain.service, which conflicts with
# synapse-worker.service, so systemd stops the worker under its drain contract (stop claims, drain up to
# D, clean up within C, exit by the 85s deadline, SIGKILL at TimeoutStopSec=90s). The script completes
# the termination hook with CONTINUE only after the worker unit is inactive. It sends no heartbeat, so
# the hook never extends a run; when the worker does not stop in time it acknowledges nothing and the
# hook timeout lets the termination proceed.
#
# Every external command takes an argv array; no input reaches a shell string.
set -euo pipefail

log() {
    printf 'asg-lifecycle: %s\n' "$*" >&2
}

# Seconds between two target lifecycle state reads.
readonly poll_seconds=5
# Bound on each instance metadata request; a read takes a token and then the value.
readonly imds_timeout_seconds=2
# How long the termination path waits for the worker to stop: TimeoutStopSec=90s plus 15s for the final
# SIGKILL and the unit to settle. Wall-clock bound, polled once a second.
readonly drain_wait_seconds=105
# Acknowledgements: termination attempts, and the bound on each attempt, enforced with timeout(1), which
# sends SIGKILL 1s after SIGTERM. The CLI's own connect and read timeouts do not cover DNS or credentials.
readonly complete_attempts=3
readonly complete_attempt_seconds=20
readonly launch_ready_file=/run/synapse/launch-ready
readonly drain_request=/run/synapse-lifecycle/drain-requested
readonly worker_unit=synapse-worker.service
readonly drain_unit=synapse-worker-drain.service

if [[ "${SYNAPSE_ASG_LIFECYCLE:-off}" != asg ]]; then
    log "SYNAPSE_ASG_LIFECYCLE is not asg; answering no lifecycle hook"
    exit 0
fi

# Auto Scaling group and hook names come from the root-owned bootstrap.env.
name_pattern='^[A-Za-z0-9][A-Za-z0-9._-]{0,254}$'
group=${SYNAPSE_ASG_NAME:-}
launch_hook=${SYNAPSE_ASG_LAUNCH_HOOK:-}
terminate_hook=${SYNAPSE_ASG_TERMINATE_HOOK:-}
for setting in group launch_hook terminate_hook; do
    if [[ ! "${!setting}" =~ $name_pattern ]]; then
        log "invalid or missing ${setting//_/ } name in bootstrap.env"
        exit 2
    fi
done

# imds PATH...: one line per metadata path, empty for a path IMDS does not serve (404). IMDSv2 only: a
# session token first. Proxies are bypassed so the request never leaves the host.
imds() {
    python3 -I - "$imds_timeout_seconds" "$@" <<'PY'
import sys
import urllib.error
import urllib.request

opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
base = "http://169.254.169.254/latest"
timeout = int(sys.argv[1])
token_request = urllib.request.Request(
    base + "/api/token", method="PUT", headers={"X-aws-ec2-metadata-token-ttl-seconds": "60"}
)
token = opener.open(token_request, timeout=timeout).read().decode("ascii")
values = []
for path in sys.argv[2:]:
    request = urllib.request.Request(base + "/meta-data/" + path, headers={"X-aws-ec2-metadata-token": token})
    try:
        values.append(opener.open(request, timeout=timeout).read().decode("ascii").strip())
    except urllib.error.HTTPError as err:
        if err.code != 404:
            raise
        values.append("")
print("\n".join(values))
PY
}

identity=$(imds instance-id placement/region) || {
    log "instance metadata unreachable"
    exit 1
}
{
    read -r instance_id || true
    read -r region || true
} <<<"$identity"
if [[ ! "$instance_id" =~ ^i-[0-9a-f]{8,17}$ ]]; then
    log "instance metadata returned an invalid instance id"
    exit 1
fi
if [[ ! "$region" =~ ^[a-z]{2}(-[a-z]+)+-[0-9]$ ]]; then
    log "instance metadata returned an invalid region"
    exit 1
fi

# complete HOOK: 0 acknowledged, 2 no action is waiting on HOOK (ValidationError), 1 any other error.
complete() {
    local out
    if out=$(timeout --kill-after=1 "$complete_attempt_seconds" aws autoscaling complete-lifecycle-action \
        --region "$region" \
        --auto-scaling-group-name "$group" \
        --lifecycle-hook-name "$1" \
        --instance-id "$instance_id" \
        --lifecycle-action-result CONTINUE \
        --cli-connect-timeout 5 \
        --cli-read-timeout 10 2>&1); then
        return 0
    fi
    if [[ "$out" == *'(ValidationError)'* ]]; then
        # Also what a misnamed hook answers, so the text goes to the journal.
        log "complete-lifecycle-action for $1: ${out:0:300}"
        return 2
    fi
    log "complete-lifecycle-action for $1 failed: ${out:0:300}"
    return 1
}

unit_state() {
    systemctl show --property=ActiveState --value -- "$1"
}

acknowledge_termination() {
    local attempt rc
    for ((attempt = 1; attempt <= complete_attempts; attempt++)); do
        rc=0
        complete "$terminate_hook" || rc=$?
        case "$rc" in
            0)
                log "completed ${terminate_hook} with CONTINUE"
                return 0
                ;;
            2)
                log "no termination action is waiting; nothing to acknowledge"
                return 0
                ;;
        esac
        sleep 1
    done
    log "termination hook not acknowledged; its timeout lets the termination proceed"
}

terminate() {
    log "${instance_id} is terminating: requesting the worker drain"
    : >"$drain_request"
    local i worker=unknown drain=unknown deadline=$((SECONDS + drain_wait_seconds))
    for ((i = 0; i < drain_wait_seconds && SECONDS < deadline; i++)); do
        worker=$(unit_state "$worker_unit") || worker=unknown
        drain=$(unit_state "$drain_unit") || drain=unknown
        # systemd starts the drain unit only after it finished stopping the worker. The worker unit leaves
        # the stop (inactive, or failed after SIGKILL) when its cgroup is empty, or one TimeoutStopSec after
        # the final SIGKILL, which is past this wait.
        if [[ "$drain" == active && ("$worker" == inactive || "$worker" == failed) ]]; then
            log "worker stopped (${worker}); acknowledging the termination hook"
            acknowledge_termination
            return 0
        fi
        sleep 1
    done
    log "worker still ${worker} after ${drain_wait_seconds}s; acknowledging nothing, the hook timeout lets the termination proceed"
}

launch_pending=1
while :; do
    # The state is only compared with literals, never logged or passed on; an error reads as no state.
    state=$(imds autoscaling/target-lifecycle-state) || state=
    if [[ "$state" == Terminated ]]; then
        terminate
        exit 0
    fi
    # The target state is InService both in Pending:Wait and in service; a launch action that is no
    # longer waiting answers ValidationError, which ends the launch path too.
    if ((launch_pending)) && [[ "$state" == InService && -e "$launch_ready_file" ]]; then
        rc=0
        complete "$launch_hook" || rc=$?
        case "$rc" in
            0)
                log "launch gate passed; completed ${launch_hook} with CONTINUE"
                launch_pending=0
                ;;
            2)
                log "launch gate passed; no launch action is waiting"
                launch_pending=0
                ;;
        esac
    fi
    sleep "$poll_seconds"
done
