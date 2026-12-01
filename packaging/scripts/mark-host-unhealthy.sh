#!/usr/bin/env bash
# Sets this EC2 instance Unhealthy in its Auto Scaling group after a local Synapse unit failed for good
# (#1559 section 5, AC14). synapse-host-unhealthy@.service runs it from OnFailure= with the failed
# unit's name. Every external command takes an argv array; no input reaches a shell string.
set -euo pipefail

log() {
    printf 'mark-host-unhealthy: %s\n' "$*" >&2
}

# The worker exits with this status when its database or object store stayed unreachable for the whole
# startup wait (exitSharedDependency in cmd/synapse-worker). A shared outage must not replace the host.
readonly shared_dependency_status=75

unit=${1:-}
case "$unit" in
    synapse-worker | synapse-egress-broker) policy=start-limit ;;
    synapse-worker-sandbox-check) policy=any-failure ;;
    *)
        log "refusing unknown unit '${unit}'"
        exit 2
        ;;
esac

prop() {
    systemctl show --property="$1" --value -- "${unit}.service"
}
result=$(prop Result)
status=$(prop ExecMainStatus)
active=$(prop ActiveState)
sub=$(prop SubState)
restarts=$(prop NRestarts)
burst=$(prop StartLimitBurst)
log "${unit}.service failed: state=${active}/${sub} result=${result} last_exit_status=${status} restarts=${restarts} start_limit_burst=${burst}"

# OnFailure= runs this hook after every failed run, the ones Restart=on-failure retries included, and
# systemd keeps the last run's Result (exit-code, signal, ...) when it refuses a start at the limit. So
# the final failure is told apart by state, not by Result: the unit is failed/failed instead of
# activating/auto-restart.
if [[ "$active" != failed || "$sub" != failed ]]; then
    log "state ${active}/${sub} is not a final failure; the host stays in service"
    exit 0
fi

case "$policy" in
    start-limit)
        # A failed unit that never restarted failed outside a restart loop, for example a stop that timed
        # out. NRestarts is not compared with StartLimitBurst: the start limit counts every start in its
        # interval, the boot start and a manual start or restart included, while NRestarts counts only the
        # automatic restarts since the last manual start. A loop that begins within 30 minutes of such a
        # start hits the limit with fewer restarts than the burst; the AWS drill on systemd 252 refused the
        # fourth start after a manual restart with NRestarts=3 (#1559).
        if [[ ! "$restarts" =~ ^[0-9]+$ ]] || ((restarts < 1)); then
            log "${restarts} restarts is not a restart loop; the host stays in service"
            exit 0
        fi
        # NRestarts also counts across start-limit windows, so a stop that failed (a stuck run, a stop
        # timeout) after old restarts leaves failed/failed with restarts as well. A refused start enters
        # inactive RestartSec (5s) after the last run exited; a stop enters it at once. Require at least
        # 1s between the two. A stop during the RestartSec wait leaves inactive/dead, not failed.
        exited=$(prop ExecMainExitTimestampMonotonic)
        inactive=$(prop InactiveEnterTimestampMonotonic)
        if [[ ! "$exited" =~ ^[0-9]+$ || ! "$inactive" =~ ^[0-9]+$ ]] || ((inactive - exited < 1000000)); then
            log "the unit failed as the last run exited, not at a refused restart; the host stays in service"
            exit 0
        fi
        if [[ "$status" == "$shared_dependency_status" ]]; then
            log "the last exit was a shared dependency outage (status ${status}); the host stays in service"
            exit 0
        fi
        ;;
    any-failure)
        if [[ "$result" == success ]]; then
            log "${unit}.service succeeded; nothing to report"
            exit 0
        fi
        ;;
esac

if [[ "${SYNAPSE_HOST_HEALTH_REPORT:-off}" != asg ]]; then
    log "SYNAPSE_HOST_HEALTH_REPORT is not asg; reporting nothing"
    exit 0
fi

# IMDSv2 only: a session token first, then the instance identity. Proxies are bypassed so the metadata
# request never leaves the host.
identity=$(python3 -I - <<'PY'
import urllib.request

opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
base = "http://169.254.169.254/latest"
token_request = urllib.request.Request(
    base + "/api/token", method="PUT", headers={"X-aws-ec2-metadata-token-ttl-seconds": "60"}
)
token = opener.open(token_request, timeout=5).read().decode("ascii")


def get(path):
    request = urllib.request.Request(base + "/meta-data/" + path, headers={"X-aws-ec2-metadata-token": token})
    return opener.open(request, timeout=5).read().decode("ascii").strip()


print(get("instance-id"), get("placement/region"))
PY
)
read -r instance_id region <<<"$identity"
if [[ ! "$instance_id" =~ ^i-[0-9a-f]{8,17}$ ]]; then
    log "instance metadata returned an invalid instance id"
    exit 1
fi
if [[ ! "$region" =~ ^[a-z]{2}(-[a-z]+)+-[0-9]$ ]]; then
    log "instance metadata returned an invalid region"
    exit 1
fi

# The grace period would swallow a failure in the first minutes after launch, which is when the launch
# gate and the conformance suite run.
aws autoscaling set-instance-health \
    --region "$region" \
    --instance-id "$instance_id" \
    --health-status Unhealthy \
    --no-should-respect-grace-period
log "set ${instance_id} Unhealthy in its Auto Scaling group after ${unit}.service failed"
