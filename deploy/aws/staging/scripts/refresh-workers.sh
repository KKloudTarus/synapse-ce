#!/usr/bin/env bash
# Roll the native worker group to the latest launch template version (#1816).
#
# terraform apply publishes the version and leaves the group on the one it runs. This starts the refresh
# with that version as its desired configuration, so Auto Scaling saves it on the group only when the
# refresh succeeds, and a rollback, automatic or by hand, returns to the previous version. Every value
# comes from this stack's Terraform outputs; run it from an initialized working directory after apply.
set -euo pipefail

root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)
cd -- "$root"

usage() { printf '%s\n' 'Usage: refresh-workers.sh --confirm-refresh'; }
fail() {
  printf 'refresh-workers: %s\n' "$1" >&2
  exit 1
}
confirmed=false
while (($#)); do
  case "$1" in
    --confirm-refresh) confirmed=true; shift ;;
    *) usage >&2; exit 64 ;;
  esac
done
[[ "$confirmed" == true ]] || { usage >&2; exit 64; }

region=$(terraform output -raw deployment_region)
group=$(terraform output -raw worker_autoscaling_group_name)
alarm=$(terraform output -raw worker_refresh_alarm_name)
desired=$(terraform output -raw worker_refresh_desired_configuration)
preferences=$(terraform output -raw worker_refresh_preferences)
[[ "$region" =~ ^[a-z]{2,4}(-[a-z]+)+-[0-9]+$ ]] || fail "deployment_region is not a region code: ${region}"
[[ "$group" =~ ^[a-z][a-z0-9-]+$ ]] || fail "worker_autoscaling_group_name is not a group name: ${group}"
[[ "$alarm" =~ ^[a-z][a-z0-9-]+$ ]] || fail "worker_refresh_alarm_name is not an alarm name: ${alarm}"

# Auto Scaling refuses to start a refresh whose alarm is ALARM or INSUFFICIENT_DATA. Say why first: the
# alarm reports a host held Pending, which this refresh would wait behind.
state=$(aws cloudwatch describe-alarms --region "$region" --alarm-names "$alarm" --query 'MetricAlarms[0].StateValue' --output text)
[[ "$state" != None ]] || fail "alarm ${alarm} does not exist in ${region}; apply the stack first"
[[ "$state" == OK ]] ||
  fail "alarm ${alarm} is ${state}, not OK; a worker host may be held in Pending. Resolve it, or wait for the alarm to return to OK, then retry"

aws autoscaling start-instance-refresh --region "$region" --auto-scaling-group-name "$group" \
  --strategy Rolling --desired-configuration "$desired" --preferences "$preferences"
printf 'Watch it: aws autoscaling describe-instance-refreshes --region %s --auto-scaling-group-name %s --max-records 1\n' "$region" "$group"
