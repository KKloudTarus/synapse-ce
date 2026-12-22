#!/usr/bin/env bash
set -euo pipefail

root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)
cd -- "$root"

fail() {
  printf 'static check failed: %s\n' "$1" >&2
  exit 1
}

# Detect credential-like literals without inspecting ignored operator variable files.
if perl -ne 'exit 1 if /AKIA[0-9A-Z]{16}|ASIA[0-9A-Z]{16}|(?i:aws_secret_access_key)\s*=\s*"[^"]/' -- ./*.tf; then :; else
  fail "AWS credential-like literal found in Terraform source"
fi

if perl -ne 'exit 1 if /^\s*(?:password|master_password)\s*=\s*"/' -- ./*.tf; then :; else
  fail "hard-coded password found in Terraform source"
fi

if perl -0777 -ne 'while (/output\s+"[^"]*(?:secret|password)[^"]*"\s*\{(.*?)\}/sg) { exit 1 unless $1 =~ /sensitive\s*=\s*true/ } exit 0' -- outputs.tf; then :; else
  fail "secret or password outputs must be explicitly sensitive"
fi

for required in 'manage_master_user_password\s*=\s*true' 'storage_encrypted\s*=\s*true' 'publicly_accessible\s*=\s*false' 'endpoint_public_access\s*=\s*false' 'enable_key_rotation\s*=\s*true' 'block_public_policy\s*=\s*true' 'status\s*=\s*"Enabled"'; do
  perl -0777 -ne "BEGIN { \$found = 0 } \$found = 1 if /$required/; END { exit !\$found }" -- ./*.tf || fail "missing required security control: $required"
done

# #635 data-governance posture: all durable AWS data planes and native worker disks
# use the same rotating customer-managed KMS key. Do not accept provider-default
# encryption here because it would make key ownership and rotation unverifiable.
for required in \
  'resource\s+"aws_ecr_repository"\s+"app".*?encryption_type\s*=\s*"KMS".*?kms_key\s*=\s*aws_kms_key\.staging\.arn' \
  'resource\s+"aws_s3_bucket_server_side_encryption_configuration"\s+"evidence".*?kms_master_key_id\s*=\s*aws_kms_key\.staging\.arn.*?sse_algorithm\s*=\s*"aws:kms"' \
  'resource\s+"aws_db_instance"\s+"postgres".*?storage_encrypted\s*=\s*true.*?kms_key_id\s*=\s*aws_kms_key\.staging\.arn' \
  'resource\s+"aws_imagebuilder_image_recipe"\s+"worker".*?block_device_mapping\s*\{.*?encrypted\s*=\s*true.*?kms_key_id\s*=\s*aws_kms_key\.staging\.arn' \
  'resource\s+"aws_launch_template"\s+"worker".*?encrypted\s*=\s*true.*?kms_key_id\s*=\s*aws_kms_key\.staging\.arn'; do
  perl -0777 -ne "BEGIN { \$found = 0 } \$found = 1 if /$required/s; END { exit !\$found }" -- ./*.tf || fail "missing governed KMS wiring: $required"
done

# This reference stack is deliberately single-region. The provider consumes one validated
# aws_region value, us-east-1 unless the operator chooses another (#1816), and every configured AZ, the
# worker parent image and the runtime secret must belong to that same region. Cross-region
# replication is therefore an explicit separate deployment, never an accidental default.
grep -Fq 'region = var.aws_region' versions.tf || fail "AWS provider must use the governed aws_region variable"
# variable_condition NAME TEXT: the validation condition of variable NAME contains TEXT literally.
variable_condition() {
  perl -0777 -ne 'BEGIN { $want = shift @ARGV } exit !(/variable\s+"'"$1"'"\s*\{(?:(?!\n\}).)*?condition\s*=\s*([^\n]*(?:\n(?!\s*error_message)[^\n]*)*)/s && index($1, $want) >= 0)' "$2" variables.tf
}
perl -0777 -ne 'exit !(/variable\s+"aws_region"\s*\{(?:(?!\n\}).)*?default\s*=\s*"us-east-1"/s)' variables.tf || fail "aws_region must keep us-east-1 as its default"
variable_condition aws_region 'can(regex("^[a-z]{2}(-[a-z]+)+-[0-9]+$", var.aws_region)) && !can(regex("^(cn|us-gov)-|-iso[a-z]*-", var.aws_region))' ||
  fail "aws_region must be validated as a region of the commercial aws partition"
variable_condition availability_zones 'alltrue([for az in var.availability_zones : can(regex("^${var.aws_region}[a-z]$", az))])' ||
  fail "availability zones must remain inside the governed region"
variable_condition worker_parent_image '"^arn:[a-z0-9-]+:imagebuilder:${var.aws_region}:' || fail "the worker parent image ARN must be in the governed region"
variable_condition worker_runtime_secret_arn '"^arn:[a-z0-9-]+:secretsmanager:${var.aws_region}:' || fail "the worker runtime secret must be in the governed region"
if grep -n 'us-east-1' ./*.tf | grep -Ev '^\./variables\.tf:[0-9]+: *(default|error_message) *= '; then
  fail "only the aws_region and availability_zones defaults and examples may name a region"
fi

for required in 'http_tokens\s*=\s*"required"' 'associate_public_ip_address\s*=\s*false' 'encrypted\s*=\s*true' 'AmazonSSMManagedInstanceCore' 'aws_autoscaling_group" "worker' 'aws_imagebuilder_image" "worker' 'referenced_security_group_id\s*=\s*aws_security_group.worker.id' 'aws_security_group" "grant_authority_nlb' 'aws_subnet" "worker' 'AWSServiceRoleForAutoScaling' 'kms:GrantIsForAWSResource'; do
  perl -0777 -ne "BEGIN { \$found = 0 } \$found = 1 if /$required/; END { exit !\$found }" -- ./*.tf || fail "missing native worker control: $required"
done

perl -0777 -ne 'if (/resource\s+"aws_launch_template"\s+"worker"\s*\{(.*?)\n\}/s) { exit 1 if $1 =~ /\bkey_name\s*=/; exit 0 } exit 1' -- worker.tf || fail "worker launch template must exist without an SSH key"
perl -0777 -ne 'if (/resource\s+"aws_security_group"\s+"worker"\s*\{(.*?)\n\}/s) { exit 1 if $1 =~ /\bingress\s*\{/; exit 0 } exit 1' -- worker.tf || fail "worker security group must not declare inbound rules"

grep -Fq 'vpc_zone_identifier       = [for subnet in aws_subnet.worker : subnet.id]' worker.tf || fail "worker ASG must use dedicated private subnets"
grep -Fq 'CapabilityBoundingSet=' worker.tf || fail "AMI conformance must preserve the empty capability set"
grep -Fq 'templatefile("${path.module}/scripts/install-trust-anchor.sh.tftpl"' worker.tf ||
  fail "AMI must use the tested private trust anchor installer"
bash tests/image-trust.sh
# The default bucket and key are provider-computed, so a first-apply mock plan cannot resolve their ARNs.
grep -Eq 'worker_artifact_bucket += var.worker_image_artifact_store == null \? aws_s3_bucket\.evidence\.id :' worker.tf ||
  fail "without an external artifact store, Image Builder must read the staging evidence bucket"
grep -Eq 'worker_artifact_kms_key_arn += var.worker_image_artifact_store == null \? aws_kms_key\.staging\.arn :' worker.tf ||
  fail "without an external artifact store, Image Builder must decrypt with the staging key"
runtime_policy=$(perl -0777 -ne 'print $1 if /data\s+"aws_iam_policy_document"\s+"worker_runtime"\s*\{(.*?)\n\}/s' -- worker-iam.tf)
for resource in 'aws_s3_bucket.evidence.arn' 'aws_kms_key.staging.arn' 'var.worker_runtime_secret_arn'; do
  grep -Fq "$resource" <<<"$runtime_policy" || fail "worker runtime policy must use $resource"
done
if grep -Eq 'worker_artifact_|worker_image_artifact_store' <<<"$runtime_policy"; then
  fail "the external artifact store must grant no permissions to worker hosts"
fi
image_dependencies=$(perl -0777 -ne 'if (/resource\s+"aws_imagebuilder_image"\s+"worker"\s*\{(.*?)\n\}/s) { my $body = $1; print $1 if $body =~ /\n  depends_on\s*=\s*\[([^\]]*)\]/s }' -- worker.tf)
for prerequisite in aws_iam_role_policy.worker_image_builder_artifact aws_iam_role_policy_attachment.worker_image_builder \
  aws_iam_role_policy_attachment.worker_image_builder_ssm aws_route_table_association.private aws_route_table_association.public; do
  grep -Fxq "    ${prerequisite}," <<<"$image_dependencies" ||
    fail "the first worker image build must wait for ${prerequisite}"
done
grep -Fq 'cidrhost(cidr, 4)' locals.tf || fail "grant NLB output must match the fixed private addresses assigned by Helm"

# Bounded restarts (#1559 section 5, AC14): a worker host reports a persistent local failure through
# SetInstanceHealth, allowed on the worker group alone, and its bootstrap turns the report on. The policies
# name the group by its name, which exists before the group does (#1816).
worker_asg_arn='arn:${data.aws_partition.current.partition}:autoscaling:${var.aws_region}:${data.aws_caller_identity.current.account_id}:autoScalingGroup:*:autoScalingGroupName/${local.worker_asg_name}'
grep -Fq "worker_asg_arn = \"${worker_asg_arn}\"" worker.tf || fail "local.worker_asg_arn must name exactly the worker group"
perl -0777 -ne 'exit !(/data\s+"aws_iam_policy_document"\s+"worker_health"\s*\{\s*statement\s*\{(?:(?!\n  \}).)*?actions\s*=\s*\["autoscaling:SetInstanceHealth"\](?:(?!\n  \}).)*?resources\s*=\s*\[local\.worker_asg_arn\]/s)' worker-iam.tf ||
  fail "worker health policy must allow only SetInstanceHealth on the worker group"
perl -0777 -ne 'exit !(/data\s+"aws_iam_policy_document"\s+"worker_lifecycle"\s*\{\s*statement\s*\{(?:(?!\n  \}).)*?actions\s*=\s*\["autoscaling:CompleteLifecycleAction"\](?:(?!\n  \}).)*?resources\s*=\s*\[local\.worker_asg_arn\]/s)' worker-iam.tf ||
  fail "worker lifecycle policy must allow only CompleteLifecycleAction on the worker group"
# grep -q reads a process substitution, not a pipe: under pipefail its early exit could hide a match.
if grep -Fqv 'autoscaling.amazonaws.com' <(grep -n 'autoscaling:' ./*.tf | grep -v 'autoscaling:SetInstanceHealth' |
  grep -v 'autoscaling:CompleteLifecycleAction' | grep -v 'autoscaling:EC2_INSTANCE_' |
  grep -Fv "worker_asg_arn = \"${worker_asg_arn}\""); then
  fail "no autoscaling action other than SetInstanceHealth and CompleteLifecycleAction may be granted"
fi
if grep -Eq 'autoscaling:\*|"autoscaling:(Set|Complete|Record)[A-Za-z]*\*"|RecordLifecycleActionHeartbeat' <(grep -hEv '^\s*#' ./*.tf); then
  fail "autoscaling actions must not be wildcarded, and the worker must not heartbeat a lifecycle hook"
fi
grep -Fq 'SYNAPSE_HOST_HEALTH_REPORT=asg' worker.tf || fail "worker user data must enable the ASG health report"

# Native host lifecycle (#1559 section 5, AC13, AC14).
# hook_setting HOOK KEY: the value KEY takes in local.worker_lifecycle_hooks.HOOK, the one definition of
# each hook.
hook_setting() {
  perl -0777 -ne 'if (/\n  worker_lifecycle_hooks\s*=\s*\{(.*?)\n  \}/s) { my $all = $1; if ($all =~ /\n    '"$1"'\s*=\s*\{(.*?)\n    \}/s) { my $b = $1; print "$1\n" if $b =~ /^\s*'"$2"'\s*=\s*"?([^"\n]*?)"?\s*$/m } }' -- worker.tf
}
# hook_resource NAME KEY: the value KEY takes inside resource aws_autoscaling_lifecycle_hook NAME.
hook_resource() {
  perl -0777 -ne 'if (/resource\s+"aws_autoscaling_lifecycle_hook"\s+"'"$1"'"\s*\{(.*?)\n\}/s) { my $b = $1; print "$1\n" if $b =~ /^\s*'"$2"'\s*=\s*"?([^"\n]*?)"?\s*$/m }' -- worker.tf
}
[[ "$(hook_setting terminate lifecycle_transition)" == autoscaling:EC2_INSTANCE_TERMINATING ]] || fail "worker termination hook must watch EC2_INSTANCE_TERMINATING"
[[ "$(hook_setting terminate default_result)" == CONTINUE ]] || fail "worker termination hook must let termination proceed at its timeout"
[[ "$(hook_setting launch lifecycle_transition)" == autoscaling:EC2_INSTANCE_LAUNCHING ]] || fail "worker launch hook must watch EC2_INSTANCE_LAUNCHING"
[[ "$(hook_setting launch default_result)" == ABANDON ]] || fail "a host whose launch gate never passes must be abandoned"
[[ "$(hook_setting launch name)" == local.worker_launch_hook_name ]] || fail "launch hook name must match the user data"
[[ "$(hook_setting terminate name)" == local.worker_terminate_hook_name ]] || fail "termination hook name must match the user data"
# The standalone hooks carry later changes on a stack that exists; they take every setting from the same
# definition and belong to the worker group.
for pair in launch:worker_launch terminate:worker_terminate; do
  hook=${pair%%:*} resource=${pair#*:}
  [[ "$(hook_resource "$resource" autoscaling_group_name)" == aws_autoscaling_group.worker.name ]] || fail "${resource} must belong to the worker group"
  for key in name lifecycle_transition heartbeat_timeout default_result; do
    [[ "$(hook_resource "$resource" "$key")" == "local.worker_lifecycle_hooks.${hook}.${key}" ]] ||
      fail "${resource}.${key} must come from local.worker_lifecycle_hooks.${hook}"
  done
done
# Both hooks exist before the group's first instance (#1816): the group creates them as initial hooks, a
# change to them never replaces an existing group, and the role holds the lifecycle, health and runtime
# permissions before the group exists, so the first host can complete its launch hook.
# The group's body without comment lines, so commented-out settings cannot satisfy a check.
asg_block=$(perl -0777 -ne 'print $1 if /resource\s+"aws_autoscaling_group"\s+"worker"\s*\{(.*?)\n\}/s' -- worker.tf | grep -Ev '^[[:space:]]*#')
perl -0777 -ne 'exit !(/\n  dynamic\s+"initial_lifecycle_hook"\s*\{\s*for_each\s*=\s*local\.worker_lifecycle_hooks\s*content\s*\{\s*name\s*=\s*initial_lifecycle_hook\.value\.name\s+lifecycle_transition\s*=\s*initial_lifecycle_hook\.value\.lifecycle_transition\s+heartbeat_timeout\s*=\s*initial_lifecycle_hook\.value\.heartbeat_timeout\s+default_result\s*=\s*initial_lifecycle_hook\.value\.default_result\s*\}\s*\}/s)' <<<"$asg_block" ||
  fail "the worker group must create every hook of local.worker_lifecycle_hooks as an initial_lifecycle_hook"
perl -0777 -ne 'exit !(/\n  lifecycle\s*\{[^}]*ignore_changes\s*=\s*\[[^\]]*\binitial_lifecycle_hook\b/s)' <<<"$asg_block" ||
  fail "initial_lifecycle_hook forces a new group; the worker group must ignore later changes to it"
for policy in worker_runtime worker_health worker_lifecycle; do
  perl -0777 -ne 'exit !(/\n  depends_on\s*=\s*\[[^\]]*\baws_iam_role_policy\.'"$policy"'\b/s)' <<<"$asg_block" ||
    fail "the worker group must be created after aws_iam_role_policy.${policy}"
done
if perl -0777 -ne 'exit !(/data\s+"aws_iam_policy_document"\s+"worker_(?:health|lifecycle)"\s*\{(?:(?!\n\}).)*?aws_autoscaling_group\.worker/s)' worker-iam.tf; then
  fail "a policy the first host needs must not wait for the group it acts on"
fi
t_hook=$(hook_setting terminate heartbeat_timeout)
t_launch=$(hook_setting launch heartbeat_timeout)
[[ "$t_hook" =~ ^[0-9]+$ && "$t_launch" =~ ^[0-9]+$ ]] || fail "lifecycle hooks must set a numeric heartbeat_timeout"
((t_hook >= 30 && t_hook <= 7200 && t_launch >= 30 && t_launch <= 7200)) || fail "hook timeouts must stay within the 30s..7200s provider limits"

repo=../../..
go_seconds() { # go_seconds FILE NAME: a "NAME = N * time.Second|Minute" constant, in seconds
  perl -ne 'if (/^\s*(?:const\s+)?'"$2"'\s*=\s*(\d+)\s*\*\s*time\.(Second|Minute)\b/) { print $2 eq "Minute" ? $1 * 60 : $1; exit }' -- "$repo/$1"
}
t_stop=$(sed -n 's/^TimeoutStopSec=\([0-9]*\)s$/\1/p' "$repo/packaging/systemd/synapse-worker.service")
drain=$(go_seconds internal/platform/config/config.go DefaultWorkerDrainTimeout)
cleanup=$(go_seconds internal/platform/config/config.go DefaultWorkerCleanupTimeout)
margin=$(perl -ne 'if (/^const WorkerStopMargin = (\d+) \* time\.Second/) { print $1; exit }' -- "$repo/internal/platform/config/config.go")
agent="$repo/packaging/scripts/asg-lifecycle.sh"
agent_value() { sed -n "s/^readonly $1=\([0-9]*\)\$/\1/p" "$agent"; }
poll=$(agent_value poll_seconds)
imds_timeout=$(agent_value imds_timeout_seconds)
drain_wait=$(agent_value drain_wait_seconds)
attempts=$(agent_value complete_attempts)
attempt_seconds=$(agent_value complete_attempt_seconds)
for value in t_stop drain cleanup margin poll imds_timeout drain_wait attempts attempt_seconds; do
  [[ "${!value}" =~ ^[1-9][0-9]*$ ]] || fail "could not read ${value} for the lifecycle timing chain"
done
# T_hook > agent work > T_stop > D + C + exit margin. The agent's work is one poll and one metadata read
# (token and value) to see the state, the wait for the worker unit, and every acknowledgement attempt with
# its 1s kill grace and the 1s pause after it.
grep -Fq 'timeout --kill-after=1 "$complete_attempt_seconds" aws autoscaling complete-lifecycle-action' "$agent" ||
  fail "the agent must bound each acknowledgement attempt with complete_attempt_seconds"
((drain + cleanup + margin <= t_stop)) || fail "D + C + margin (${drain}+${cleanup}+${margin}s) must fit in T_stop=${t_stop}s"
((drain_wait > t_stop)) || fail "the agent's drain wait ${drain_wait}s must outlast T_stop=${t_stop}s"
agent_work=$((poll + 2 * imds_timeout + drain_wait + attempts * (attempt_seconds + 2)))
((t_hook > agent_work)) || fail "T_hook=${t_hook}s must exceed the agent's worst case ${agent_work}s"
# The launch hook covers one worker start at its slowest: the database wait and one attempt, the object
# store wait and one attempt (the same budget), the launch gate, and 300s for boot, the runtime secret and
# the sandbox conformance unit.
db_wait=$(go_seconds internal/platform/config/worker_restart.go DefaultWorkerDBWaitTimeout)
db_attempt=$(go_seconds cmd/synapse-worker/restart_policy.go databaseAttemptTimeout)
gate=$(perl -ne 'if (/^const launchGateTimeout = (\d+) \* time\.Minute/) { print $1 * 60; exit }' -- "$repo/cmd/synapse-worker/launch_gate.go")
for value in db_wait db_attempt gate; do
  [[ "${!value}" =~ ^[1-9][0-9]*$ ]] || fail "could not read ${value} for the launch hook budget"
done
grep -Fq 'waitForShared(ctx, newDBWait(cfg.WorkerDBWaitTimeout), "object store"' "$repo/cmd/synapse-worker/main.go" ||
  fail "the object store wait changed; recompute the launch hook budget"
((t_launch >= 2 * (db_wait + db_attempt) + gate + 300)) ||
  fail "launch hook timeout ${t_launch}s must cover two ${db_wait}s shared-dependency waits with ${db_attempt}s attempts, the ${gate}s gate and 300s boot"
wait_capacity=$(sed -n 's/^ *wait_for_capacity_timeout *= *"\([0-9]*\)m"$/\1/p' worker.tf)
[[ "$wait_capacity" =~ ^[0-9]+$ ]] && ((wait_capacity * 60 > t_launch)) ||
  fail "wait_for_capacity_timeout must outlast the ${t_launch}s launch hook"

# Launch before terminate: refresh and health replacement keep 100% of the desired capacity healthy and
# may surge above it, and the group has headroom for the surge.
body=$(perl -0777 -ne 'print $1 if /instance_maintenance_policy\s*\{(.*?)\n  \}/s' <<<"$asg_block")
min=$(sed -n 's/^ *min_healthy_percentage *= *\([0-9]*\)$/\1/p' <<<"$body")
max=$(sed -n 's/^ *max_healthy_percentage *= *\([0-9]*\)$/\1/p' <<<"$body")
[[ "$min" == 100 ]] || fail "instance_maintenance_policy must keep min_healthy_percentage = 100"
[[ "$max" =~ ^[0-9]+$ ]] && ((max > 100 && max <= 200)) || fail "instance_maintenance_policy must surge with 100 < max_healthy_percentage <= 200"
# refresh_setting KEY: the value KEY takes in local.worker_refresh_preferences.
refresh_setting() {
  perl -0777 -ne 'if (/\n  worker_refresh_preferences\s*=\s*\{(.*?)\n  \}/s) { my $b = $1; print "$1\n" if $b =~ /^\s*'"$1"'\s*=\s*"?([^"\n]*?)"?\s*$/m }' -- worker.tf
}
[[ "$(refresh_setting MinHealthyPercentage)" == 100 ]] || fail "the worker refresh must keep MinHealthyPercentage = 100"
max=$(refresh_setting MaxHealthyPercentage)
[[ "$max" =~ ^[0-9]+$ ]] && ((max > 100 && max <= 200)) || fail "the worker refresh must surge with 100 < MaxHealthyPercentage <= 200"

# Refresh rollback (#1816). The provider updates the group's launch template before it starts a refresh,
# so the rollback of a refresh it starts returns to the new version. The group therefore ignores
# launch_template and has no instance_refresh block, and scripts/refresh-workers.sh starts the refresh
# with the latest version as its desired configuration, auto rollback, and an alarm that fails a refresh
# whose new host stays Pending.
if grep -Eq '^ *instance_refresh *\{' <<<"$asg_block"; then
  fail "the provider must not start worker refreshes: it saves the new template first, so a rollback cannot restore the old one"
fi
perl -0777 -ne 'exit !(/\n  lifecycle\s*\{.*?ignore_changes\s*=\s*\[[^\]]*\blaunch_template\[0\]\.version\b/s)' <<<"$asg_block" ||
  fail "the worker group must keep its launch template version until a refresh succeeds (ignore_changes)"
[[ "$(refresh_setting AutoRollback)" == true ]] || fail "the worker refresh must roll back by itself"
[[ "$(refresh_setting AlarmSpecification)" == '{ Alarms = [aws_cloudwatch_metric_alarm.worker_refresh_stalled.alarm_name] }' ]] ||
  fail "the worker refresh must fail on the stalled-refresh alarm"
[[ "$(refresh_setting SkipMatching)" == true ]] || fail "the worker refresh must skip hosts that already run the template"
perl -0777 -ne 'exit !(/\n  worker_refresh_desired_configuration\s*=\s*\{\s*LaunchTemplate\s*=\s*\{\s*LaunchTemplateId\s*=\s*aws_launch_template\.worker\.id\s+Version\s*=\s*tostring\(aws_launch_template\.worker\.latest_version\)\s*\}\s*\}/s)' worker.tf ||
  fail "the worker refresh must target the latest version of the worker launch template"
for name in desired_configuration preferences; do
  grep -Fq "value       = jsonencode(local.worker_refresh_${name})" outputs.tf || fail "outputs.tf must publish worker_refresh_${name}"
done
grep -Fq 'value       = aws_cloudwatch_metric_alarm.worker_refresh_stalled.alarm_name' outputs.tf || fail "outputs.tf must publish worker_refresh_alarm_name"
grep -Fq 'enabled_metrics     = ["GroupPendingInstances"]' <<<"$asg_block" && grep -Fq 'metrics_granularity = "1Minute"' <<<"$asg_block" ||
  fail "the worker group must publish GroupPendingInstances every minute for the refresh alarm"
# alarm_setting KEY: the value KEY takes in the stalled-refresh alarm.
alarm_setting() {
  perl -0777 -ne 'if (/resource\s+"aws_cloudwatch_metric_alarm"\s+"worker_refresh_stalled"\s*\{(.*?)\n\}/s) { my $b = $1; print "$1\n" if $b =~ /^\s*'"$1"'\s*=\s*"?([^"\n]*?)"?\s*$/m }' -- worker.tf
}
for pair in namespace=AWS/AutoScaling metric_name=GroupPendingInstances 'dimensions={ AutoScalingGroupName = local.worker_asg_name }' \
  statistic=Minimum comparison_operator=GreaterThanOrEqualToThreshold threshold=1 treat_missing_data=notBreaching; do
  [[ "$(alarm_setting "${pair%%=*}")" == "${pair#*=}" ]] || fail "the stalled-refresh alarm must set ${pair}"
done
period=$(alarm_setting period)
periods=$(alarm_setting evaluation_periods)
[[ "$period" =~ ^[0-9]+$ && "$periods" =~ ^[0-9]+$ && "$(alarm_setting datapoints_to_alarm)" == "$periods" ]] ||
  fail "the stalled-refresh alarm must need every datapoint of its window"
# The window outlasts a start that waits out one shared dependency, so such a refresh is not rolled back,
# and ends at least 600s before the launch hook abandons the host, so the alarm acts while the host is
# still held. After an abandon the group launches a new host and the window starts again.
window=$((period * periods))
((window > db_wait + db_attempt + gate + 300)) ||
  fail "the stalled-refresh window ${window}s must outlast one ${db_wait}s dependency wait, a ${db_attempt}s attempt, the ${gate}s gate and 300s boot"
((window + 600 <= t_launch)) || fail "the stalled-refresh window ${window}s must end 600s before the ${t_launch}s launch hook"

# scripts/refresh-workers.sh, run against stub terraform and aws commands.
refresh_tmp=$(mktemp -d)
trap 'rm -rf -- "$refresh_tmp"' EXIT
mkdir -p "$refresh_tmp/bin"
cat >"$refresh_tmp/bin/terraform" <<'STUB'
#!/usr/bin/env bash
[[ "$1 $2" == 'output -raw' ]] || exit 90
[[ "$3" != "${REFRESH_STUB_MISSING_OUTPUT-}" ]] || exit 1
case "$3" in
  deployment_region) printf '%s' "${REFRESH_STUB_REGION-ap-southeast-1}" ;;
  worker_autoscaling_group_name) printf '%s' syn-staging-execution-worker ;;
  worker_refresh_alarm_name) printf '%s' syn-staging-worker-refresh-stalled ;;
  worker_refresh_desired_configuration) printf '%s' '{"LaunchTemplate":{"LaunchTemplateId":"lt-0123456789abcdef0","Version":"7"}}' ;;
  worker_refresh_preferences) printf '%s' '{"AutoRollback":true}' ;;
  *) exit 91 ;;
esac
STUB
cat >"$refresh_tmp/bin/aws" <<'STUB'
#!/usr/bin/env bash
printf '%s\n' "$*" >>"$REFRESH_STUB_LOG"
[[ "$1 $2" != 'cloudwatch describe-alarms' ]] || printf '%s\n' "$REFRESH_STUB_ALARM_STATE"
STUB
chmod +x "$refresh_tmp/bin/terraform" "$refresh_tmp/bin/aws"
run_refresh() { # run_refresh ALARM_STATE ARGS...: the script's exit status; aws calls land in aws.log, stderr in err
  local state=$1
  shift
  : >"$refresh_tmp/aws.log"
  PATH="$refresh_tmp/bin:$PATH" REFRESH_STUB_LOG="$refresh_tmp/aws.log" REFRESH_STUB_ALARM_STATE="$state" \
    bash scripts/refresh-workers.sh "$@" >/dev/null 2>"$refresh_tmp/err"
}
describe='cloudwatch describe-alarms --region ap-southeast-1 --alarm-names syn-staging-worker-refresh-stalled --query MetricAlarms[0].StateValue --output text'
start='autoscaling start-instance-refresh --region ap-southeast-1 --auto-scaling-group-name syn-staging-execution-worker --strategy Rolling --desired-configuration {"LaunchTemplate":{"LaunchTemplateId":"lt-0123456789abcdef0","Version":"7"}} --preferences {"AutoRollback":true}'
status=0
run_refresh OK || status=$?
[[ "$status" == 64 && ! -s "$refresh_tmp/aws.log" ]] || fail "refresh-workers.sh must refuse to run without --confirm-refresh"
status=0
run_refresh INSUFFICIENT_DATA --confirm-refresh || status=$?
[[ "$status" == 1 && "$(<"$refresh_tmp/aws.log")" == "$describe" ]] || fail "refresh-workers.sh must not start a refresh while its alarm is not OK"
status=0
run_refresh None --confirm-refresh || status=$?
[[ "$status" == 1 && "$(<"$refresh_tmp/aws.log")" == "$describe" ]] && grep -Fq 'does not exist in ap-southeast-1' "$refresh_tmp/err" ||
  fail "refresh-workers.sh must not start a refresh without its alarm, and must say the alarm is missing"
# A failed or malformed Terraform output stops the script before any AWS call.
status=0
REFRESH_STUB_MISSING_OUTPUT=worker_refresh_preferences run_refresh OK --confirm-refresh || status=$?
[[ "$status" != 0 && ! -s "$refresh_tmp/aws.log" ]] || fail "refresh-workers.sh must stop before any AWS call when a Terraform output fails"
status=0
REFRESH_STUB_REGION='ap-southeast-1 --profile x' run_refresh OK --confirm-refresh || status=$?
[[ "$status" == 1 && ! -s "$refresh_tmp/aws.log" ]] || fail "refresh-workers.sh must refuse a malformed region output"
run_refresh OK --confirm-refresh || fail "refresh-workers.sh failed with the alarm OK"
[[ "$(<"$refresh_tmp/aws.log")" == "$describe"$'\n'"$start" ]] ||
  fail "refresh-workers.sh must start the refresh with the Terraform desired configuration and preferences; it ran: $(<"$refresh_tmp/aws.log")"
grep -Fq 'name                      = local.worker_asg_name' worker.tf || fail "the worker group must take its name from local.worker_asg_name"
perl -0777 -ne 'exit !(/variable\s+"worker_max_size"\s*\{.*?var\.worker_desired_size\s*<\s*var\.worker_max_size/s)' variables.tf ||
  fail "worker_max_size must stay above worker_desired_size for replacement headroom"
for line in 'SYNAPSE_ASG_LIFECYCLE=asg' 'SYNAPSE_ASG_NAME=${local.worker_asg_name}' 'SYNAPSE_ASG_LAUNCH_HOOK=${local.worker_launch_hook_name}' \
  'SYNAPSE_ASG_TERMINATE_HOOK=${local.worker_terminate_hook_name}' 'systemctl enable --now synapse-asg-lifecycle.service'; do
  grep -Fq "$line" worker.tf || fail "worker user data must carry ${line}"
done

# Host role (#1559 section 6): one validated variable chooses it, execution by default, and the user data
# hands it to the runtime renderer through bootstrap.env.
perl -0777 -ne 'exit !(/variable\s+"worker_profile"\s*\{(?:(?!\n\}).)*?default\s*=\s*"execution"(?:(?!\n\}).)*?condition\s*=\s*contains\(\["execution",\s*"all"\],\s*var\.worker_profile\)/s)' variables.tf ||
  fail "worker_profile must default to execution and accept only execution or all"
grep -Fq 'SYNAPSE_WORKER_PROFILE=${var.worker_profile}' worker.tf || fail "worker user data must carry the worker_profile role"
if grep -En 'SYNAPSE_(WORKER_PROFILE|SINGLETON_OWNER)=[A-Za-z]' ./*.tf; then
  fail "the host role must come from var.worker_profile, never a literal"
fi
grep -Fq 'role_owners = {"execution": "control", "all": "legacy"}' "$repo/packaging/scripts/render-worker-runtime-env.sh" ||
  fail "the runtime renderer must accept the same roles as worker_profile"

# Captured source store (#1559 section 3): one validated variable, empty by default so worker.env keeps
# charge, handed to the renderer through bootstrap.env, which accepts the same values.
perl -0777 -ne 'exit !(/variable\s+"worker_project_source_store"\s*\{(?:(?!\n\}).)*?default\s*=\s*""(?:(?!\n\}).)*?condition\s*=\s*contains\(\["",\s*"object",\s*"local"\],\s*var\.worker_project_source_store\)/s)' variables.tf ||
  fail "worker_project_source_store must default to empty and accept only object, local or empty"
grep -Fq 'SYNAPSE_PROJECT_SOURCE_STORE=${var.worker_project_source_store}' worker.tf ||
  fail "worker user data must carry worker_project_source_store"
if grep -En 'SYNAPSE_PROJECT_SOURCE_STORE=[A-Za-z]' ./*.tf; then
  fail "the host source store must come from var.worker_project_source_store, never a literal"
fi
grep -Fq 'source_stores = {"local", "object"}' "$repo/packaging/scripts/render-worker-runtime-env.sh" ||
  fail "the runtime renderer must accept the same source stores as worker_project_source_store"

printf '%s\n' 'static security and data-governance checks passed'
