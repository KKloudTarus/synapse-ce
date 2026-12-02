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
# aws_region value and every configured AZ must belong to that same region. Cross-region
# replication is therefore an explicit separate deployment, never an accidental default.
grep -Fq 'region = var.aws_region' versions.tf || fail "AWS provider must use the governed aws_region variable"
perl -0777 -ne 'exit !(/variable\s+"aws_region"\s*\{.*?condition\s*=\s*var\.aws_region\s*==\s*"us-east-1"/s)' variables.tf || fail "staging aws_region must remain explicitly constrained"
perl -0777 -ne 'exit !(/variable\s+"availability_zones"\s*\{.*?startswith\(az,\s*"us-east-1"\)/s)' variables.tf || fail "availability zones must remain inside the governed region"

for required in 'http_tokens\s*=\s*"required"' 'associate_public_ip_address\s*=\s*false' 'encrypted\s*=\s*true' 'AmazonSSMManagedInstanceCore' 'aws_autoscaling_group" "worker' 'aws_imagebuilder_image" "worker' 'referenced_security_group_id\s*=\s*aws_security_group.worker.id' 'aws_security_group" "grant_authority_nlb' 'aws_subnet" "worker' 'AWSServiceRoleForAutoScaling' 'kms:GrantIsForAWSResource'; do
  perl -0777 -ne "BEGIN { \$found = 0 } \$found = 1 if /$required/; END { exit !\$found }" -- ./*.tf || fail "missing native worker control: $required"
done

perl -0777 -ne 'if (/resource\s+"aws_launch_template"\s+"worker"\s*\{(.*?)\n\}/s) { exit 1 if $1 =~ /\bkey_name\s*=/; exit 0 } exit 1' -- worker.tf || fail "worker launch template must exist without an SSH key"
perl -0777 -ne 'if (/resource\s+"aws_security_group"\s+"worker"\s*\{(.*?)\n\}/s) { exit 1 if $1 =~ /\bingress\s*\{/; exit 0 } exit 1' -- worker.tf || fail "worker security group must not declare inbound rules"

grep -Fq 'vpc_zone_identifier       = [for subnet in aws_subnet.worker : subnet.id]' worker.tf || fail "worker ASG must use dedicated private subnets"
grep -Fq 'CapabilityBoundingSet=' worker.tf || fail "AMI conformance must preserve the empty capability set"
grep -Fq 'update-ca-trust extract' worker.tf || fail "AMI must install the pinned private trust anchor"
grep -Fq 'worker_trust_anchor_sha256' worker.tf || fail "AMI must verify the private trust anchor digest"
grep -Fq 'cidrhost(cidr, 4)' locals.tf || fail "grant NLB output must match the fixed private addresses assigned by Helm"

# Bounded restarts (#1559 section 5, AC14): a worker host reports a persistent local failure through
# SetInstanceHealth, allowed on the worker group alone, and its bootstrap turns the report on.
perl -0777 -ne 'exit !(/data\s+"aws_iam_policy_document"\s+"worker_health"\s*\{\s*statement\s*\{(?:(?!\n  \}).)*?actions\s*=\s*\["autoscaling:SetInstanceHealth"\](?:(?!\n  \}).)*?resources\s*=\s*\[aws_autoscaling_group\.worker\.arn\]/s)' worker-iam.tf ||
  fail "worker health policy must allow only SetInstanceHealth on the worker group"
perl -0777 -ne 'exit !(/data\s+"aws_iam_policy_document"\s+"worker_lifecycle"\s*\{\s*statement\s*\{(?:(?!\n  \}).)*?actions\s*=\s*\["autoscaling:CompleteLifecycleAction"\](?:(?!\n  \}).)*?resources\s*=\s*\[aws_autoscaling_group\.worker\.arn\]/s)' worker-iam.tf ||
  fail "worker lifecycle policy must allow only CompleteLifecycleAction on the worker group"
if grep -n 'autoscaling:' ./*.tf | grep -v 'autoscaling:SetInstanceHealth' | grep -v 'autoscaling:CompleteLifecycleAction' |
  grep -v 'autoscaling:EC2_INSTANCE_' | grep -Fqv 'autoscaling.amazonaws.com'; then
  fail "no autoscaling action other than SetInstanceHealth and CompleteLifecycleAction may be granted"
fi
if grep -hEv '^\s*#' ./*.tf | grep -Eq 'autoscaling:\*|"autoscaling:(Set|Complete|Record)[A-Za-z]*\*"|RecordLifecycleActionHeartbeat'; then
  fail "autoscaling actions must not be wildcarded, and the worker must not heartbeat a lifecycle hook"
fi
grep -Fq 'SYNAPSE_HOST_HEALTH_REPORT=asg' worker.tf || fail "worker user data must enable the ASG health report"

# Native host lifecycle (#1559 section 5, AC13, AC14).
# hook_setting NAME KEY: the value KEY takes inside resource aws_autoscaling_lifecycle_hook NAME.
hook_setting() {
  perl -0777 -ne 'if (/resource\s+"aws_autoscaling_lifecycle_hook"\s+"'"$1"'"\s*\{(.*?)\n\}/s) { my $b = $1; print "$1\n" if $b =~ /^\s*'"$2"'\s*=\s*"?([^"\n]*?)"?\s*$/m }' -- worker.tf
}
[[ "$(hook_setting worker_terminate lifecycle_transition)" == autoscaling:EC2_INSTANCE_TERMINATING ]] || fail "worker termination hook must watch EC2_INSTANCE_TERMINATING"
[[ "$(hook_setting worker_terminate default_result)" == CONTINUE ]] || fail "worker termination hook must let termination proceed at its timeout"
[[ "$(hook_setting worker_terminate autoscaling_group_name)" == aws_autoscaling_group.worker.name ]] || fail "termination hook must belong to the worker group"
[[ "$(hook_setting worker_launch lifecycle_transition)" == autoscaling:EC2_INSTANCE_LAUNCHING ]] || fail "worker launch hook must watch EC2_INSTANCE_LAUNCHING"
[[ "$(hook_setting worker_launch default_result)" == ABANDON ]] || fail "a host whose launch gate never passes must be abandoned"
[[ "$(hook_setting worker_launch autoscaling_group_name)" == aws_autoscaling_group.worker.name ]] || fail "launch hook must belong to the worker group"
t_hook=$(hook_setting worker_terminate heartbeat_timeout)
t_launch=$(hook_setting worker_launch heartbeat_timeout)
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
asg_block=$(perl -0777 -ne 'print $1 if /resource\s+"aws_autoscaling_group"\s+"worker"\s*\{(.*?)\n\}/s' -- worker.tf)
for block in instance_maintenance_policy instance_refresh; do
  body=$(perl -0777 -ne 'print $1 if /'"$block"'\s*\{(.*?)\n  \}/s' <<<"$asg_block")
  min=$(sed -n 's/^ *min_healthy_percentage *= *\([0-9]*\)$/\1/p' <<<"$body")
  max=$(sed -n 's/^ *max_healthy_percentage *= *\([0-9]*\)$/\1/p' <<<"$body")
  [[ "$min" == 100 ]] || fail "${block} must keep min_healthy_percentage = 100"
  [[ "$max" =~ ^[0-9]+$ ]] && ((max > 100 && max <= 200)) || fail "${block} must surge with 100 < max_healthy_percentage <= 200"
done
grep -Fq 'name                      = local.worker_asg_name' worker.tf || fail "the worker group must take its name from local.worker_asg_name"
perl -0777 -ne 'exit !(/variable\s+"worker_max_size"\s*\{.*?var\.worker_desired_size\s*<\s*var\.worker_max_size/s)' variables.tf ||
  fail "worker_max_size must stay above worker_desired_size for replacement headroom"
for line in 'SYNAPSE_ASG_LIFECYCLE=asg' 'SYNAPSE_ASG_NAME=${local.worker_asg_name}' 'SYNAPSE_ASG_LAUNCH_HOOK=${local.worker_launch_hook_name}' \
  'SYNAPSE_ASG_TERMINATE_HOOK=${local.worker_terminate_hook_name}' 'systemctl enable --now synapse-asg-lifecycle.service'; do
  grep -Fq "$line" worker.tf || fail "worker user data must carry ${line}"
done
grep -Fq 'name                   = local.worker_launch_hook_name' worker.tf || fail "launch hook name must match the user data"
grep -Fq 'name                   = local.worker_terminate_hook_name' worker.tf || fail "termination hook name must match the user data"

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
