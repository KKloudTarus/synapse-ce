resource "aws_security_group" "worker" {
  name        = "${local.prefix}-execution-worker"
  description = "Private native execution workers; no inbound access"
  vpc_id      = aws_vpc.staging.id

  tags = merge(local.tags, local.worker_tags, { Name = "${local.prefix}-execution-worker" })
}

resource "aws_security_group" "grant_authority_nlb" {
  name        = "${local.prefix}-grant-authority-nlb"
  description = "Private egress-grant NLB reachable only by native execution workers"
  vpc_id      = aws_vpc.staging.id

  tags = merge(local.tags, local.worker_tags, { Name = "${local.prefix}-grant-authority-nlb" })
}

resource "aws_vpc_security_group_ingress_rule" "grant_authority_from_workers" {
  security_group_id            = aws_security_group.grant_authority_nlb.id
  referenced_security_group_id = aws_security_group.worker.id
  from_port                    = 443
  ip_protocol                  = "tcp"
  to_port                      = 443
  description                  = "Machine-authenticated grant requests from native workers"
}

resource "aws_vpc_security_group_egress_rule" "grant_authority_to_nodes" {
  security_group_id            = aws_security_group.grant_authority_nlb.id
  referenced_security_group_id = aws_security_group.nodes.id
  from_port                    = var.worker_grant_authority_backend_port
  ip_protocol                  = "tcp"
  to_port                      = var.worker_grant_authority_backend_port
  description                  = "Grant-authority traffic to EKS pod targets"
}

resource "aws_vpc_security_group_egress_rule" "worker_egress" {
  security_group_id = aws_security_group.worker.id
  cidr_ipv4         = "0.0.0.0/0"
  ip_protocol       = "-1"
  description       = "Host egress through NAT; the root-owned broker enforces per-run scope"
}


resource "aws_vpc_security_group_ingress_rule" "postgres_from_workers" {
  security_group_id            = aws_security_group.database.id
  referenced_security_group_id = aws_security_group.worker.id
  from_port                    = 5432
  ip_protocol                  = "tcp"
  to_port                      = 5432
  description                  = "PostgreSQL from private native execution workers"
}

resource "aws_security_group" "worker_image_builder" {
  name        = "${local.prefix}-worker-image-builder"
  description = "Private EC2 Image Builder instances; no inbound access"
  vpc_id      = aws_vpc.staging.id

  egress {
    description = "Reach package repositories and AWS APIs through NAT"
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }

  tags = merge(local.tags, local.worker_tags, {
    Name      = "${local.prefix}-worker-image-builder"
    component = "image-builder"
  })
}

locals {
  worker_artifact_bucket      = var.worker_image_artifact_store == null ? aws_s3_bucket.evidence.id : var.worker_image_artifact_store.bucket
  worker_artifact_kms_key_arn = var.worker_image_artifact_store == null ? aws_kms_key.staging.arn : var.worker_image_artifact_store.kms_key_arn
  worker_artifact_bucket_arn  = "arn:${data.aws_partition.current.partition}:s3:::${local.worker_artifact_bucket}"
  worker_artifact_object_arns = [
    "${local.worker_artifact_bucket_arn}/${var.worker_package_s3_key}",
    "${local.worker_artifact_bucket_arn}/${var.worker_trust_anchor_s3_key}",
  ]
}

resource "aws_imagebuilder_component" "worker" {
  name        = "${local.prefix}-worker"
  description = "Install and validate the pinned Synapse native worker package"
  platform    = "Linux"
  version     = var.worker_image_definition_version
  kms_key_id  = aws_kms_key.staging.arn
  tags        = merge(local.tags, local.worker_tags, { component = "image-builder" })

  data = yamlencode({
    name          = "InstallSynapseWorker"
    description   = "Install a digest-pinned worker RPM and prove exact-runner startup conformance"
    schemaVersion = 1.0
    phases = [
      {
        name = "build"
        steps = [
          {
            name   = "DownloadPinnedPackage"
            action = "ExecuteBash"
            inputs = {
              commands = [
                "set -euo pipefail",
                "aws s3 cp 's3://${local.worker_artifact_bucket}/${var.worker_package_s3_key}' /tmp/synapse-worker.rpm",
                "printf '%s  %s\\n' '${var.worker_package_sha256}' /tmp/synapse-worker.rpm | sha256sum -c -",
              ]
            }
          },
          {
            name   = "InstallWorker"
            action = "ExecuteBash"
            inputs = {
              commands = [
                "set -euo pipefail",
                "dnf install -y /tmp/synapse-worker.rpm",
                "rm -f /tmp/synapse-worker.rpm",
                "systemctl daemon-reload",
              ]
            }
          },
        ]
      },
      {
        name = "validate"
        steps = [
          {
            name   = "InstallPrivateTrustAnchor"
            action = "ExecuteBash"
            inputs = {
              commands = [templatefile("${path.module}/scripts/install-trust-anchor.sh.tftpl", {
                trust_anchor_uri    = "s3://${local.worker_artifact_bucket}/${var.worker_trust_anchor_s3_key}"
                trust_anchor_sha256 = var.worker_trust_anchor_sha256
              })]
            }
          },
          {
            name   = "InstallDatabaseTrustBundle"
            action = "ExecuteBash"
            inputs = {
              commands = [
                "set -euo pipefail",
                "install -d -o root -g synapse-worker -m 0750 /etc/synapse/database-ca",
                "curl --fail --silent --show-error --proto '=https' --tlsv1.2 'https://truststore.pki.rds.amazonaws.com/global/global-bundle.pem' --output /etc/synapse/database-ca/ca.crt",
                "chown root:synapse-worker /etc/synapse/database-ca/ca.crt",
                "chmod 0640 /etc/synapse/database-ca/ca.crt",
                "openssl crl2pkcs7 -nocrl -certfile /etc/synapse/database-ca/ca.crt | openssl pkcs7 -print_certs -noout | grep '^subject=' >/dev/null",
              ]
            }
          },
          {
            name   = "ValidatePackageAndUnits"
            action = "ExecuteBash"
            inputs = {
              commands = [
                "set -euo pipefail",
                "rpm -q synapse-worker",
                "systemd-analyze verify /usr/lib/systemd/system/synapse-worker-runtime-env.service /usr/lib/systemd/system/synapse-egress-broker.service /usr/lib/systemd/system/synapse-worker-sandbox-check.service /usr/lib/systemd/system/synapse-worker.service /usr/lib/systemd/system/synapse-asg-lifecycle.service /usr/lib/systemd/system/synapse-worker-drain.path /usr/lib/systemd/system/synapse-worker-drain.service",
                "grep -Fxq 'net.ipv4.ip_forward = 1' /usr/lib/sysctl.d/90-synapse-worker.conf",
                "systemctl restart systemd-sysctl.service",
                "sysctl -n net.ipv4.ip_forward | grep -Fxq 1",
                "test -x /opt/synapse/synapse-worker",
                "test -x /opt/synapse/synapse-egress-broker",
                "test -x /opt/synapse/synapse-sandbox-check",
                "grep -Fq 'User=root' /usr/lib/systemd/system/synapse-egress-broker.service",
                "grep -Fq 'Group=synapse-worker' /usr/lib/systemd/system/synapse-egress-broker.service",
                "grep -Fq 'RuntimeDirectory=synapse-egress-broker netns' /usr/lib/systemd/system/synapse-egress-broker.service",
                "grep -Fq 'RuntimeDirectoryMode=0750' /usr/lib/systemd/system/synapse-egress-broker.service",
                "grep -Fq 'CapabilityBoundingSet=CAP_CHOWN CAP_DAC_READ_SEARCH CAP_NET_ADMIN CAP_SYS_ADMIN CAP_SYS_PTRACE' /usr/lib/systemd/system/synapse-egress-broker.service",
                "grep -Fq 'CapabilityBoundingSet=' /usr/lib/systemd/system/synapse-worker.service",
                "grep -Fxq 'KillMode=mixed' /usr/lib/systemd/system/synapse-worker.service",
                "grep -Fq 'Delegate=yes' /usr/lib/systemd/system/synapse-worker-sandbox-check.service",
                "grep -Fq 'CapabilityBoundingSet=' /usr/lib/systemd/system/synapse-worker-sandbox-check.service",
              ]
            }
          },
          {
            name   = "ValidateExactSandboxRunner"
            action = "ExecuteBash"
            inputs = {
              commands = [
                "set -euo pipefail",
                "systemd-run --wait --collect --unit=synapse-image-sandbox-check --property=User=synapse-worker --property=Group=synapse-worker --property=Delegate=yes --property=NoNewPrivileges=yes --property=CapabilityBoundingSet= --property=PrivateTmp=yes --property=PrivateDevices=yes /opt/synapse/synapse-sandbox-check -mode=full -strict",
              ]
            }
          },
        ]
      },
    ]
  })
}

resource "aws_imagebuilder_image_recipe" "worker" {
  name         = "${local.prefix}-worker"
  description  = "Hardened AL2023 Synapse native execution worker"
  parent_image = var.worker_parent_image
  version      = var.worker_image_definition_version
  tags         = merge(local.tags, local.worker_tags, { component = "image-builder" })

  component {
    component_arn = aws_imagebuilder_component.worker.arn
  }

  # The AMI snapshot is taken from this build volume. An AWS drill (#1559) found the worker AMI snapshot
  # unencrypted although the distribution sets kms_key_id, while every launched root volume used the
  # governed key.
  block_device_mapping {
    device_name = "/dev/xvda"

    ebs {
      delete_on_termination = true
      encrypted             = true
      kms_key_id            = aws_kms_key.staging.arn
      volume_size           = var.worker_root_volume_gib
      volume_type           = "gp3"
    }
  }

  systems_manager_agent {
    uninstall_after_build = false
  }
}

resource "aws_imagebuilder_infrastructure_configuration" "worker" {
  name                          = "${local.prefix}-worker"
  description                   = "Private Image Builder host for the Synapse worker AMI"
  instance_profile_name         = aws_iam_instance_profile.worker_image_builder.name
  instance_types                = [var.worker_image_builder_instance_type]
  security_group_ids            = [aws_security_group.worker_image_builder.id]
  subnet_id                     = aws_subnet.private[var.availability_zones[0]].id
  terminate_instance_on_failure = true
  tags                          = merge(local.tags, local.worker_tags, { component = "image-builder" })
  resource_tags = {
    for key, value in merge(local.tags, local.worker_tags, { component = "image-builder" }) :
    key => value if key != "Name"
  }

  instance_metadata_options {
    http_tokens                 = "required"
    http_put_response_hop_limit = 1
  }
}

resource "aws_imagebuilder_distribution_configuration" "worker" {
  name        = "${local.prefix}-worker"
  description = "Publish the encrypted worker AMI only in the staging region"
  tags        = merge(local.tags, local.worker_tags, { component = "image-builder" })

  distribution {
    region = var.aws_region

    ami_distribution_configuration {
      name       = "${local.prefix}-worker-{{ imagebuilder:buildDate }}"
      kms_key_id = aws_kms_key.staging.arn
      ami_tags   = merge(local.tags, local.worker_tags)
    }
  }
}

resource "aws_imagebuilder_image" "worker" {
  image_recipe_arn                 = aws_imagebuilder_image_recipe.worker.arn
  infrastructure_configuration_arn = aws_imagebuilder_infrastructure_configuration.worker.arn
  distribution_configuration_arn   = aws_imagebuilder_distribution_configuration.worker.arn
  enhanced_image_metadata_enabled  = true
  tags                             = merge(local.tags, local.worker_tags, { component = "image-builder" })

  image_tests_configuration {
    image_tests_enabled = true
    timeout_minutes     = 60
  }

  # The build host needs its instance-profile permissions and a working NAT path on first boot.
  depends_on = [
    aws_iam_role_policy.worker_image_builder_artifact,
    aws_iam_role_policy_attachment.worker_image_builder,
    aws_iam_role_policy_attachment.worker_image_builder_ssm,
    aws_route_table_association.private,
    aws_route_table_association.public,
  ]
}

locals {
  worker_ami_id = tolist(aws_imagebuilder_image.worker.output_resources[0].amis)[0].image

  # Names, not resource references: user data carries them, and the launch template must not depend on the
  # group or its hooks.
  worker_asg_name            = "${local.prefix}-execution-worker"
  worker_launch_hook_name    = "${local.prefix}-worker-launch-gate"
  worker_terminate_hook_name = "${local.prefix}-worker-drain"

  # The group's ARN carries an id that exists only once the group does. The health and lifecycle
  # policies name the group by its name instead, so they exist before its first instance launches.
  worker_asg_arn = "arn:${data.aws_partition.current.partition}:autoscaling:${var.aws_region}:${data.aws_caller_identity.current.account_id}:autoScalingGroup:*:autoScalingGroupName/${local.worker_asg_name}"

  # One definition per hook, used twice: the group creates both hooks before its first instance
  # (initial_lifecycle_hook), and the aws_autoscaling_lifecycle_hook resources below keep them in step
  # afterwards, which initial_lifecycle_hook cannot do on a group that exists.
  worker_lifecycle_hooks = {
    # Launch hook (#1559 section 5, AC14). A new instance stays in Pending:Wait until
    # synapse-asg-lifecycle completes this hook, which it does only after the worker's launch gate
    # passed. The timeout covers one worker start at its slowest: the 600s database wait and a 120s
    # attempt, the same for the object store, the 180s gate, and 300s for boot, the runtime secret and
    # the sandbox conformance unit. A host whose gate never passes is abandoned (terminated), and an
    # instance refresh, which needs 100% healthy capacity, keeps the old host meanwhile.
    launch = {
      name                 = local.worker_launch_hook_name
      lifecycle_transition = "autoscaling:EC2_INSTANCE_LAUNCHING"
      heartbeat_timeout    = 1920
      default_result       = "ABANDON"
    }
    # Termination hook (#1559 section 5, AC13). synapse-asg-lifecycle sees the Terminated target state
    # within 5s, stops the worker (drain D=60s plus cleanup C=20s, 85s deadline, SIGKILL at
    # TimeoutStopSec=90s), waits up to 105s for the unit to be inactive and then completes the hook. It
    # never records a heartbeat, so no run outlives its deadline; at the timeout the default result
    # CONTINUE lets the termination proceed and lease expiry recovers whatever the host left behind.
    # T_hook > T_stop > D + C: 240s > 90s > 80s. deploy/aws/staging/tests/static.sh checks the chain
    # against the shipped files.
    terminate = {
      name                 = local.worker_terminate_hook_name
      lifecycle_transition = "autoscaling:EC2_INSTANCE_TERMINATING"
      heartbeat_timeout    = 240
      default_result       = "CONTINUE"
    }
  }
}

resource "aws_launch_template" "worker" {
  name_prefix            = "${local.prefix}-worker-"
  description            = "Private non-root Synapse execution workers"
  image_id               = local.worker_ami_id
  instance_type          = var.worker_instance_type
  update_default_version = true

  iam_instance_profile {
    name = aws_iam_instance_profile.worker.name
  }

  metadata_options {
    http_endpoint               = "enabled"
    http_protocol_ipv6          = "disabled"
    http_put_response_hop_limit = 1
    http_tokens                 = "required"
    instance_metadata_tags      = "disabled"
  }

  network_interfaces {
    associate_public_ip_address = false
    delete_on_termination       = true
    security_groups             = [aws_security_group.worker.id]
  }

  block_device_mappings {
    device_name = "/dev/xvda"

    ebs {
      delete_on_termination = true
      encrypted             = true
      kms_key_id            = aws_kms_key.staging.arn
      volume_size           = var.worker_root_volume_gib
      volume_type           = "gp3"
    }
  }

  user_data = base64encode(<<-USERDATA
    #!/bin/bash
    set -euo pipefail
    install -d -o root -g synapse-worker -m 0750 /etc/synapse-worker
    cat >/etc/synapse-worker/bootstrap.env <<'BOOTSTRAP'
    AWS_REGION=${var.aws_region}
    SYNAPSE_WORKER_SECRET_ID=${var.worker_runtime_secret_arn}
    SYNAPSE_HOST_HEALTH_REPORT=asg
    SYNAPSE_ASG_LIFECYCLE=asg
    SYNAPSE_ASG_NAME=${local.worker_asg_name}
    SYNAPSE_ASG_LAUNCH_HOOK=${local.worker_launch_hook_name}
    SYNAPSE_ASG_TERMINATE_HOOK=${local.worker_terminate_hook_name}
    SYNAPSE_WORKER_PROFILE=${var.worker_profile}
    SYNAPSE_PROJECT_SOURCE_STORE=${var.worker_project_source_store}
    BOOTSTRAP
    chown root:root /etc/synapse-worker/bootstrap.env
    chmod 0600 /etc/synapse-worker/bootstrap.env
    systemctl enable --now synapse-asg-lifecycle.service
    systemctl enable --now synapse-worker.service
  USERDATA
  )

  tag_specifications {
    resource_type = "instance"
    tags          = merge(local.tags, local.worker_tags)
  }

  tag_specifications {
    resource_type = "volume"
    tags          = merge(local.tags, local.worker_tags)
  }

  tags = merge(local.tags, local.worker_tags)
}

resource "aws_autoscaling_group" "worker" {
  name                      = local.worker_asg_name
  desired_capacity          = var.worker_desired_size
  min_size                  = var.worker_min_size
  max_size                  = var.worker_max_size
  health_check_type         = "EC2"
  health_check_grace_period = 300
  # A new instance is not InService until the launch hook completes, which may take its whole timeout.
  wait_for_capacity_timeout = "35m"
  vpc_zone_identifier       = [for subnet in aws_subnet.worker : subnet.id]

  launch_template {
    id      = aws_launch_template.worker.id
    version = tostring(aws_launch_template.worker.latest_version)
  }

  # Launch before terminate (#1559 section 5, AC14). A replacement counts as healthy only once it is
  # InService, which the launch hook holds back until the worker's launch gate passed, so the old
  # claim-ready capacity stays until then. max_size must leave room for the surge (variables.tf).
  instance_maintenance_policy {
    min_healthy_percentage = 100
    max_healthy_percentage = 200
  }

  # The refresh alarm reads how long a host stays Pending, which the launch hook holds.
  enabled_metrics     = ["GroupPendingInstances"]
  metrics_granularity = "1Minute"

  dynamic "tag" {
    for_each = merge(local.tags, local.worker_tags)
    content {
      key                 = tag.key
      value               = tag.value
      propagate_at_launch = true
    }
  }

  # Both hooks exist before the first instance launches (#1816). With initial hooks the provider creates
  # the group at size 0, puts the hooks, and only then sets its capacity, so the first host waits in
  # Pending:Wait for its launch gate like every later one, and wait_for_capacity_timeout holds the apply
  # until the gate passed.
  dynamic "initial_lifecycle_hook" {
    for_each = local.worker_lifecycle_hooks
    content {
      name                 = initial_lifecycle_hook.value.name
      lifecycle_transition = initial_lifecycle_hook.value.lifecycle_transition
      heartbeat_timeout    = initial_lifecycle_hook.value.heartbeat_timeout
      default_result       = initial_lifecycle_hook.value.default_result
    }
  }

  # The first host completes its launch hook, reads the runtime secret and may report itself, so the role
  # holds those permissions before the group exists. Without this order the create would wait for capacity
  # that the agent cannot acknowledge until the hook times out.
  depends_on = [
    aws_iam_role_policy.worker_runtime,
    aws_iam_role_policy.worker_health,
    aws_iam_role_policy.worker_lifecycle,
  ]

  lifecycle {
    # initial_lifecycle_hook forces a new group on any change, and the provider never reads it back. A
    # stack created before it would otherwise replace its group, every host at once; the hook resources
    # below carry each later change instead.
    #
    # launch_template version: an apply publishes a new launch template version and leaves the group on
    # the one it runs; a change of template id still shows in the plan. scripts/refresh-workers.sh starts
    # the refresh with the new version as its desired configuration, and Auto Scaling saves it on the
    # group only when the refresh succeeds, so a rollback returns to the previous version (#1816). A
    # refresh that the provider starts cannot: it saves the new version on the group before
    # StartInstanceRefresh (provider 6.61.0, hashicorp/terraform-provider-aws issue 34189), and a rollback
    # returns to the configuration saved before the refresh began.
    ignore_changes = [initial_lifecycle_hook, launch_template[0].version]
  }
}

# PutLifecycleHook creates or updates, so on a new stack these adopt the hooks the group created; on a
# stack that exists they apply every later change to the hook settings.
resource "aws_autoscaling_lifecycle_hook" "worker_launch" {
  name                   = local.worker_lifecycle_hooks.launch.name
  autoscaling_group_name = aws_autoscaling_group.worker.name
  lifecycle_transition   = local.worker_lifecycle_hooks.launch.lifecycle_transition
  heartbeat_timeout      = local.worker_lifecycle_hooks.launch.heartbeat_timeout
  default_result         = local.worker_lifecycle_hooks.launch.default_result
}

resource "aws_autoscaling_lifecycle_hook" "worker_terminate" {
  name                   = local.worker_lifecycle_hooks.terminate.name
  autoscaling_group_name = aws_autoscaling_group.worker.name
  lifecycle_transition   = local.worker_lifecycle_hooks.terminate.lifecycle_transition
  heartbeat_timeout      = local.worker_lifecycle_hooks.terminate.heartbeat_timeout
  default_result         = local.worker_lifecycle_hooks.terminate.default_result
}

# A worker refresh fails, and with AutoRollback rolls back, when this alarm fires (#1816). It fires when a
# worker host has been Pending, which includes Pending:Wait under the launch hook, for 21 minutes: longer
# than a start that waits out one shared dependency (600s wait, 120s attempt, 180s gate, 300s boot = 1200s),
# and 11 minutes before the 1920s launch hook abandons the host, which leaves CloudWatch and Auto Scaling
# time to act while the host is still held. Without it, AWS retries a refresh whose new instances do not
# pass for one hour before it fails. The alarm has no actions: only the refresh reads it, and Auto Scaling
# refuses to start a refresh while it is not OK.
resource "aws_cloudwatch_metric_alarm" "worker_refresh_stalled" {
  alarm_name          = "${local.prefix}-worker-refresh-stalled"
  alarm_description   = "A native worker host has been Pending for 21 minutes; an instance refresh fails and rolls back."
  namespace           = "AWS/AutoScaling"
  metric_name         = "GroupPendingInstances"
  dimensions          = { AutoScalingGroupName = local.worker_asg_name }
  statistic           = "Minimum"
  period              = 60
  evaluation_periods  = 21
  datapoints_to_alarm = 21
  comparison_operator = "GreaterThanOrEqualToThreshold"
  threshold           = 1
  treat_missing_data  = "notBreaching"
  actions_enabled     = false
  tags                = merge(local.tags, local.worker_tags)
}

locals {
  # The refresh scripts/refresh-workers.sh starts, as StartInstanceRefresh takes it. The preferences match
  # the maintenance policy: launch before terminate, 100% of the desired capacity healthy throughout.
  worker_refresh_desired_configuration = {
    LaunchTemplate = {
      LaunchTemplateId = aws_launch_template.worker.id
      Version          = tostring(aws_launch_template.worker.latest_version)
    }
  }
  worker_refresh_preferences = {
    AutoRollback              = true
    AlarmSpecification        = { Alarms = [aws_cloudwatch_metric_alarm.worker_refresh_stalled.alarm_name] }
    InstanceWarmup            = 60
    MinHealthyPercentage      = 100
    MaxHealthyPercentage      = 200
    SkipMatching              = true
    ScaleInProtectedInstances = "Ignore"
    StandbyInstances          = "Ignore"
  }
}
