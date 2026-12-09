# Plans the stack against mocked providers, so it needs no AWS credentials: scripts/test.sh runs it with
# `terraform test`. Each run checks one input rule of variables.tf or one planned value of the worker
# group.

mock_provider "aws" {
  mock_data "aws_iam_policy_document" {
    defaults = { json = "{}" }
  }
  mock_data "aws_partition" {
    defaults = { partition = "aws" }
  }
  mock_data "aws_caller_identity" {
    defaults = { account_id = "111122223333" }
  }
}

mock_provider "tls" {}

variables {
  name                            = "syn"
  owner                           = "staging-operators"
  cost_center                     = "engineering"
  expires_at                      = "2027-01-01T00:00:00Z"
  cognito_domain_prefix           = "syn-staging"
  cognito_callback_urls           = ["https://synapse.example.test/callback"]
  cognito_logout_urls             = ["https://synapse.example.test/logout"]
  worker_parent_image             = "arn:aws:imagebuilder:us-east-1:aws:image/amazon-linux-2023-x86/2025.1.1"
  worker_release_version          = "1.0.0"
  worker_image_definition_version = "1.0.0"
  worker_package_s3_key           = "packages/synapse-worker.rpm"
  worker_package_sha256           = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
  worker_trust_anchor_s3_key      = "packages/synapse-private-ca.pem"
  worker_trust_anchor_sha256      = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
  worker_runtime_secret_arn       = "arn:aws:secretsmanager:us-east-1:111122223333:secret:synapse/worker-AbCdEf"
}

run "default_region_plans" {
  command = plan

  assert {
    condition     = var.aws_region == "us-east-1"
    error_message = "aws_region must default to us-east-1."
  }

  assert {
    condition     = var.worker_image_artifact_store == null && aws_autoscaling_group.worker.desired_capacity == 1 && aws_autoscaling_group.worker.min_size == 1
    error_message = "Existing configurations must default to the stack's artifact source and one serving worker."
  }

  assert {
    condition     = !contains([for statement in data.aws_iam_policy_document.worker_image_builder_artifact.statement : statement.sid], "DenyOtherSameAccountImageInputs")
    error_message = "The external-store read restriction must preserve the existing evidence-bucket configuration."
  }
}

# Another region plans once every regional input names it (#1816), and the group ARN the worker policies
# use follows it.
run "another_region_plans" {
  command = plan

  variables {
    aws_region                = "ap-southeast-1"
    availability_zones        = ["ap-southeast-1a", "ap-southeast-1b", "ap-southeast-1c"]
    worker_parent_image       = "arn:aws:imagebuilder:ap-southeast-1:aws:image/amazon-linux-2023-x86/2025.1.1"
    worker_runtime_secret_arn = "arn:aws:secretsmanager:ap-southeast-1:111122223333:secret:synapse/worker-AbCdEf"
  }

  assert {
    condition     = local.worker_asg_arn == "arn:aws:autoscaling:ap-southeast-1:111122223333:autoScalingGroup:*:autoScalingGroupName/syn-staging-execution-worker"
    error_message = "The worker group ARN must name the chosen region."
  }
}

# The worker AMI fetches the commercial RDS CA bundle, so a GovCloud host could never verify its database.
run "govcloud_is_refused" {
  command = plan

  variables {
    aws_region                = "us-gov-west-1"
    availability_zones        = ["us-gov-west-1a", "us-gov-west-1b", "us-gov-west-1c"]
    worker_parent_image       = "arn:aws-us-gov:imagebuilder:us-gov-west-1:aws:image/amazon-linux-2023-x86/2025.1.1"
    worker_runtime_secret_arn = "arn:aws-us-gov:secretsmanager:us-gov-west-1:111122223333:secret:synapse/worker-AbCdEf"
  }

  expect_failures = [var.aws_region]
}

run "china_is_refused" {
  command = plan

  variables {
    aws_region                = "cn-north-1"
    availability_zones        = ["cn-north-1a", "cn-north-1b", "cn-north-1c"]
    worker_parent_image       = "ami-0123456789abcdef0"
    worker_runtime_secret_arn = "arn:aws-cn:secretsmanager:cn-north-1:111122223333:secret:synapse/worker-AbCdEf"
  }

  expect_failures = [var.aws_region]
}

run "region_must_be_a_region_code" {
  command = plan

  variables {
    aws_region = "US-EAST-1"
  }

  expect_failures = [var.aws_region]
}

# The default zones belong to the default region; changing only the region is refused.
run "zones_must_follow_the_region" {
  command = plan

  variables {
    aws_region                = "ap-southeast-1"
    worker_parent_image       = "ami-0123456789abcdef0"
    worker_runtime_secret_arn = "arn:aws:secretsmanager:ap-southeast-1:111122223333:secret:synapse/worker-AbCdEf"
  }

  expect_failures = [var.availability_zones]
}

run "zone_prefix_is_not_enough" {
  command = plan

  variables {
    availability_zones = ["us-east-1a", "us-east-1b", "us-east-10c"]
  }

  expect_failures = [var.availability_zones]
}

# CreateImageRecipe resolves the parent image in the stack's region.
run "parent_image_must_be_in_the_region" {
  command = plan

  variables {
    worker_parent_image = "arn:aws:imagebuilder:eu-west-1:aws:image/amazon-linux-2023-x86/2025.1.1"
  }

  expect_failures = [var.worker_parent_image]
}

# The host reads the secret with AWS_REGION set to aws_region.
run "runtime_secret_must_be_in_the_region" {
  command = plan

  variables {
    worker_runtime_secret_arn = "arn:aws:secretsmanager:eu-west-1:111122223333:secret:synapse/worker-AbCdEf"
  }

  expect_failures = [var.worker_runtime_secret_arn]
}

# The group creates both lifecycle hooks (#1816), and the refresh preferences scripts/refresh-workers.sh
# sends roll back on the stalled-refresh alarm. The provider starts no refresh.
run "worker_group_plan" {
  command = plan

  assert {
    condition = {
      for hook in aws_autoscaling_group.worker.initial_lifecycle_hook : hook.lifecycle_transition => [hook.name, hook.heartbeat_timeout, hook.default_result]
      } == {
      "autoscaling:EC2_INSTANCE_LAUNCHING"   = ["syn-staging-worker-launch-gate", 1920, "ABANDON"]
      "autoscaling:EC2_INSTANCE_TERMINATING" = ["syn-staging-worker-drain", 240, "CONTINUE"]
    }
    error_message = "The worker group must create both lifecycle hooks."
  }

  assert {
    condition     = length(aws_autoscaling_group.worker.instance_refresh) == 0
    error_message = "The provider must not start worker refreshes."
  }

  assert {
    condition     = contains(aws_autoscaling_group.worker.enabled_metrics, "GroupPendingInstances")
    error_message = "The worker group must publish GroupPendingInstances for the refresh alarm."
  }

  assert {
    condition     = jsondecode(output.worker_refresh_preferences).AutoRollback && jsondecode(output.worker_refresh_preferences).AlarmSpecification.Alarms == [output.worker_refresh_alarm_name]
    error_message = "The worker refresh must roll back on the stalled-refresh alarm."
  }

  assert {
    condition     = output.worker_refresh_alarm_name == "syn-staging-worker-refresh-stalled" && aws_cloudwatch_metric_alarm.worker_refresh_stalled.dimensions.AutoScalingGroupName == aws_autoscaling_group.worker.name
    error_message = "The stalled-refresh alarm must watch the worker group."
  }
}

run "prepare_artifacts_before_the_first_host" {
  command = plan

  variables {
    worker_image_artifact_store = {
      bucket      = "synapse-test-release-artifacts"
      kms_key_arn = "arn:aws:kms:us-east-1:111122223333:key/12345678-1234-1234-1234-123456789abc"
    }
    worker_min_size     = 0
    worker_desired_size = 0
  }

  assert {
    condition     = aws_autoscaling_group.worker.min_size == 0 && aws_autoscaling_group.worker.desired_capacity == 0
    error_message = "A first apply must be able to finish before the database roles and worker runtime secret exist."
  }

  assert {
    condition     = local.worker_artifact_bucket == "synapse-test-release-artifacts" && local.worker_artifact_kms_key_arn == var.worker_image_artifact_store.kms_key_arn
    error_message = "Image Builder must use the pre-staged release objects and their configured encryption key."
  }

  assert {
    condition = alltrue([
      for fragment in [
        "aws s3 cp 's3://synapse-test-release-artifacts/${var.worker_package_s3_key}' /tmp/synapse-worker.rpm",
        "printf '%s  %s\\n' '${var.worker_package_sha256}' /tmp/synapse-worker.rpm | sha256sum -c -",
        "aws s3 cp \"s3://synapse-test-release-artifacts/${var.worker_trust_anchor_s3_key}\" \"$staged\"",
        "printf '%s  %s\\n' \"${var.worker_trust_anchor_sha256}\" \"$staged\" | sha256sum -c -",
      ] : strcontains(join("\n", flatten([for phase in yamldecode(aws_imagebuilder_component.worker.data).phases : [for step in phase.steps : step.inputs.commands]])), fragment)
    ])
    error_message = "The component must fetch and SHA-256-verify both configured objects."
  }

  assert {
    condition = alltrue(flatten([for phase in yamldecode(aws_imagebuilder_component.worker.data).phases : [
      for step in phase.steps : startswith(join("\n", step.inputs.commands), "set -euo pipefail\n")
    ]]))
    error_message = "Every build and validation script must stop on its first failed command or pipeline."
  }

  assert {
    condition = {
      for statement in data.aws_iam_policy_document.worker_image_builder_artifact.statement :
      statement.sid => { effect = statement.effect, actions = statement.actions, resources = statement.resources } if statement.effect == "Allow"
      } == {
      ReadPinnedWorkerPackage = {
        effect  = "Allow"
        actions = toset(["s3:GetObject"])
        resources = toset([
          "arn:aws:s3:::synapse-test-release-artifacts/${var.worker_package_s3_key}",
          "arn:aws:s3:::synapse-test-release-artifacts/${var.worker_trust_anchor_s3_key}",
        ])
      }
      DecryptPinnedWorkerPackage = { effect = "Allow", actions = toset(["kms:Decrypt"]), resources = toset([var.worker_image_artifact_store.kms_key_arn]) }
    }
    error_message = "The artifact policy must grant two object reads and decrypt on the selected key."
  }

  assert {
    condition = one([
      for statement in data.aws_iam_policy_document.worker_image_builder_artifact.statement : (
        statement.effect == "Deny" && statement.actions == toset(["s3:GetObject"]) &&
        statement.not_resources == toset(local.worker_artifact_object_arns) &&
        one(statement.condition).test == "StringEquals" && one(statement.condition).variable == "s3:ResourceAccount" &&
        toset(one(statement.condition).values) == toset(["111122223333"])
      ) if statement.sid == "DenyOtherSameAccountImageInputs"
    ])
    error_message = "Every other same-account object, including ISO files allowed by the AWS service policy, must be denied."
  }

  assert {
    condition = {
      for constraint in one([for statement in data.aws_iam_policy_document.worker_image_builder_artifact.statement : statement.condition if statement.sid == "DecryptPinnedWorkerPackage"]) :
      constraint.variable => { test = constraint.test, values = toset(constraint.values) }
      } == {
      "kms:ViaService" = { test = "StringEquals", values = toset(["s3.us-east-1.amazonaws.com"]) }
      "kms:EncryptionContext:aws:s3:arn" = {
        test = "StringEquals"
        values = toset([
          "arn:aws:s3:::synapse-test-release-artifacts",
          "arn:aws:s3:::synapse-test-release-artifacts/${var.worker_package_s3_key}",
          "arn:aws:s3:::synapse-test-release-artifacts/${var.worker_trust_anchor_s3_key}",
        ])
      }
    }
    error_message = "Decryption must travel through regional S3 with the artifact bucket or exact object context."
  }

}

run "serving_capacity_requires_a_minimum" {
  command = plan

  variables {
    worker_min_size     = 0
    worker_desired_size = 1
  }

  expect_failures = [var.worker_max_size]
}

run "artifact_store_rejects_a_key_in_another_region" {
  command = plan

  variables {
    worker_image_artifact_store = {
      bucket      = "synapse-test-release-artifacts"
      kms_key_arn = "arn:aws:kms:eu-west-1:111122223333:key/12345678-1234-1234-1234-123456789abc"
    }
  }

  expect_failures = [var.worker_image_artifact_store]
}

run "artifact_store_rejects_a_bucket_path" {
  command = plan

  variables {
    worker_image_artifact_store = {
      bucket      = "synapse-test-release-artifacts/*"
      kms_key_arn = "arn:aws:kms:us-east-1:111122223333:key/12345678-1234-1234-1234-123456789abc"
    }
  }

  expect_failures = [var.worker_image_artifact_store]
}

run "artifact_store_rejects_image_builder_service_bucket_names" {
  command = plan

  variables {
    worker_image_artifact_store = {
      bucket      = "ec2imagebuilder-company-releases"
      kms_key_arn = "arn:aws:kms:us-east-1:111122223333:key/12345678-1234-1234-1234-123456789abc"
    }
  }

  expect_failures = [var.worker_image_artifact_store]
}

run "artifact_store_rejects_a_key_alias" {
  command = plan

  variables {
    worker_image_artifact_store = {
      bucket      = "synapse-test-release-artifacts"
      kms_key_arn = "arn:aws:kms:us-east-1:111122223333:alias/releases"
    }
  }

  expect_failures = [var.worker_image_artifact_store]
}

run "serving_capacity_keeps_replacement_headroom" {
  command = plan

  variables {
    worker_desired_size = 2
    worker_max_size     = 2
  }

  expect_failures = [var.worker_max_size]
}
