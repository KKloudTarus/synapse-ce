data "aws_iam_policy_document" "worker_assume" {
  statement {
    effect  = "Allow"
    actions = ["sts:AssumeRole"]

    principals {
      type        = "Service"
      identifiers = ["ec2.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "worker" {
  name               = "${local.prefix}-execution-worker"
  assume_role_policy = data.aws_iam_policy_document.worker_assume.json
  tags               = merge(local.tags, local.worker_tags)
}

resource "aws_iam_role_policy_attachment" "worker_ssm" {
  role       = aws_iam_role.worker.name
  policy_arn = "arn:${data.aws_partition.current.partition}:iam::aws:policy/AmazonSSMManagedInstanceCore"
}

data "aws_iam_policy_document" "worker_runtime" {
  statement {
    sid       = "ReadGovernedRuntimeSecret"
    effect    = "Allow"
    actions   = ["secretsmanager:GetSecretValue"]
    resources = [var.worker_runtime_secret_arn]
  }

  statement {
    sid       = "DecryptRuntimeAndEvidenceData"
    effect    = "Allow"
    actions   = ["kms:Decrypt", "kms:GenerateDataKey"]
    resources = [aws_kms_key.staging.arn]
  }

  statement {
    sid       = "ListEvidenceBucket"
    effect    = "Allow"
    actions   = ["s3:ListBucket"]
    resources = [aws_s3_bucket.evidence.arn]
  }

  statement {
    sid     = "UseEvidenceObjects"
    effect  = "Allow"
    actions = ["s3:AbortMultipartUpload", "s3:GetObject", "s3:PutObject"]
    resources = [
      "${aws_s3_bucket.evidence.arn}/*",
    ]
  }
}

resource "aws_iam_role_policy" "worker_runtime" {
  name   = "${local.prefix}-execution-runtime"
  role   = aws_iam_role.worker.id
  policy = data.aws_iam_policy_document.worker_runtime.json
}

# A worker host reports itself Unhealthy after a persistent local failure (#1559 section 5, AC14):
# synapse-host-unhealthy@.service calls SetInstanceHealth when the worker or broker exhausts its systemd
# start limit or the sandbox conformance unit fails. The statement names this group alone. IAM has no
# condition key that ties the target instance to the caller, so a process holding the role could mark a
# peer in the same group; the worker role already reads the runtime secret, and the exposure is
# replacement of worker instances, never access to another resource. The statement names the group by its
# name (local.worker_asg_arn), so the policy exists before the group's first instance (#1816).
data "aws_iam_policy_document" "worker_health" {
  statement {
    sid       = "ReportOwnFleetHealth"
    effect    = "Allow"
    actions   = ["autoscaling:SetInstanceHealth"]
    resources = [local.worker_asg_arn]
  }
}

resource "aws_iam_role_policy" "worker_health" {
  name   = "${local.prefix}-execution-health"
  role   = aws_iam_role.worker.id
  policy = data.aws_iam_policy_document.worker_health.json
}

# synapse-asg-lifecycle completes the group's launch and termination hooks for its own instance
# (#1559 section 5, AC13, AC14). Only CompleteLifecycleAction, on the worker group alone: no
# RecordLifecycleActionHeartbeat, so the host cannot hold a termination past the hook timeout. As with
# SetInstanceHealth, IAM has no condition key for the instance id, hook name or result, so a process
# holding the role can complete a peer's pending action with either result: ABANDON terminates a peer
# still in Pending:Wait, CONTINUE puts a peer whose gate failed in service (its worker still claims
# nothing) or cuts a terminating peer's drain short (lease expiry recovers its runs). Every effect is on
# worker availability; the role already reads the runtime secret. The group's first instance completes its
# launch hook with this policy, so it names the group by its name and exists before the group (#1816).
data "aws_iam_policy_document" "worker_lifecycle" {
  statement {
    sid       = "CompleteOwnLifecycleActions"
    effect    = "Allow"
    actions   = ["autoscaling:CompleteLifecycleAction"]
    resources = [local.worker_asg_arn]
  }
}

resource "aws_iam_role_policy" "worker_lifecycle" {
  name   = "${local.prefix}-execution-lifecycle"
  role   = aws_iam_role.worker.id
  policy = data.aws_iam_policy_document.worker_lifecycle.json
}

resource "aws_iam_instance_profile" "worker" {
  name = "${local.prefix}-execution-worker"
  role = aws_iam_role.worker.name
  tags = merge(local.tags, local.worker_tags)
}

resource "aws_iam_role" "worker_image_builder" {
  name               = "${local.prefix}-worker-image-builder"
  assume_role_policy = data.aws_iam_policy_document.worker_assume.json
  tags               = merge(local.tags, local.worker_tags, { component = "image-builder" })
}

resource "aws_iam_role_policy_attachment" "worker_image_builder" {
  role       = aws_iam_role.worker_image_builder.name
  policy_arn = "arn:${data.aws_partition.current.partition}:iam::aws:policy/EC2InstanceProfileForImageBuilder"
}

resource "aws_iam_role_policy_attachment" "worker_image_builder_ssm" {
  role       = aws_iam_role.worker_image_builder.name
  policy_arn = "arn:${data.aws_partition.current.partition}:iam::aws:policy/AmazonSSMManagedInstanceCore"
}

data "aws_iam_policy_document" "worker_image_builder_artifact" {
  statement {
    sid       = "ReadPinnedWorkerPackage"
    effect    = "Allow"
    actions   = ["s3:GetObject"]
    resources = local.worker_artifact_object_arns
  }

  # EC2InstanceProfileForImageBuilder also allows GetObject on ISO files in any same-account bucket.
  # AWS-owned component buckets live in separate accounts and still use the service policy.
  dynamic "statement" {
    for_each = var.worker_image_artifact_store[*]
    content {
      sid           = "DenyOtherSameAccountImageInputs"
      effect        = "Deny"
      actions       = ["s3:GetObject"]
      not_resources = local.worker_artifact_object_arns

      condition {
        test     = "StringEquals"
        variable = "s3:ResourceAccount"
        values   = [data.aws_caller_identity.current.account_id]
      }
    }
  }

  statement {
    sid       = "DecryptPinnedWorkerPackage"
    effect    = "Allow"
    actions   = ["kms:Decrypt"]
    resources = [local.worker_artifact_kms_key_arn]

    condition {
      test     = "StringEquals"
      variable = "kms:ViaService"
      values   = ["s3.${var.aws_region}.amazonaws.com"]
    }

    # S3 uses the bucket ARN as encryption context with Bucket Keys and the object ARN without them.
    condition {
      test     = "StringEquals"
      variable = "kms:EncryptionContext:aws:s3:arn"
      values   = concat([local.worker_artifact_bucket_arn], local.worker_artifact_object_arns)
    }
  }
}

resource "aws_iam_role_policy" "worker_image_builder_artifact" {
  name   = "${local.prefix}-read-worker-package"
  role   = aws_iam_role.worker_image_builder.id
  policy = data.aws_iam_policy_document.worker_image_builder_artifact.json
}

resource "aws_iam_instance_profile" "worker_image_builder" {
  name = "${local.prefix}-worker-image-builder"
  role = aws_iam_role.worker_image_builder.name
  tags = merge(local.tags, local.worker_tags, { component = "image-builder" })
}
