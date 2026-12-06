# Terraform state handling

This configuration declares a partial S3 backend. Bootstrap a dedicated, encrypted Terraform-state bucket and DynamoDB lock table outside this disposable stack, with restricted access for the deployment identity only. Do not use the evidence bucket, local state, a personal bucket, or a bucket created by this configuration for state.

Copy `backend.hcl.example` to an ignored `backend.hcl`, replace only the placeholders with governed backend resource names, and initialize with the wrapper:

```bash
./scripts/status.sh --backend-config backend.hcl --var-file staging.tfvars
```

Use an ignored `staging.tfvars` file for non-secret deployment inputs. Never put AWS credentials, database credentials, Cognito client secrets, account IDs, or the generated `backend.hcl` in version control. Authenticate AWS through the approved workload identity or AWS credential chain instead.

The remote state reveals infrastructure metadata and can contain provider-managed sensitive values. Enable S3 versioning, SSE-KMS, public-access blocks, access logging, least-privilege bucket policies, DynamoDB point-in-time recovery, and a recovery process in the separately managed state backend. Limit state reads to Terraform operators; application workloads must not receive state access.

The wrappers initialize the configured remote backend but never create a backend. `provision.sh` refuses to apply without an explicit confirmation. `teardown.sh` also refuses to destroy until the supplied `expires_at` has passed and a second explicit confirmation is supplied.

## First apply: bootstrap order

One `terraform apply` of an empty stack cannot succeed. The Image Builder build reads the worker RPM and
the private CA certificate from the evidence bucket that this stack creates, and a worker host needs the
database roles, the schema and the runtime secret before its launch gate can pass. Provision in this order:

1. Create the governed worker runtime secret in Secrets Manager. Its ARN is the `worker_runtime_secret_arn`
   input, and the worker role policy names it. The value can be filled in step 5.
2. Apply the storage, database and network resources only:

   ```bash
   terraform apply -var-file staging.tfvars      -target=aws_s3_bucket_server_side_encryption_configuration.evidence      -target=aws_s3_bucket_public_access_block.evidence -target=aws_s3_bucket_versioning.evidence      -target=aws_s3_bucket_ownership_controls.evidence -target=aws_s3_bucket_lifecycle_configuration.evidence      -target=aws_db_instance.postgres -target=aws_route_table_association.worker      -target=aws_iam_instance_profile.worker -target=aws_iam_role_policy.worker_runtime      -target=aws_vpc_security_group_ingress_rule.postgres_from_workers      -target=aws_vpc_security_group_egress_rule.worker_egress -target=aws_kms_alias.staging
   ```

3. Upload the RPM to `worker_package_s3_key` and the CA certificate to `worker_trust_anchor_s3_key` in the
   `evidence_bucket_name` bucket. The bucket's default SSE-KMS encryption applies the stack key.
4. From a host inside the VPC, as the RDS master user, create the migration, runtime and halt-writer roles
   with the grants in [the runtime database role](../../../docs/guide/deployment.md#the-runtime-database-role-must-be-non-superuser),
   then run `synapse-migrate` with the three DSNs. The worker does not migrate (`SYNAPSE_DB_AUTO_MIGRATE=false`).
5. Write the runtime secret value: the runtime-role DSN with `sslmode=verify-full` and
   `sslrootcert=/etc/synapse/database-ca/ca.crt`, the evidence bucket and the regional S3 endpoint, and the
   other keys `render-worker-runtime-env` requires. Leave the packaged binaries out of
   `SYNAPSE_TOOL_HASHES`: the renderer merges the package's own pins, and a secret pin that differs from a
   rebuilt package's digest stops the renderer, so the worker does not start.
6. Run the full apply. It builds the AMI (about 13 minutes), creates the launch template and the worker
   role's policies, then the group with both lifecycle hooks (`initial_lifecycle_hook`). The first host
   waits in `Pending:Wait` until its launch gate passed, and the apply waits for it
   (`wait_for_capacity_timeout`, 35 minutes). If the gate does not pass, the apply fails at that timeout
   and Terraform records the group as tainted; fix the cause and apply again, which replaces the group.

A drill on 2026-12-01 ran this order in `ap-southeast-1` with the region validations changed for that
region; see [verified on AWS](../../../docs/guide/deployment.md#verified-on-aws). Those edits are no longer
needed: set `aws_region` and the regional inputs as the next section says.

## Regional residency and encryption at rest

This stack is the reference implementation for the remaining deployment controls in privacy/data-governance issue #635. It is deliberately **single-region**: `aws_region` (default `us-east-1`) names the one region, and the AWS provider consumes only that value. The region must belong to the commercial `aws` partition: the worker AMI fetches the commercial RDS CA bundle, and the Cognito outputs use commercial endpoints, so the validation refuses GovCloud, China and isolated regions. The variable validations require the configured Availability Zones, the `worker_parent_image` Image Builder ARN and the `worker_runtime_secret_arn` to belong to that region. The default `availability_zones` are those of `us-east-1`, so another region needs both, for example `aws_region = "ap-southeast-1"` with `availability_zones = ["ap-southeast-1a", "ap-southeast-1b", "ap-southeast-1c"]`. A `worker_parent_image` given as an AMI ID must also be in that region, which the validation cannot check. PostgreSQL, the evidence bucket, ECR, EKS, and the native execution-worker tier are therefore created in one governed region. This stack creates no cross-region replica, replication rule, or secondary datastore. A deployment that needs another residency boundary must use a separate environment/state/backend in that region rather than sharing this state.

Durable storage is encrypted with one customer-managed, rotating KMS key owned by this stack:

- RDS PostgreSQL sets `storage_encrypted = true` and uses the governed KMS key; its managed master secret and Performance Insights data use the same key.
- The evidence S3 bucket uses SSE-KMS with the governed key and bucket-key support.
- The private ECR repository uses KMS encryption with the governed key.
- Native worker root EBS volumes are encrypted with the governed key.

The static test fails if any of those resources falls back to provider-default encryption or loses the shared key binding. `./scripts/test.sh` also runs `terraform test`, which plans the stack against mocked providers and checks the region rules above without AWS credentials. Verify the source posture with:

```bash
./scripts/test.sh
terraform output deployment_region
terraform output data_kms_key_arn
```

`deployment_region` and `data_kms_key_arn` are non-secret evidence outputs intended for deployment review. They do not prove the state of a separately managed backend or an external service that is not created by this stack; those must be governed and audited independently.

The Helm production chart complements this infrastructure boundary: its API/data-processing placement must carry `topology.kubernetes.io/region`, its migration Job inherits that region, and in-cluster execution is rejected if its region differs. Database traffic remains `sslmode=verify-full`, object-store transport requires TLS in production, and the public ingress terminates TLS.

## Private worker grant authority

Terraform places the native Auto Scaling Group in dedicated private worker subnets and creates a dedicated frontend security group for the internal egress-grant NLB. Its only ingress rule references the native worker security group on TCP/443; it does not admit the shared private-subnet CIDRs. The NLB may forward only to the API pod port configured by `worker_grant_authority_backend_port`.

Before installing the production chart:

1. Provision or select an ACM certificate whose private DNS name workers can resolve and validate. Certificate issuance and private Route 53 ownership remain governed inputs outside this disposable stack.
2. Set the chart's `service.beta.kubernetes.io/aws-load-balancer-security-groups` annotation to `worker_grant_authority_nlb_security_group_id`.
3. Set `service.beta.kubernetes.io/aws-load-balancer-subnets` to the comma-separated `worker_grant_authority_nlb_subnet_ids` output, set `service.beta.kubernetes.io/aws-load-balancer-private-ipv4-addresses` to `worker_grant_authority_nlb_private_ipv4_addresses`, and set `networkPolicySourceCIDRs` to the dedicated grant-NLB subnet CIDRs.
4. Set the ACM certificate ARN annotation and keep the NLB type `external`, scheme `internal`, target type `ip`, and backend-rule management enabled.
5. After AWS Load Balancer Controller creates the NLB, create a private Route 53 alias for the certificate name and place that HTTPS URL plus the dedicated machine token in the governed worker runtime secret. Do not put either token, signing seed, or secret payload in Terraform inputs or state.

The dedicated NLB subnet CIDRs make pod NetworkPolicy independent of client-source rewriting without admitting EKS-node or worker subnets. The frontend security group is the worker-identity boundary; NetworkPolicy admits only the dedicated NLB subnets to the machine listener. Verify both controls on EKS before allowing production claims.

## Rolling out a worker image

`terraform apply` builds the AMI and publishes a new worker launch template version, but leaves the Auto
Scaling group on the version it runs. Start the instance refresh after the apply:

```bash
./scripts/refresh-workers.sh --confirm-refresh
```

The script reads the group, the latest launch template version and the refresh preferences from the
Terraform outputs, refuses to start while the `worker_refresh_alarm_name` alarm is not `OK`, and calls
`aws autoscaling start-instance-refresh` with that version as the desired configuration. Auto Scaling
saves the version on the group only when the refresh succeeds, so a rollback returns to the previous one.
The refresh fails and rolls back by itself when a new host stays `Pending` for 21 minutes; see
[host lifecycle](../../../docs/guide/deployment.md#native-host-lifecycle-launch-refresh-and-termination).
Terraform does not start the refresh itself because the AWS provider saves the new version on the group
first, which leaves a rollback nothing to return to.

Set `worker_release_version` to the packaged application version and use a distinct `worker_image_definition_version` for the immutable Image Builder component/recipe definition. Bump the image-definition version whenever package metadata or build controls change; AWS does not permit overwriting a published component version.

The worker AMI build also requires the public certificate for that private CA as a KMS-encrypted S3 object. Set `worker_trust_anchor_s3_key` and `worker_trust_anchor_sha256` to its exact object key and digest. Image Builder verifies the digest, installs the certificate into the AL2023 system trust store, and validates the resulting bundle. Never upload the CA private key or server private key.
