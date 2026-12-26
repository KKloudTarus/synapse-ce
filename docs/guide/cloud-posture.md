# Cloud posture connectors

Synapse can enumerate live AWS, Azure, and Google Cloud state through read-only connectors. CSPM is disabled by default. CSPM results live inside an engagement rather than at a standalone dashboard route. A truthful loaded-state screenshot therefore requires a sandboxed Linux deployment, `synapse-worker`, a pinned helper, and authorized synthetic cloud inventory; the development Compose stack cannot produce one, and no credential-bearing provider view should be captured for documentation.

```env
SYNAPSE_CSPM_ENABLED=true
SYNAPSE_CSPM_PROVIDERS=aws,azure,gcp
SYNAPSE_CSPM_RATE=0
SYNAPSE_CSPM_HELPER_BIN=/opt/synapse/bin/synapse-cspm
SYNAPSE_TOOL_HASHES=synapse-cspm=<sha256>
# Include identity/token plus every selected provider control-plane endpoint.
# AWS needs one <account-id>.s3-control host for each member account.
SYNAPSE_CSPM_EGRESS_HOSTS=aws=organizations.us-east-1.amazonaws.com,aws=sts.us-east-1.amazonaws.com,aws=ec2.us-east-1.amazonaws.com,aws=s3.us-east-1.amazonaws.com,aws=111111111111.s3-control.us-east-1.amazonaws.com,aws=iam.amazonaws.com,azure=login.microsoftonline.com,azure=management.azure.com,azure=graph.microsoft.com,gcp=oauth2.googleapis.com,gcp=cloudresourcemanager.googleapis.com,gcp=compute.googleapis.com,gcp=storage.googleapis.com,gcp=iam.googleapis.com
SYNAPSE_FLEET_ASSETS_ENABLED=true
```

`SYNAPSE_CSPM_RATE=0` selects the provider default. A positive value from 1 through 100 caps requests per second. CSPM requires PostgreSQL, `synapse-worker`, fleet assets, sandboxing, and kernel egress enforcement. The API only validates and enqueues a run; the worker requires an absolute helper path plus an authoritative SHA-256 in `SYNAPSE_TOOL_HASHES`, then launches the pinned `synapse-cspm` helper inside bubblewrap with seccomp, dropped capabilities, cgroup bounds, a curated read-only root, and a default-deny provider-host network namespace. Provider SDKs do not run in the API or worker process. Store credentials through the engagement credential vault and submit only `credential_ref`; credential values must not appear in API requests, queue payloads, logs, evidence, artifacts, or model context.

The API's private grant authority must have the same enabled providers and provider-host configuration as the worker. It reloads the original atomically enqueued job and the current run and engagement before signing a grant for one scope. It independently resolves that provider's HTTPS policy and rejects a worker policy that differs, including a union of multiple providers. Each helper has a distinct run/scope identity; the worker also rejects a delivered job that differs from the original submission. Missing or retained-away job metadata requires a new submission. Keep the dedicated issuer credential and signing key on the API; the broker receives only the verification key. See [the execution tier](deployment.md#supported-network-execution-posture) for the issuer and broker requirements.

## Least privilege

Prefer workload identity, federation, or short-lived role assumption. The connector observes state and never calls mutation APIs.

### AWS

Grant `organizations:DescribeOrganization`, `organizations:ListAccounts`, `sts:AssumeRole`, and the read-only actions listed by the connector permission manifest for EC2 regions/instances/network paths, S3 bucket posture (listed below), and IAM users/roles/policies/last-use. For organizations, permit `sts:AssumeRole` only into the named inventory role in member accounts. Denied organization, account, or resource-category access is reported as a coverage gap. AWS GovCloud (US) and China accounts are not supported.

The inventory role in each member account needs these S3 actions:

```json
{
  "Effect": "Allow",
  "Action": [
    "s3:ListAllMyBuckets",
    "s3:GetEncryptionConfiguration",
    "s3:GetAccountPublicAccessBlock",
    "s3:GetBucketPublicAccessBlock",
    "s3:GetBucketPolicyStatus",
    "s3:GetBucketAcl",
    "s3:GetBucketOwnershipControls"
  ],
  "Resource": "*"
}
```

#### How S3 public access is decided

A bucket is public when its policy is public, or when its ACL grants any permission to everyone (`AllUsers`) or to any AWS account (`AuthenticatedUsers`), and no setting cancels that grant:

- `RestrictPublicBuckets` cancels a public policy, and `IgnorePublicAcls` cancels a public ACL. Either one counts when it is on for the bucket or for the account.
- The `BucketOwnerEnforced` object ownership setting disables ACLs.
- `BlockPublicAcls` and `BlockPublicPolicy` only refuse new grants, so they do not change the result.

If a setting that could change the answer cannot be read, public access is `unknown` and a `storage` coverage gap names the bucket and the unread settings. A setting that cannot be read is ignored when the others already decide the answer.

The result covers the bucket policy and the bucket ACL. ACLs on single objects and access point policies are not read. Every AWS run reports them as the `storage-object-acls` and `storage-access-points` coverage gaps.

Synapse stops reading a bucket's settings as soon as the answer is decided. The table counts requests per bucket, including the encryption check:

| Settings | Requests per bucket |
| --- | --- |
| The account blocks public ACLs and policies | 1, plus 2 per account |
| The bucket blocks public ACLs and policies | 2 |
| Nothing is blocked | 4, or 5 when object ownership cancels a public ACL, plus 1 per account |
| The role lacks the S3 permissions added in this version | 4, plus 1 per account |

#### How EC2 public addresses are decided

An instance is recorded as public when any of its network interfaces has a public IPv4 address, including an Elastic IP address on a secondary private address, or a global IPv6 address or prefix. Unique local (`fc00::/7`) and link-local IPv6 addresses do not count. EC2 does not say when a global IPv6 range is only used privately, so those addresses count as public. The value does not mean that the instance can be reached, which also depends on routes and security groups.

#### Upgrading an existing AWS deployment

Earlier versions read only the bucket policy status. Before the first run after the upgrade:

1. Add `s3:GetAccountPublicAccessBlock`, `s3:GetBucketPublicAccessBlock`, `s3:GetBucketAcl` and `s3:GetBucketOwnershipControls` to the inventory role in each member account.
2. Add `aws=<account-id>.s3-control.us-east-1.amazonaws.com` to `SYNAPSE_CSPM_EGRESS_HOSTS` for each member account, with the same value on the API and the worker.
3. If one scope has more than about 200 buckets, counting every account in the organization, raise `SYNAPSE_CSPM_RATE` or `SYNAPSE_RECON_TIMEOUT`. A bucket now takes up to 5 requests instead of 2. At the defaults, 5 requests per second and 3 minutes, a scope gets about 820 requests before it [reaches its time limit](#time-limit).

Without the permissions, most buckets change from public or not public to `unknown`, each with a `permission_denied` gap. This includes buckets that an earlier run reported as public, and those get no new finding until the permissions are in place. Without the host, only buckets that depend on the account setting become `unknown`. Each account with such a bucket also adds up to 5 seconds to the run.

With the permissions, a bucket with a public ACL is now reported as public, and a bucket whose public policy is restricted no longer is. Because AWS runs are always partial, a finding from an earlier run is not closed automatically. Review and close it yourself.

### Azure

Use workload identity federation where possible. Assign `Reader` and Azure Resource Graph read access on each scanned subscription or management group. RBAC posture needs role-assignment and role-definition reads; storage exposure needs Blob container data-plane read access. A subscription, descendant, or category that the principal cannot read is a coverage gap.

### Google Cloud

Use Workload Identity Federation or service-account impersonation where possible. Grant project/folder/organization browser access, Compute Viewer, Storage bucket metadata/IAM/ACL reads, and IAM service-account reads. Allow `oauth2.googleapis.com` for OAuth token refresh in addition to the selected Google Cloud control-plane hosts. Token refresh remains inside the sandbox's default-deny egress boundary and is routed through the same parent-side per-operation authorization callback as provider API requests. Folder traversal, bucket PAP/IAM/ACL posture, and static route/firewall reachability are bounded; inaccessible descendants or ambiguous policy facts are coverage gaps.

## API lifecycle

`POST /api/v1/engagements/{id}/cspm/runs` returns `202 Accepted` with a durable run ID. Poll `GET /api/v1/engagements/{id}/cspm/runs/{run_id}` until `succeeded`, `partial`, `failed`, or `cancelled`. Every normalized target snapshot is sealed into the engagement evidence chain before assets and findings are published.

Canonical scope identities are `aws:organizations/o-*`, `azure:subscriptions/*`, `azure:managementGroups/*`, `gcp:projects/*`, `gcp:folders/*`, and `gcp:organizations/*`. Engagement scope matching remains exact.

## Time limit

Each scope has `SYNAPSE_RECON_TIMEOUT` to finish, 3 minutes by default. The same setting limits recon runs. All scopes of a run share 15 minutes, or less if the authorization window ends sooner, so a higher value than that has no effect. A run whose scopes together need more than that can still fail; scopes that it already stored are kept.

Synapse stops reading 15 seconds before the limit of the scope, or after 90% of a limit shorter than 150 seconds. If the 15 minutes or the authorization window end first, it stops up to 1 minute before that. It then stores what it has. The run is `partial`, and a `time_limit_reached` coverage gap names the scope. Values that were not read stay `unknown`, and findings that depend on them stay open and keep their attack-path links:

- **AWS:** instances, security groups and users of every account are read before any bucket. Buckets that were already listed stay in the inventory with unknown values. Accounts whose buckets were not listed have a gap.
- **Google Cloud:** projects are read one after another, so later projects can be missing or incomplete.
- **Azure:** resources depend on each other across result pages, so an unfinished query keeps no resources, only the subscription if the scope is one.

## Coverage semantics

Connectors paginate all supported list operations and enforce request, page, resource, and time bounds. Missing permissions, throttling exhaustion, an unreachable child account, or a reached bound makes the run partial. Synapse does not translate partial inventory into a clean account.

Supported checks cover public storage, publicly reachable compute, wildcard identity grants, unused high-privilege identities when last-use evidence exists, explicitly disabled encryption, and public network paths to sensitive resources. Unknown provider facts do not produce secure conclusions.

Azure Foundry accounts and projects are outside the current inventory filter. A subscription containing only those resources returns no supported resource rows; this does not prove their posture or that the subscription is clean. Azure's unsupported effective-network and identity-activity checks remain explicit coverage gaps, so a successful Resource Graph request can still produce a partial run.

When a file-derived expectation has a stable provider resource identity, Synapse compares `public` and `encrypted` controls to live state. A mismatch is a `cloud-iac-live-drift` finding. Dynamic or unmatched identities are coverage gaps, not drift findings.

Remediation is out of scope. Any future cloud change must use a separate governed response action.
