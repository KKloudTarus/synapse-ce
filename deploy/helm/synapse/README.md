# Synapse Helm chart

This chart deploys Synapse. `execution.mode` selects the tool-execution placement: `controlPlaneOnly` (the default — API + web + migration, offline product, boots on any node including managed EKS and kind), `externalNative` (production control plane here, execution tier on native EC2 hosts — the recommended posture), or `inClusterBroker` (execution in-cluster via a privileged egress-broker DaemonSet on capable nodes). It expects external PostgreSQL and S3-compatible object storage. The runtime DB role must be `NOSUPERUSER NOBYPASSRLS`. See `docs/guide/deployment.md` for the full matrix.

## Prerequisites

- Kubernetes 1.29 or later, Helm 4, and an ingress controller.
- A Linux amd64 node runtime that permits unprivileged user namespaces. Bubblewrap is installed in the production image and Synapse supplies its own default-deny seccomp BPF filter. The chart does not request privileged mode, `SYS_ADMIN`, host networking, or host mounts.
- Pre-created, split Secrets named by `existingSecrets` and a pre-created TLS Secret named by `ingress.tls.secretName`. The chart never renders Secret data.
- Digest-qualified production images. Tags are rejected by `values.schema.json`.
- For production execution modes, nodes in the control-plane data region must carry the standard `topology.kubernetes.io/region` label and `api.nodeSelector.topology.kubernetes.io/region` must select that governed region.

## First install

The chart is fail-closed. A bare `helm lint deploy/helm/synapse` or `helm template deploy/helm/synapse` fails on purpose, because rendering with the shipped defaults would produce a deployment whose runtime egress is unrestricted:

```
[ERROR] values.yaml: - at '/api/grantAuthority/networkPolicySourceCIDRs': minItems: got 0, want 1
Error: networkPolicy.runtimeEgress.database must list the PostgreSQL CIDR(s)
```

Three CIDR lists have no safe default and must be supplied:

| Value | What it must contain |
| --- | --- |
| `networkPolicy.runtimeEgress.database` | The address range PostgreSQL resolves to, for example the RDS subnet CIDRs. |
| `networkPolicy.runtimeEgress.objectStore` | The address range of the S3-compatible endpoint, for example the S3 prefix-list ranges. |
| `api.grantAuthority.networkPolicySourceCIDRs` | The dedicated private NLB subnet CIDRs. The schema requires a non-empty list even while `api.grantAuthority.enabled` is `false`. |

Eight Secrets must already exist in the release namespace. The chart references them and never renders Secret data, so supply them with external-secrets, the Secrets Store CSI driver, or an equivalent controller:

| `existingSecrets` path | Default Secret name | Key | Contents |
| --- | --- | --- | --- |
| `apiToken` | `synapse-api-token` | `api-token` | Bootstrap-admin bearer token. |
| `database.runtime` | `synapse-db-runtime` | `dsn` | Runtime DSN for the non-superuser application role, `sslmode=verify-full`. |
| `database.migration` | `synapse-db-migration` | `dsn` | Owner DSN used only by the migration Job. |
| `objectStore.accessKey` | `synapse-s3-access` | `access-key` | Object-store access key. |
| `objectStore.secretKey` | `synapse-s3-secret` | `secret-key` | Object-store secret key. |
| `cryptography.vaultMasterKey` | `synapse-vault-key` | `key` | 32-byte vault master key. |
| `cryptography.evidenceSigningSeed` | `synapse-evidence-signing` | `seed` | Evidence signing seed. |
| `cryptography.measureCursorSecret` | `synapse-cursor-secret` | `secret` | HMAC key for Measures pagination cursors. |

Two more Secrets are referenced outside `existingSecrets`: `externalDatabase.caBundle.secretName` (`synapse-database-ca`, key `ca.crt`) supplies the database trust anchor, and `ingress.tls.secretName` (`synapse-tls`) supplies the ingress certificate. Enabling `oidc.enabled` or `api.grantAuthority.enabled` adds `existingSecrets.oidc.clientSecret` and the two `existingSecrets.egressGrant` entries.

## Fleet and live response

`fleet` is disabled by default. Enable its transport, asset/host/telemetry/detection ingestion, and signing-key registration deliberately; `staleAfter` controls the agent-health timeout. Optional `fleet.correlation` has bounded session and lateness durations and caps incident expansion with `maxPerIncident` (1–1000).

`responseExecution.enabled` is additionally disabled by default. Helm refuses it unless fleet transport, assets, host ingest, telemetry ingest, and key registration are all enabled. It renders the exact runtime variables `SYNAPSE_RESPONSE_COMMAND_TTL` (positive, no more than 10m) and `SYNAPSE_RESPONSE_EXECUTION_POLL_INTERVAL` (positive, no more than 1s). Its private signing key comes only from `existingSecrets.cryptography.responseCommandSigningKey`, mounted read-only into the API at `/etc/synapse/response-command-signing/key`; no Secret object or Secret data is rendered by this chart. The key must never be mounted into an endpoint agent.

`values-dev.yaml` supplies the three CIDR lists and a local ingress host so the chart renders and installs on a development cluster without touching the production defaults:

```bash
helm lint --strict deploy/helm/synapse -f deploy/helm/synapse/values-dev.yaml
helm template synapse deploy/helm/synapse -f deploy/helm/synapse/values-dev.yaml --kube-version 1.29.0
```

Its image digests are the all-zero placeholders from `values.yaml`: they satisfy the schema and will not pull. Pass real digests on install. Replica counts stay at the schema floor of two API and two web replicas even in development, because a single replica cannot prove the rollout path the chart is built around.

## Regional data-governance contract

A production Helm release is a **single-tenant regional cell**. The API explicitly sets `SYNAPSE_SINGLE_TENANT=true`; serve a tenant from exactly one governed cell, and use a separate release, datastore, Terraform state/backend, and region when a different residency boundary is required. The chart does not route tenant data between regions inside one cell.

Production modes (`externalNative` and `inClusterBroker`) must set `api.nodeSelector.topology.kubernetes.io/region` to the governed region containing the durable data plane. The migration Job automatically inherits that selector because schema changes operate on tenant-owned durable state. In `inClusterBroker`, the execution broker/worker selector must declare the **same** region; a mismatched or missing region fails Helm rendering.

Helm cannot query the physical region or encryption configuration of an external PostgreSQL or S3-compatible endpoint. Operators must therefore place those services in the same governed region and verify their at-rest encryption outside the chart. `deploy/aws/staging` is the reference implementation: it provisions the database, evidence bucket, control plane and native worker tier from one AWS provider region and binds RDS, S3, ECR and worker EBS storage to one rotating customer-managed KMS key. Its static tests fail when that contract is weakened.

The chart enforces the transport half of the boundary independently: production object-store traffic requires TLS, database DSNs use `sslmode=verify-full` with an operator-supplied CA, ingress uses a TLS Secret, and the native-worker grant authority is an internal TLS-terminating NLB.

Example production placement:

```yaml
api:
  nodeSelector:
    synapse.example/runtime: control-plane
    topology.kubernetes.io/region: us-east-1

egressBroker:
  nodeSelector:
    synapse.dev/execution-node: "true"
    topology.kubernetes.io/region: us-east-1
```

The second selector matters only for `inClusterBroker`. `externalNative` workers live outside Kubernetes; the supported AWS Terraform deployment keeps them in the same provider region instead.

## Install

Copy the production test values as a starting point, replace only references and non-secret endpoints, and use your secret-management controller for the referenced Secrets:

```bash
helm upgrade --install synapse deploy/helm/synapse \
  --namespace synapse --create-namespace \
  --values deploy/helm/synapse/tests/production-values.yaml
```

The migration hook uses the separate owner DSN Secret, and it is the only workload that does: the API and the workers receive only the runtime DSN and set `SYNAPSE_DB_AUTO_MIGRATE=false`, and the application verifies migration readiness before serving work. The Job's environment holds the runtime, owner, and halt-writer DSNs and `migration.extraEnv`. The halt-writer DSN is there in every posture because the API always opens that pool and the kill switch writes through it with live response off too; the chart-wide `extraEnv` does not reach it, and the render fails if `extraEnv` names `SYNAPSE_DB_MIGRATION_DSN`. Its NetworkPolicy admits DNS and the PostgreSQL CIDRs only. Policies are release resources and the Job is a hook, so that policy applies from the second release on; create a namespace default-deny policy before the first install if the Job must never run with open egress.

## Control image and production topology

`controlImage` names the control image (`deploy/Dockerfile --target control`, published as `synapse-control`): API, worker, migrator and the backfill and restore utilities, without the egress broker, sandbox helpers, bubblewrap or scanners. With `controlImage.digest` set, the API, a data-only worker and the migration Job run from it; an in-cluster execution worker keeps `image`. Left empty, every workload keeps `image`, so upgrading the chart changes no image.

`values-production.yaml` is the final topology as an overlay: `execution.mode=externalNative`, the control image, two API and two control-worker replicas with their own connection budgets (`api.database.maxConns`, `worker.database.maxConns`), and `singletonOwner: control`. In `externalNative` the chart renders the worker Deployment only for a data-only profile, so this is the control-background tier on Kubernetes while execution runs on native hosts. The control worker's startupProbe waits for the ready file the worker writes once it is composed. Apply the overlay before your site values, and only after the native hosts run the `execution` profile; the order is in `docs/guide/deployment.md`.

```bash
helm upgrade --install synapse deploy/helm/synapse \
  -f deploy/helm/synapse/values-production.yaml -f my-site-values.yaml
```

When you mirror images, set `controlImage.repository` as well as `controlImage.digest`; its default points at `ghcr.io/kkloudtarus/synapse-control`.

## Metrics

The API exposes aggregate Prometheus metrics on a dedicated ClusterIP port. That listener is unauthenticated by design, never appears on the public ingress, and its NetworkPolicy accepts traffic only from `api.metrics.monitoringNamespace`.

To expose notification delivery health in `inClusterBroker` mode, set `worker.metrics.enabled=true` and explicitly enable `SYNAPSE_NOTIFICATIONS_ENABLED=true` through the shared `extraEnv` configuration. The chart then binds the worker's separate listener to `0.0.0.0:9091` by default, creates a worker-only **ClusterIP** metrics Service, and admits inbound scrapes only from `worker.metrics.monitoringNamespace`. The listener is unauthenticated, must never be added to the public ingress, and is disabled by default. Native EC2 workers are configured and scraped outside this chart.

## Validation

```bash
helm lint --strict deploy/helm/synapse -f deploy/helm/synapse/tests/production-values.yaml
helm template synapse deploy/helm/synapse -f deploy/helm/synapse/tests/production-values.yaml --kube-version 1.29.0
(cd deploy/helm/synapse && sh testdata/render_test.sh)
(cd deploy/helm/synapse && sh testdata/data_governance_test.sh)
```

NetworkPolicy starts with namespace-wide default deny, allows ingress only from the configured ingress-controller namespace, permits DNS plus TLS/PostgreSQL egress, and grants HTTP/S recon egress only to the worker. Configure an FQDN-aware CNI or egress gateway with managed PostgreSQL/S3 and authorized-target allowlists before production use.

The disposable EKS rehearsal proved the chart's HA, migration, TLS, private-service, and fail-closed startup paths. Its standard managed-node runtime denied the nested unprivileged namespaces required by bubblewrap, so positive sandbox execution remains a deployment prerequisite: validate the target AMI/runtime and run a sandboxed worker job before relying on the chart for production workloads.

## Scan settings and extra environment

A scan's own limits are set under `scan`, and each key is omitted from the pod when it is empty, so the binary
keeps its own default rather than being handed a blank value:

| Value | What it does |
| --- | --- |
| `scan.sastSourceBudgetBytes` | Bytes of source the static analyser retains for cross-file context. Unset derives it from the container memory limit (one eighth, floored at 64Mi, capped at 512Mi), which is right on almost every repository. Set it for a monorepo whose source exceeds that and whose pod has the memory to hold it; the scan reports how many files the budget could not cover either way. |
| `scan.mavenPomCache` | Directory for the Maven POM cache. Point it at a volume and a re-scan of the same project needs no network. |
| `scan.mavenAllowPrivateRepos` | Allows a `pom.xml` to name a repository on a private address. Off by default, because a `pom.xml` is untrusted input. Loopback and cloud instance metadata stay refused either way. |

`extraEnv` appends environment variables to every Synapse component, after the ones this chart models:

```yaml
extraEnv:
  - name: SYNAPSE_DETECTION_SOURCES
    value: osv,grype,advisory-store
```

It exists so a setting this chart does not model yet is still reachable, rather than waiting on a chart release.
