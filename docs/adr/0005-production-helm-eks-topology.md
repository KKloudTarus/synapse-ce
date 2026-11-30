# ADR 0005: Production Helm and EKS topology

**Status:** Accepted, amended 2026-11-29 · **Date:** 2026-08-20 · **Deciders:** Issue #590; amendment Issue #1559

## Context

The Compose stack is explicitly a local-development profile. Production needs independently scalable
control-plane services, private durable data, TLS at the public edge, and an upgrade order that never
lets a workload use an unprepared database. The production sandbox is a Linux fail-closed boundary, not
a best-effort container setting. See [Deployment](../guide/deployment.md) and [ADR 0004](0004-cspm-helper-authorization.md).

## Decision

The production reference deployment is a Helm release on Amazon EKS:

- Run `synapse-api` as a Deployment with at least two replicas behind a TLS-terminating Ingress/load
  balancer. Use readiness probes to remove a replica from service; do not use a single API replica as
  the availability plan.
- Run `synapse-worker` as its own scalable Deployment. It shares the API's durable database and object
  store but is not co-located with the API tier.
- Use externally operated PostgreSQL and S3-compatible object storage. They are private dependencies,
  not Helm-managed StatefulSets; workload identities receive the minimum database and bucket access
  required.
- Set `SYNAPSE_DB_AUTO_MIGRATE=false`. A one-at-a-time Helm pre-install/pre-upgrade migration Job uses
  the owner migration identity. The release waits for that Job, and API and worker rollout is gated on
  its successful completion. A failed Job blocks the release rather than starting workloads on an
  unknown schema.
- Terminate and enforce TLS before public API traffic reaches the API Pods. Keep database, object-store,
  metrics, and worker endpoints off the public ingress.
- Schedule execution-capable Pods only onto approved Linux nodes that provide bubblewrap and the kernel
  features required by the configured sandbox. Enable `SYNAPSE_SANDBOX_ENABLED=true`, pin helper hashes,
  and preserve Synapse's startup refusal when those prerequisites are absent. A Pod that cannot provide
  the sandbox must not fall back to unsandboxed execution.

## Consequences

- Helm values and the platform runbook must model API and worker capacity separately, including a
  minimum of two ready APIs.
- Database migration credentials are isolated from runtime credentials, and migration failure is an
  explicit deployment failure.
- EKS node images, admission policy, and sandbox prerequisite checks become release dependencies.
- Backup, restore, and rollback follow [ADR 0007](0007-paired-backup-and-forward-only-upgrades.md), not
  a Helm database downgrade.

## Amendment, 2026-11-29: control-background tier, control image, migration credential (#1559)

The decision above stands for the API, web, ingress, external data stores and the migrate-first Job.
[ADR 0008](0008-native-ec2-execution-tier.md) already moved tool execution off EKS. Issue #1559 changes
four points. The text above is kept as recorded; where it disagrees, this section wins.

- **Three control workloads.** The control plane runs the API, a control-background worker, and the
  migration Job. The control worker is the chart's worker Deployment with `worker.profile: control`
  (`SYNAPSE_WORKER_PROFILE=control`). `execution.mode=externalNative` renders that Deployment only for a
  data-only profile, so no tool-running worker runs on EKS in that mode. The control worker claims every
  data-only queue kind and builds no tool runner, sandbox or egress grant client.
- **One owner for global periodic work.** Under `singletonOwner: control` (`SYNAPSE_SINGLETON_OWNER=control`
  on the API and every worker), the control worker's leader owns every deployment-global singleton under
  the `<resource>-worker-control-owner` lease. The API keeps its one-shot startup barriers and its
  per-replica loops. One exception remains: an API with `SYNAPSE_RESPONSE_EXECUTION_ENABLED=true` keeps
  its periodic response reconciliation loop, because only it holds the live executor posture.
  [Background ownership](../guide/background-ownership.md) lists every owner, and
  `docs/docs_background_ownership_drift_test.go` holds both composition roots to it.
- **Two artifact families.** The API, the control worker and the migration Job run from the control
  image (`deploy/Dockerfile --target control`, published as `synapse-control`) once `controlImage.digest`
  is set. That image carries no egress broker, sandbox helper, bubblewrap or scanner.
  `deploy/control_image_test.go` enforces its binary allowlist. The execution tier ships as the native
  worker package of ADR 0008.
- **Owner credential in the Job only.** Only the migration Job receives `SYNAPSE_DB_MIGRATION_DSN`
  (`existingSecrets.database.migration`). The API and the workers run with the runtime DSN, and the render
  fails when `extraEnv` carries the owner DSN. The Job runs as a `pre-install,pre-upgrade` hook, which keeps
  the migrate-first order.

Captured Project source moves from the shared `/var/lib/synapse` volume to the object store
(`SYNAPSE_PROJECT_SOURCE_STORE=object`). Every analysis records the backend that holds its source, and a
reader never falls back from the object store to the filesystem. The chart still requires a
`ReadWriteMany` claim, or `api.persistence.acknowledgeEphemeral`, for more than one API replica. Keep the
claim until the backfill finished and the rollback window passed.

`values-production.yaml` states this topology as an overlay with two API and two control worker
replicas. Its connection budgets are starting values, not measured ones. The cutover order, abort
conditions and rollback are in [Topology cutover](../guide/topology-cutover.md).
