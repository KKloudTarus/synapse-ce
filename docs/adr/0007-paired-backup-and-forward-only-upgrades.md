# ADR 0007: Paired backup and forward-only upgrades

**Status:** Accepted, amended 2026-11-29 · **Date:** 2026-08-20 · **Deciders:** Issue #587; amendment Issue #1559

## Context

A report is recoverable only when its PostgreSQL records and evidence objects describe the same point in
time. An independent database snapshot and object-store backup can restore a chain that references absent
or newer blobs. Likewise, a schema downgrade after an attempted release can lose or reinterpret durable
records. See [Deployment](../guide/deployment.md) and [Operations drill evidence](../guide/operations-drill-evidence.md).

## Decision

Production backup and upgrade operations use these policies:

- Take a paired, quiesced backup. Drain or stop API and worker writers, wait for in-flight durable work to
  reach a recorded terminal state, then capture the PostgreSQL backup and the evidence-object inventory or
  versioned snapshot from the same quiesced window. Record the UTC window, database backup identifier,
  object-store version/snapshot identifier, application release, migration version, and manifest hashes.
- Restore drills restore the pair together into an isolated environment and verify the evidence and audit
  chains before declaring success. Each drill produces the versioned operations-drill envelope defined in
  [`operations-drill-evidence-v1.schema.json`](../guide/schemas/operations-drill-evidence-v1.schema.json); raw drill
  material remains outside version control.
- Database migration is forward-only. Before a production upgrade, create and validate a paired backup
  copy. If the release must be abandoned, roll back only by restoring that copy and deploying the known-good
  release against it. Do not run down migrations, point an older binary at a forward-migrated production
  database, or treat a Helm rollback as a data rollback.

## Consequences

- Backup automation needs coordinated API/worker quiescing, immutable object versioning or an equivalent
  inventory snapshot, and retention for both halves of the pair.
- Recovery time includes restoring and validating both durable stores; a successful database-only restore
  is not a recovery success.
- Releases require an approved recovery point and enough isolated capacity to test rollback on a copy.
- The migration Job in [ADR 0005](0005-production-helm-eks-topology.md) can move schemas forward but
  cannot provide a downgrade path.

## Amendment, 2026-11-29: three writer groups, captured source, rollback floor (#1559)

The pairing and forward-only rules above stand. Issue #1559 changes what a pair holds and which writers
a quiesced window stops.

- **Writers to quiesce.** A quiesced window stops three writer groups: every API replica, every control
  worker replica, and every native execution host. A stopping worker stops claiming at once, drains its
  runs for `SYNAPSE_WORKER_DRAIN_TIMEOUT` (60s) and waits `SYNAPSE_WORKER_CLEANUP_TIMEOUT` (20s) for a
  cancelled run. A claim it releases or leaves behind recovers through its lease after the restore.
- **What the object half holds.** Captured Project source written under `SYNAPSE_PROJECT_SOURCE_STORE=object`
  lives in the object store under the `project-source/` prefix, so a pair that copies the bucket covers
  it. Until `synapse-source-backfill -dry-run` exits `0` and the rollback window has passed, some
  analyses still read their source from the local capture directory
  (`SYNAPSE_PROJECT_SOURCE_ARTIFACT_DIR`). Back that volume up in the same quiesced window. A pair
  without it restores those analyses without their source.
- **Completion.** A worker scan commits its analysis, projections, audit entry, scan terminal state and
  queue terminal state in one tenant transaction guarded by the claim fence and an unexpired lease
  (`CompleteLeased`). Source objects are uploaded before that transaction. When its outcome is unknown,
  they are kept unless a read-back finds no analysis that references them. In a quiesced window no such
  transaction is in flight.
- **Rollback floor.** A binary rollback may go no lower than the first release that reads both source
  backends and understands `SYNAPSE_SINGLETON_OWNER`. Under the control owner the control worker must
  also run the promotion, detection and response reconcilers. With live response execution on, the floor
  is also the first release whose API runs without the owner DSN. v0.4.0 is below the floor. To go below it,
  restore a pair taken before the cutover, as above.

`synapse-verify-restore` checks the evidence and audit chains of a restored pair. It does not read
captured source objects; `synapse-source-backfill verify-objects` does, through the API's reader, and
fails the drill when a manifest or blob an analysis references is missing or differs. An analysis whose
local capture no backup holds is retired with `synapse-source-backfill retire-lost`, which records the
loss in the audit chain and deletes nothing. The [topology cutover](../guide/topology-cutover.md#recovery)
runbook lists the commands a restore drill runs and the checks no command covers yet.
