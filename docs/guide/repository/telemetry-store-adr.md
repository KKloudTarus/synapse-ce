> Canonical source: [`docs/adr/0001-telemetry-store.md`](https://github.com/KKloudTarus/synapse-ce/blob/main/docs/adr/0001-telemetry-store.md). Do not edit this published mirror directly.

# ADR 0001: Columnar telemetry store for retro hunting (#424)

**Status:** Accepted · **Date:** 2026-08-11 · **Amended:** 2026-12-15 (#1908) · **Deciders:** blue-team pillar (#405)

This is the written spike issue #424 gates its implementation behind: a comparison of candidate stores
for raw blue-team telemetry, naming the decision and the reason, with a cost estimate at a stated fleet
size. The implementation PR references this ADR.

The 2026-12-15 amendment adds [Current state](#current-state-verified-2026-12-15), which records the
layout that actually ships. Where the decision below describes time partitioning or `SYNAPSE_TELEMETRY_*`
settings, it describes a proposed design, not shipped behavior. [Batch event retention](#batch-event-retention)
describes the retention the worker runs on `telemetry_batch_events`, which migration 0290 added.

## Current state (verified 2026-12-15)

This section was checked against a freshly migrated PostgreSQL database and the code on `main`. The
commands are listed in [Verification](#verification).

### Relations

No telemetry relation is partitioned. Both relations below are ordinary tables (`relkind = 'r'`), and the
database has no partitioned table at all. Both enforce tenant row-level security (`FORCE ROW LEVEL
SECURITY`).

| | `telemetry_events` | `telemetry_batch_events` |
|---|---|---|
| Role | Retained event store behind `ports.TelemetryStore` | Raw signed delivery records of the A3 transport |
| Created by | migration 0075 | migrations 0109 and 0122; 0290 adds `received_at` and the retention index |
| Written by | `TelemetryRepository.Ingest`, which no binary constructs (see below) | `POST /api/v1/fleet/telemetry` through `TelemetryTransportRepository`, when `SYNAPSE_FLEET_TELEMETRY_INGEST_ENABLED=true` |
| Primary key | `(tenant_id, host_id, class, seq, idx)` | `(tenant_id, agent_id, stream_id, epoch, sequence, event_id)` |
| Time index | BRIN on `observed_at`, and btree `(tenant_id, asset_id, observed_at)` | btree `(tenant_id, received_at, agent_id, stream_id, epoch, sequence, event_id)` for retention (0290), beside btree `(tenant_id, agent_id, stream_id, epoch, sequence)` |
| Lifecycle | `RetentionSweep` expires, down-samples and marks rows (below) | the worker's batch retention deletes unreferenced rows received before the retention cutoff ([Batch event retention](#batch-event-retention)); triggers still reject `UPDATE` and `TRUNCATE` |

Batch event retention leaves `telemetry_losses` (migration 0106) alone. The `telemetry_events`
retention sweep adds or updates one `sampled` loss per batch it down-samples. Loss records remain
in `telemetry_losses` even after every event in the batch expires.

The retro-hunt API (`POST /api/v1/fleet/assets/{id}/retro-hunt`) reads neither table. It reads
`endpoint_timeline` (migration 0111), an append-only projection of endpoint transitions.

### What runs in a shipped deployment

No binary under `cmd/` constructs `postgres.TelemetryRepository` or the `usecase/fleet/telemetry`
service; only tests do. In a shipped deployment, therefore:

- `telemetry_events` receives no writes, and the transport does not copy delivered events into it;
- no `telemetry_events` retention sweep is scheduled, and no `telemetry.retention_sweep` audit entry is
  written (the batch event retention below is a separate path with its own audit action);
- the `SYNAPSE_TELEMETRY_ENABLED`, `SYNAPSE_TELEMETRY_HOT`, `SYNAPSE_TELEMETRY_WARM` and
  `SYNAPSE_TELEMETRY_SAMPLE` settings in [Config](#config-proposed-not-implemented) do not exist in
  `internal/platform/config`. The hot and warm boundaries are constructor arguments
  (`NewTelemetryRepository(pool, hot, warm)`) that only tests pass;
- the store footprint (`TelemetryRepository.Footprint`) counts `telemetry_events` and
  `telemetry_batch_events`, each once, and reports the batch table's share separately. It excludes
  `telemetry_losses` and `telemetry_expired_survivors`. No binary constructs the telemetry service
  that exposes it.

To size the storage a deployment uses today, read the `table_rows` and `table_bytes` fields of the
worker's `telemetry batch retention run completed` log line, or measure the table directly, for example
with `pg_total_relation_size('telemetry_batch_events')`.

### Batch event retention

The control worker expires `telemetry_batch_events` rows when `SYNAPSE_TELEMETRY_BATCH_RETENTION` is
positive (default `720h`; `0` turns retention off). A value that is not a Go duration, a negative value
and a positive value below `24h` stop the worker at startup; the error never repeats the value. Go
durations have no day unit, so a year is `8760h`.

Every 15 minutes the runner walks each tenant in received order, 1,000 rows per step and at most one
minute per tenant per run. The budget covers the tenant's whole pass: pending audit deliveries, the
steps and the delivery of each step's intent, so a blocked audit sink holds up that tenant only. A
tenant whose budget ends keeps its cursor for the next run, and an intent the budget cut off stays
pending. A step the budget cuts off is reported with its error as an unknown outcome, because a lost
commit acknowledgement looks the same as a rollback; the cursor does not move past it. One step:

1. selects up to 1,000 rows with `received_at` strictly before `now - retention`, after the cursor;
2. deletes the selected rows that no `detection_provenance_transitions` row of the tenant cites in
   `telemetry_refs`, whatever the detection's status or agent; cited rows are counted as retained and
   kept;
3. when it deleted any row, inserts a `telemetry.batch_retention` audit intent into
   `fleet_audit_intents` in the same transaction, carrying the cutoff and the `examined`, `deleted` and
   `retained` counts of that step.

Retention counts from `received_at`, the server's insert time, never from `observed_at`, which the agent
asserts. Rows stored before migration 0290 count from the upgrade. The step takes a per-tenant advisory
lock exclusively, and reference resolution takes it shared, so a resolution never reports a row durable
while a step deletes it.

A step reads the tenant's referencing provenance transitions once and matches its window against them
in one semi-join, so it costs O(R + window) for R stored references. No index on `telemetry_refs`
serves a lookup per examined row: jsonb containment is not leakproof, so under RLS the planner applies
the tenant policy first, and each probe rescanned the tenant's transitions under the exclusive lock.

The runner then delivers each intent to the audit chain with `RecordOnce` and acknowledges it. If the
audit write fails or the worker stops first, the intent stays pending with its counts. The runner
delivers pending retention intents at the start of the tenant's next sweep, and the fleet audit
reconciler drains the same table, so a deletion is never left without its audit entry. The audit
entry counts one step, not one run: a large backlog produces one entry per deleting step.

The intent identity hashes the tenant, the cutoff, the step's starting cursor, its last examined
position, and its first and last deleted rows in received order. The metadata records those positions as
`through`, `deleted_from` and `deleted_through`. A row is deleted at most once, so no two committed steps
share a first deleted row, and each committed step commits its own intent with its own counts. The last
examined position alone cannot separate them: a retained, referenced row can end two different deleting
steps, for example an exact replay that runs after a row committed late behind the first step's window and
deletes only that row. The durable counts therefore sum to the rows actually deleted, and a replay that
deletes nothing commits no intent.

### Retention sweep semantics

The tests exercise this sweep on the retained event store (`telemetry_events`). The shipped retro-hunt
API reads `endpoint_timeline`, and the worker runs [batch event retention](#batch-event-retention) on
`telemetry_batch_events`. Neither uses this sweep.

Before changing any data, `RetentionSweep(now)` checks that `1 microsecond <= hot <= warm`.
When the durations are equal, events expire directly from hot and skip the warm tier.

The sweep computes `hotCut = now - hot` and `warmCut = now - warm`. Before changing a
batch, it checks all its events, including newer ones, against its `sampled` loss and expiry record.
If the asset IDs disagree or a live index appears in `dropped_idx` or `expired_idx`, the sweep leaves
the entire batch and its expiry record intact for operator reconciliation. A live event may have
an index at or below `expired_through`, so that boundary alone cannot prove replay. The sweep
processes other batches in five steps within the tenant's transaction.

1. **Down-sample.** Delete rows of non-exempt classes with `warmCut < observed_at <= hotCut`,
   `tier = 'hot'` and an odd `idx`.
   The count is reported as `warm_downsampled`. The same statement writes one `telemetry_losses` row with
   disposition `sampled` per batch it thinned (below).
2. **Mark.** Set `tier = 'warm'` on the remaining rows in that window and double `sample_rate` only
   for non-exempt classes. This count is not reported.
3. **Carry and record expiry.** For each batch with expiring events, the sweep adds their indexes to
   `telemetry_expired_survivors.expired_idx`, even if the batch already has a `sampled` loss or only odd
   indexes expire. Ingest skips these indexes. Both stores round the expiry sweep time up to a whole
   microsecond and keep the latest value in `recorded_at`. Rounding delays eligibility for pruning by
   at most 999 ns, and an out-of-order sweep cannot shorten replay protection. Before the first loss of
   a non-exempt batch, the sweep counts all expiring warm rows, including odd indexes kept by older
   writers, and even indexes expiring directly from hot. It adds that count and any earlier count to
   `carried_kept` on the oldest remaining event, or to the expiry record if no event remains.
4. **Expire.** Delete rows with `observed_at <= warmCut` and report the count as `expired`.
5. **Prune.** An expiry record becomes eligible after one warm period (`recorded_at <= warmCut`).
   Keep it longer if a non-exempt batch still has a live event and either a live event or the expiry
   record holds a count awaiting the first `sampled` loss. With no live event and no sampled loss, pruning
   discards the record and its count, ending replay protection for expired indexes. If a sampled loss
   exists, pruning advances its `expired_through` to the highest expired index seen so far. Each
   delivery admits a prefix, so ingest can skip through that index and still accept new events in a
   longer prefix.

**Exempt classes.** The `privilege` and `file` classes move to warm at full fidelity. The in-memory
store checks `telemetry.MustNotShed` and Postgres receives the same set from
`telemetry.MustNotShedClasses()` as a `text[]` parameter. Exempt events keep their sample rate and
expire at `warmCut`. The sweep records their expired indexes without adding to `carried_kept` or
creating a `sampled` loss. If a batch already had a loss before the exemption took effect, every new
event entering warm or expiring directly from hot counts as observed and kept, including odd indexes.
The earlier drop count and time span stay unchanged. A count from an older writer can remain on a
live event or expiry record without extending the replay window.

Both cutoffs are inclusive: a row observed exactly at `hotCut` enters the warm tier, and a row observed
exactly at `warmCut` expires. `idx` is the event's position inside its ingest batch, so down-sampling keeps
positions 0, 2, 4 and so on of each non-exempt batch. A batch of one event keeps that event.
Running the sweep again with the same `now` changes nothing.

A probe with `hot = 7d`, `warm = 30d` and seven non-exempt batches of four events gave these results:

| Batch observed at | Before | After one sweep |
|---|---|---|
| `now - 1h` | 4 hot | 4 hot |
| `now - 7d + 1s` | 4 hot | 4 hot |
| `now - 7d` (exactly `hotCut`) | 4 hot | 2 warm (`idx` 0, 2) |
| `now - 14d` | 4 hot | 2 warm (`idx` 0, 2) |
| `now - 30d + 1s` | 4 hot | 2 warm (`idx` 0, 2) |
| `now - 30d` (exactly `warmCut`) | 4 hot | expired |
| `now - 40d` | 4 hot | expired |

The report was `expired=8 warm_downsampled=6`; a second sweep reported `expired=0 warm_downsampled=0`.

The audit entry `Service.Sweep` writes carries exactly those two counts. They are rows deleted by that one
sweep in that one tenant. They do not count rows marked warm, rows retained, or rows committed while the
sweep ran.

**Sampling counts.** `sample_rate` is recorded per ingest batch (1 means full fidelity). The mark step
doubles it on each non-exempt row moving from hot to warm, so an agent-sampled 1-in-10 row becomes
1-in-20. The doubled value is `LEAST(GREATEST(sample_rate, 1)::bigint * 2, 2147483647)` in Postgres and
the same arithmetic in the in-memory store: a rate of 1073741823 becomes 2147483646 in both, and only a larger
rate saturates at 2147483647. Only rows still `tier = 'hot'` are touched, so a second sweep does not
compound the factor.

A survivor's rate covers only the windows that contain the survivor. A hunt window that held only
deleted events, for example `[t + 1s, t + 2s]` over a two-event batch at `t` and `t + 1s`, returns no rows.
The down-sample statement therefore records each thinned batch as a `telemetry_losses` row with
disposition `sampled`, reason `retention warm down-sample keeps one event in two`, the observed-time
span of the deleted events, and the dropped and kept counts. Each sweep adds the odd indexes it thins
to `dropped_idx` and widens the span as needed. Ingest skips those indexes on replay.

For non-exempt classes the loss counts each even index as kept once, whether it enters warm or expires
from hot. The first loss includes earlier warm survivors and any carried counts. Later sweeps add new
kept events even when they thin nothing. An odd index that expires directly contributes only to
`expired`. Expiry alone never creates a `sampled` loss.

**Batch identity and concurrency.** Ingest rejects a different asset for the same tenant, host, class
and sequence while any event, `sampled` loss or expiry record identifies the original asset. Even
when only the expiry record remains, it binds the batch to that asset until pruning.

In Postgres, ingest and `Query` share a tenant advisory lock. The sweep takes it exclusively, so it cannot run
between a hunt's reads of events and losses. After taking the tenant lock, ingest locks the batch
exclusively, even on first delivery. Different batches can ingest concurrently. Ingest and sweeps require
`READ COMMITTED` so the statement after a lock wait sees the preceding writer's commit.

**Upgrade and rollback.** Migration 0292 adds the `sampled` disposition, `dropped_idx` and
`expired_through` (initially `-1`) to `telemetry_losses`, `carried_kept` to `telemetry_events` and the
expiry table. It leaves older warm rows at their recorded rate, including rate 1. The store cannot
reconstruct past deletions, so the migration creates no historical losses. A hunt over previously
thinned data can still report a complete window.

Recreate disposable test databases that used a different, unpublished layout of 0292. Goose skips
migration versions it has already applied.

Before applying or reverting 0292, stop and drain historical telemetry queries, retained-store writes
and sweeps. Historical queries read `telemetry_events` before `telemetry_losses`. The migration locks
those tables in reverse order, so concurrent queries can deadlock with it.

After applying 0292, replace all older writers and sweepers before resuming writes or sweeps.
Older binaries ignore the batch locks and replay checks and can restore deleted events. Before
restarting sweeps, upgrade historical readers or keep older readers drained. Older readers skip
the tenant lock, so a hunt can combine events read before a sweep with sample rates and losses
read after it.

Drain writes and sweeps again before rolling back binaries. After the first sweep that honors the
exemptions, keep sweepers that ignore them drained until you deploy a forward fix or reconcile the
affected batches. Even with 0292 in place, an older sweeper can undercount kept and observed events
when it first thins a batch whose exempt events expired without adding carry.

Reverting 0292 deletes every tenant's `sampled` losses, drops the three columns and the expiry table,
and restores the original disposition check. Reapplying 0292 cannot recover that history.

A hunt reports a window as sampled when any matched row has `sample_rate > 1` or any overlapping loss
has disposition `sampled`; the second case raises the reported rate to at least 2. That 2 is a lower
bound, because the loss row does not carry the agent's rate: for a 1-in-10 batch a window over only the
deleted event reports 2, and a window that also holds a survivor reports 20. A sampled window is
never complete. The narrow window above reports zero events with `sampled=true`, `max_sample_rate=2` and
`complete=false`. Both stores pin this in `TestTelemetryWarmDownsampleReportsSampled`.

### Sizing and measurements

The [candidate estimates](#candidates-compared) came from the original spike. The measurements
below cover the indexed `telemetry_events` table before migration 0292. They exclude the cost of
maintaining loss and expiry records and the time ingest and historical queries can spend waiting
for the sweep's tenant lock. No binary schedules this service. Use [the raw relation](#relations)
to size a running transport deployment.

#### Reproducing the workload

Use a disposable PostgreSQL cluster. Set `SYNAPSE_TEST_DB_DSN` privately to a superuser URL
whose path names a dedicated test database distinct from the maintenance database `postgres`.
Omit `dbname` and `database` query parameters because they can override that path. The boundary
test migrates the named database. Each measurement creates a fresh database and restricted runtime
role, migrates from empty, runs a cluster-wide checkpoint and drops its database and roles.

```sh
SYNAPSE_MEASURE_RETENTION=1 go test -count=1 -v -timeout 15m \
  -run '^TestTelemetryRetention(Boundaries|Measurement)$' ./internal/infrastructure/persistence/postgres
```

Both studies used PostgreSQL 16.16 with a 3 CPU quota, 1 GiB memory and memory-plus-swap limit,
128 MiB shared memory, 128 PID limit, 64 MiB shared buffers, 4 MiB work memory and 8 KiB blocks.
Autovacuum was off. `fsync`, full-page writes, synchronous commit and I/O timing were on. The service
ran on a shared four-core Linux ARM64 host with Go 1.27, `GOMAXPROCS=3` and a 6 GiB Go memory
target. Its pgx clients used the private container network.
The SQL study used local psql on x86-64 with extracted DDL. The service used the full migrations
through 0288. Both enforced tenant RLS.

At 00:00 UTC on 1 November 2026 the hot and warm limits were one and two hours. For each seed
size, 10% expired, 10% were already warm, 10% were odd hot positions to delete, 10% were even
hot positions to mark warm, and 60% were recent. Each ten-event group used one sequence number.
The 32 sources rotated by group. Both exact cutoffs landed at position 9. The boundary test also
checked both parities and adjacent microseconds, a repeat sweep, another tenant and raw transport.

Each run added 16 warm-up batches of eight rows before vacuum, analyze, checkpoint and readback.
Starting counts were 24,128 and 240,128. A separate writer committed 640 sequential transactions,
each with eight individual prepared inserts. The target sweep start was 3 ms after the writer.
Only actual intervals determine overlap.

#### Instrumented SQL

The SQL baseline at `8182c72e` contained six writer controls and 24 sweeps, three repeats of each
combination below. Elapsed milliseconds include transaction setup, client exchanges, plan reporting,
row-count queries and commit. The clock starts after connection and preparation. No audit ran.

| Seed | Plan | Median alone (range) | Median with writer (range) |
|---:|---|---:|---:|
| 24,000 | First custom | 48.445 (43.667–53.611) | 50.958 (43.019–52.004) |
| 24,000 | Forced generic | 48.735 (39.928–60.675) | 46.484 (45.111–48.625) |
| 240,000 | First custom | 380.461 (371.769–901.256) | 353.137 (321.226–401.191) |
| 240,000 | Forced generic | 370.603 (350.123–370.764) | 407.830 (361.140–573.204) |

Of 72 plans, 36 used a custom plan on first execution under `auto` and 36 used
`force_generic_plan`. Each used a bitmap heap scan over `idx_telemetry_observed`. For
`q = seed / 10`, the direct child of each ModifyTable node saw q rows. Cumulative transaction
counts (deletes, updates) were (q, 0), (2q, 0) and (2q, q). The table sums shared block counters
once per statement root, across all 24 sweeps. Execution time excludes the rest of the transaction.

| Operation | Rows | Hits | Reads | Dirtied | Written | Execution ms |
|---|---:|---:|---:|---:|---:|---:|
| Expire | 316,800 | 333,318 | 6 | 6,948 | 0 | 321.212 |
| Down-sample | 316,800 | 354,876 | 0 | 13,884 | 0 | 563.099 |
| Mark warm | 316,800 | 4,120,889 | 9,563 | 22,196 | 7,375 | 4,502.124 |

All 11,520 writer transactions committed. Of those, 588 overlapped a sweep and 564 ran entirely
inside one. The original preflight pilot was outside the 30-trial series.

#### Ordinary service

The measurement on the service from `5ca24e5b` called `Service.Sweep` with the real repository and audit log.
Each `retention_trial=` JSON line records nanosecond intervals from a common monotonic origin.
The transaction spans repository entry through commit and return. Audit spans the subsequent
`Record` call. The service includes both and the intervening work. Setup, plan collection,
diagnostic counts and independent readback are outside these intervals. No plans were collected
during service calls. Each row below gives one pair. Times are in milliseconds.

| Seed | Repeat | Service | Transaction | Audit | Overlapping batches | Fully inside |
|---:|---:|---:|---:|---:|---:|---:|
| 24,000 | 1 | 52.740 | 47.800 | 4.737 | 14 | 12 |
| 24,000 | 2 | 51.720 | 47.387 | 4.326 | 12 | 10 |
| 24,000 | 3 | 52.765 | 48.102 | 4.657 | 15 | 13 |
| 240,000 | 1 | 486.841 | 482.319 | 4.514 | 119 | 117 |
| 240,000 | 2 | 713.616 | 708.429 | 5.177 | 31 | 29 |
| 240,000 | 3 | 479.009 | 474.249 | 4.749 | 122 | 120 |

The writer columns show **control / concurrent**. Throughput divides 5,120 rows by the interval
from the first transaction start to the last return from commit. Median and nearest-rank p95
cover all 640 batches per run, including tenant setup. For the last two columns, select the
concurrent batches that overlapped the service and the same ordinals in the control. Calculate
each run's median and nearest-rank p95 separately, then subtract each control statistic from
its concurrent counterpart. A batch overlaps if it starts before the service returns and ends
after the service starts. A fully
contained batch starts and ends within the call, including either boundary.

| Seed | Repeat | Rows/s | Median ms | p95 ms | Paired median Δ ms | Paired p95 Δ ms |
|---:|---:|---:|---:|---:|---:|---:|
| 24,000 | 1 | 2581 / 2748 | 3.031 / 2.835 | 3.560 / 3.438 | +0.702 | +3.831 |
| 24,000 | 2 | 2384 / 2773 | 2.718 / 2.856 | 3.503 / 3.326 | +1.940 | +2.773 |
| 24,000 | 3 | 2886 / 2856 | 2.749 / 2.700 | 3.069 / 3.579 | +0.670 | +1.930 |
| 240,000 | 1 | 2829 / 2669 | 2.808 / 2.766 | 3.347 / 3.953 | +0.909 | +2.929 |
| 240,000 | 2 | 2883 / 1695 | 2.797 / 2.900 | 3.130 / 22.045 | +20.375 | +26.784 |
| 240,000 | 3 | 2757 / 2653 | 2.905 / 2.815 | 3.309 / 3.832 | +0.850 | +3.605 |

The control ran first in repeats 1 and 3. Repeat 2 reversed the order. All six pairs are included.
A separate 24,000-row setup pilot checked the harness and was excluded before the series.
Readback verified every key, tier and timestamp, including all 5,120 fresh rows per run. Controls
ended at 29,248 and 245,248 rows with no audit. Sweeps left 24,448 and 197,248 rows with one
audit each. Each sweep expired q rows, down-sampled q and marked q warm. Only the first two
counts appeared in the audit.

Service calls took 51.720–52.765 ms at 24,000 and 479.009–713.616 ms at 240,000. The overlapping
samples depend on both sessions. In the second large pair, only 31 batches overlapped and
full-run writer p95 rose from 3.130 to 22.045 ms. These samples are too small to establish
a tail-latency threshold.
The studies used different clients, machines and timing boundaries. They establish no service
speedup, sustained capacity, production limit or partitioning benefit.

#### When to evaluate a migration

Evaluating a storage migration, such as time partitioning, needs observed evidence first:

- the sweep's elapsed time or lock waits exceed a stated budget, or delay concurrent ingest, at a declared
  seed size, with generic and custom plans and buffer counts recorded;
- table or index bloat after repeated sweeps that autovacuum does not recover;
- growth of `telemetry_batch_events` beyond a deployment's storage budget at the configured retention,
  or retention steps whose lock waits delay ingest or detection admission.

Any migration must keep tenant row-level security, the primary-key uniqueness of each relation, and the
exact sweep counts the audit reports. It must also be compared against the current layout under the same
workload; a gain from an unmeasured alternative is not evidence.

## Context

Milestone one (#422/#423) deliberately shipped **detections only** into Postgres and the hash-chained
evidence spine, precisely so this decision could be made with the real data shape in hand. Raw
telemetry is a different problem:

- **Volume.** Process, connect, file and privilege events run to **millions of rows per host per day**.
  A 1,000-host fleet at a conservative 2M events/host/day is ~**2 billion rows/day**, ~**60B/month**.
- **Access pattern.** Retro hunting is columnar and time-bounded: scan one or a few columns over a time
  window, filter by asset, aggregate. It is not the OLTP row-at-a-time pattern the system of record uses.
- **It must never touch the system of record.** A finding, a judgment, and the evidence chain must never
  wait on, or be coupled to, a telemetry store measured in billions of rows.

So telemetry gets its **own persistence port** and its **own store**, and the store choice is the single
largest cost fork in the platform. Hence this gate.

## Candidates compared

The figures below are the spike's estimates. None was measured on this repository.

| Store | Ingest (1 node, rough) | Retro-hunt latency (hot window) | Compression | Ops burden | Cost @ 1k-host fleet (self-hosted, 7d hot) |
|---|---|---|---|---|---|
| **ClickHouse** | 500k–1M+ rows/s | sub-second to seconds on a column+time scan over billions | ~10–30× (columnar + codecs) | Moderate: a real distributed system to run, but purpose-built | ~a few TB hot on disk after compression; a handful of nodes |
| **Postgres (time-partitioned, BRIN)** | ~50–150k rows/s per node before it hurts OLTP | seconds–minutes at billions; degrades sharply past the hot window | ~2–4× | Low: already operated | 10s of TB uncompressed; **does not hold at fleet scale** |
| **TimescaleDB** | better than raw PG on time-series; still row-store at heart | good in the hot window, weaker on wide column scans | ~3–7× (with compression) | Low–moderate: a PG extension | between PG and ClickHouse |
| **DuckDB / Parquet on object store** | batch-oriented, not a live-ingest server | excellent for archival scans, poor for interactive live ingest | ~10× (parquet) | Low infra, but you build the ingest/serving layer | cheap storage, but not an interactive hot tier |

## Decision

**Two-part decision, both parts binding:**

1. **ClickHouse is the target store at fleet scale.** It is the reference candidate in #424 and it is the
   right columnar engine for the volume and the three retro-hunt patterns. When a deployment runs a real
   fleet, telemetry is served by ClickHouse behind the `TelemetryStore` port.

2. **The CE milestone ships a Postgres-backed telemetry tier behind the same port.** The original decision
   called this tier time-partitioned. The shipped tier is an ordinary table with a time index, and
   partitioning remains a proposed option (see [Current state](#current-state-verified-2026-12-15)).
   synapse-ce must be self-contained: it cannot require an operator to stand up and learn ClickHouse to
   run or test the platform. The CE tier proves the *contract* (bounded/backpressured ingest, tiered
   retention with audited expiry, explicit sampling, batch-sequence gap visibility, and the three
   retro-hunt query shapes) on a **seeded volume within a stated latency bound**, at a scale a single
   Postgres node comfortably serves. It is honest about its ceiling: past the hot window / past fleet
   scale, the ClickHouse impl is the answer, and it drops into the identical port with **no domain
   change** because the columnar store never appears in a domain type.

**Reason.** The cost fork is real, but the *risk* is architectural coupling, not the engine choice: if
the columnar store leaked into domain types or into the finding/judgment/evidence path, swapping engines
would be a rewrite. By putting telemetry behind a dedicated port that no domain type references (enforced
by an architecture test) and shipping a correct, bounded, honest CE tier today, we get retro hunting now
and a clean ClickHouse swap later, and the expensive decision is paid for with a proven contract rather
than an assumption.

## Consequences

- A new port `ports.TelemetryStore` (`Ingest`/`Query`/`RetentionSweep`), used by nothing in the system-of-
  record path. An `arch_test.go` asserts the columnar store and its row types never leak into a domain
  package.
- Ingest is one coherent budget across the agent buffer (#410), transport (#409) and store rate; overflow
  at any stage is a **telemetry gap** on the affected host, never a silent drop.
- Retention is tiered: hot (interactive, full resolution) → warm (reduced resolution) → expiry, each
  boundary configurable and **expiry audited**.
- Sampling is explicit: a sampled high-volume class records its rate with the data, and a sampled window
  is never presented as complete.
- Telemetry is **not** hash-chained per event (the #405 decision); batches stay signed + sequence-numbered
  so a hunt sees a complete vs. lossy sequence.
- **Cost is observable:** the store reports its footprint (rows + bytes) per tenant/fleet so an operator
  predicts spend rather than discovers it.

## Config (proposed, not implemented)

These keys were proposed with the decision. None of them is read by `internal/platform/config`, and setting
them has no effect (see [Current state](#current-state-verified-2026-12-15)).

| Key | Default |
|---|---|
| `SYNAPSE_TELEMETRY_ENABLED` | `false` |
| `SYNAPSE_TELEMETRY_HOT` | `7d` |
| `SYNAPSE_TELEMETRY_WARM` | `30d` |
| `SYNAPSE_TELEMETRY_SAMPLE` | per high-volume class, recorded with the data |

## Out of scope

Response actions (#425); cross-region telemetry federation.

## Verification

The [Current state](#current-state-verified-2026-12-15) section rests on these checks, run on 2026-12-15
against a database migrated from empty by `postgres.MigrateLocked`:

```sql
-- relation kind, partitioning and row-level security
SELECT relname, relkind, relispartition, relrowsecurity, relforcerowsecurity
  FROM pg_class
 WHERE relname IN ('telemetry_events', 'telemetry_batch_events', 'telemetry_losses', 'telemetry_batch_commits');
SELECT count(*) FROM pg_partitioned_table;            -- 0

-- indexes and triggers of the two relations
SELECT tablename, indexname, indexdef FROM pg_indexes
 WHERE tablename IN ('telemetry_events', 'telemetry_batch_events');
SELECT tgrelid::regclass, tgname FROM pg_trigger
 WHERE NOT tgisinternal AND tgrelid::regclass::text IN ('telemetry_events', 'telemetry_batch_events');
```

```sh
# which code writes, deletes and wires each relation
grep -rn 'telemetry_events\|telemetry_batch_events' --include=*.go internal cmd | grep -v _test.go
grep -rn 'NewTelemetryRepository' --include=*.go cmd internal | grep -v _test.go
grep -rln 'usecase/fleet/telemetry"' --include=*.go cmd internal
grep -rnE 'SYNAPSE_TELEMETRY_(ENABLED|HOT|WARM|SAMPLE)' internal/platform/config
```

The sweep table came from a throwaway test that called `TelemetryRepository.Ingest`, `RetentionSweep`
(twice) and `Query` against that database with a fixed `now`.

[Batch event retention](#batch-event-retention) is read from the code that ships it: migration 0290,
`TelemetryTransportRepository.ExpireBatchEvents`, the `telemetryretention` runner and
`Config.ValidateTelemetryBatchRetention`. Its behavior is pinned by the store, runner and config tests,
not by the database run above.

```sh
grep -rn 'SYNAPSE_TELEMETRY_BATCH_RETENTION' internal/platform/config cmd/synapse-worker
grep -rn 'TelemetryBatchRetentionAuditAction' --include=*.go internal | grep -v _test.go
```
