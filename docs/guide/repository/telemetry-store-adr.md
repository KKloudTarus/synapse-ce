> Canonical source: [`docs/adr/0001-telemetry-store.md`](https://github.com/KKloudTarus/synapse-ce/blob/main/docs/adr/0001-telemetry-store.md). Do not edit this published mirror directly.

# ADR 0001: Columnar telemetry store for retro hunting (#424)

**Status:** Accepted · **Date:** 2026-08-11 · **Amended:** 2026-12-15 (#1908) · **Deciders:** blue-team pillar (#405)

This is the written spike issue #424 gates its implementation behind: a comparison of candidate stores
for raw blue-team telemetry, naming the decision and the reason, with a cost estimate at a stated fleet
size. The implementation PR references this ADR.

The 2026-12-15 amendment adds [Current state](#current-state-verified-2026-12-15), which records the
layout that actually ships. Where the decision below describes time partitioning or `SYNAPSE_TELEMETRY_*`
settings, it describes a proposed design, not shipped behavior.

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
| Created by | migration 0075 | migrations 0109 and 0122 |
| Written by | `TelemetryRepository.Ingest`, which no binary constructs (see below) | `POST /api/v1/fleet/telemetry` through `TelemetryTransportRepository`, when `SYNAPSE_FLEET_TELEMETRY_INGEST_ENABLED=true` |
| Primary key | `(tenant_id, host_id, class, seq, idx)` | `(tenant_id, agent_id, stream_id, epoch, sequence, event_id)` |
| Time index | BRIN on `observed_at`, and btree `(tenant_id, asset_id, observed_at)` | none; the only other index is btree `(tenant_id, agent_id, stream_id, epoch, sequence)` |
| Lifecycle | `RetentionSweep` expires, down-samples and marks rows (below) | none: triggers reject `UPDATE` and `TRUNCATE`, and no code path deletes rows, so the table grows without bound |

Migration 0109's comment calls the transport rows expirable. No code implements that expiry. The
retention sweep never deletes rows in `telemetry_losses` (migration 0106); it adds or extends one
`sampled` row for each batch it down-samples (below).

The retro-hunt API (`POST /api/v1/fleet/assets/{id}/retro-hunt`) reads neither table. It reads
`endpoint_timeline` (migration 0111), an append-only projection of endpoint transitions.

### What runs in a shipped deployment

No binary under `cmd/` constructs `postgres.TelemetryRepository` or the `usecase/fleet/telemetry`
service; only tests do. In a shipped deployment, therefore:

- `telemetry_events` receives no writes, and the transport does not copy delivered events into it;
- no retention sweep is scheduled, and no `telemetry.retention_sweep` audit entry is written;
- the `SYNAPSE_TELEMETRY_ENABLED`, `SYNAPSE_TELEMETRY_HOT`, `SYNAPSE_TELEMETRY_WARM` and
  `SYNAPSE_TELEMETRY_SAMPLE` settings in [Config](#config-proposed-not-implemented) do not exist in
  `internal/platform/config`. The hot and warm boundaries are constructor arguments
  (`NewTelemetryRepository(pool, hot, warm)`) that only tests pass;
- the store footprint (`TelemetryRepository.Footprint`) measures only `telemetry_events`, so it does not
  report the relation that actually grows, `telemetry_batch_events`.

To size the storage a deployment uses today, measure `telemetry_batch_events` directly, for example with
`pg_total_relation_size('telemetry_batch_events')`.

### Retention sweep semantics

These semantics describe the code path the tests exercise. They apply to `telemetry_events` only.

`RetentionSweep(now)` computes `hotCut = now - hot` and `warmCut = now - warm`, then runs five
statements in one transaction scoped to the caller's tenant:

1. **Down-sample:** delete rows with `warmCut < observed_at <= hotCut`, `tier = 'hot'` and an odd `idx`,
   except rows of an exempt class (below). The count is reported as `warm_downsampled`. The same statement
   writes one `telemetry_losses` row with disposition `sampled` per batch it thinned (below).
2. **Mark:** set `tier = 'warm'` on the remaining rows in that window and double their `sample_rate`,
   except on rows of an exempt class, which keep theirs. This count is not reported.
3. **Carry:** for each batch with rows about to expire and no `sampled` loss yet, add the expiring warm
   survivors, and any count those rows already carry, to `carried_kept` on the batch's oldest remaining
   row. A batch with no remaining row keeps the count in `telemetry_expired_survivors`. Either way that
   record lists the indexes that expire, with a zero count when a remaining row holds it. Ingest refuses
   those indexes, so neither a replay of the whole batch nor a later delivery that extends the accepted
   prefix stores an expired event again; a longer prefix stores only the events the store never held. The
   batch's first `sampled` loss adds the carried counts to its kept count. Without it, a survivor that
   expires before the sweep that drops its neighbour would be missing from the totals.
4. **Expire:** delete rows with `observed_at <= warmCut`. The count is reported as `expired`. Expiry runs
   last so that a batch's first `sampled` loss still counts the warm survivors that expire in the same
   sweep. With the carry step, the loss totals do not depend on the sweep schedule.
5. **Prune:** delete `telemetry_expired_survivors` rows last written at or before `warmCut`. A record
   lives one warm period, so a batch whose events span less than the warm window keeps its count until a
   later delivery's events are thinned, and the table holds at most one row per batch that expired within
   the last warm period.

**Exempt classes.** The `privilege` and `file` classes are never down-sampled. They are the classes
`telemetry.MustNotShed` protects, the same set the ingest path refuses to sample or truncate. Both
stores take the set from that function: the in-memory store calls it per row, and Postgres receives
`telemetry.MustNotShedClasses()` as a `text[]` parameter. Rows of these classes move to the warm tier at
full fidelity with `sample_rate` unchanged and no `sampled` loss, so a hunt over them stays complete when
nothing else is missing. They still expire at `warmCut`. The `process` and `network` classes are
down-sampled.

Both cutoffs are inclusive: a row observed exactly at `hotCut` enters the warm tier, and a row observed
exactly at `warmCut` expires. `idx` is the event's position inside its ingest batch, so down-sampling keeps
positions 0, 2, 4 and so on of each batch of a non-exempt class. A batch of one event keeps that event; it
is not a 1-in-2 sample of a host's events overall. Running the sweep again with the same `now` changes nothing.

A probe with `hot = 7d`, `warm = 30d` and seven batches of four events gave these results:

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
doubles it on every row of a non-exempt class that moves from hot to warm, so an agent-sampled 1-in-10 row
becomes 1-in-20. A row of an exempt class lost no neighbour and keeps its rate. The
doubled value is `LEAST(GREATEST(sample_rate, 1)::bigint * 2, 2147483647)` in Postgres and the same
arithmetic in the in-memory store: a rate of 1073741823 becomes 2147483646 in both, and only a larger
rate saturates at 2147483647. Only rows still `tier = 'hot'` are touched, so a second sweep does not
compound the factor.

A survivor's rate covers only the windows that contain the survivor. A hunt window that held only
deleted events, for example `[t + 1s, t + 2s]` over a two-event batch at `t` and `t + 1s`, returns no rows.
The down-sample statement therefore records each thinned batch as a `telemetry_losses` row with
disposition `sampled`, reason `retention warm down-sample keeps one event in two`, the observed-time
span of the deleted events, the deleted count, and the even-`idx` rows of that batch kept in the window.
A batch that straddles `hotCut` enters the warm window over several sweeps and keeps one row whose
counts follow each event once. A sweep that deletes events from the batch adds them and the survivors that
enter with them; the batch's first row also counts survivors that turned warm in earlier sweeps. A sweep
that only turns survivors warm adds them to an existing row. The span widens with each deletion. The row's
`dropped_idx` lists the batch indexes the sweeps deleted, and ingest refuses an event with one of those
indexes: a redelivered copy would be deleted and counted again. Any other index is stored. The service can
admit a prefix of a batch and a later delivery a longer one, so an index the store never held is new.
`RetentionSweep` takes a per-tenant advisory lock before its first statement and ingest takes the same
key shared. Under READ COMMITTED, two overlapping sweeps would otherwise both count a survivor before either
sees the other's promotion, and a redelivery waiting on a row the sweep deletes would insert it again
without seeing the new loss. Migration 0292 adds `sampled` to the disposition check and the `dropped_idx`
column, and its rollback deletes the `sampled` rows of every tenant before it drops the column and
restores the narrower check.

A hunt reports a window as sampled when any matched row has `sample_rate > 1` or any overlapping loss
has disposition `sampled`; the second case raises the reported rate to at least 2. That 2 is a lower
bound, because the loss row does not carry the agent's rate: for a 1-in-10 batch a window over only the
deleted event reports 2, and a window that also holds a survivor reports 20. A sampled window is
never complete. The narrow window above reports zero events with `sampled=true`, `max_sample_rate=2` and
`complete=false`. Both stores pin this in `TestTelemetryWarmDownsampleReportsSampled`.

### Sizing and measurements

No sizing statement in this ADR has been measured on this repository. The figures in
[Candidates compared](#candidates-compared) are estimates from the original spike, not benchmarks.
No reviewed measurement of the sweep's cost under concurrent writes exists yet; #1907 tracks that
measurement, and this ADR will cite it only after review.

Keep two quantities apart. The transport ingest rate measures writes to `telemetry_batch_events`. The
sweep cost measures deletes and updates on `telemetry_events`. A figure for one says nothing about the
other, and neither establishes a production service level.

Evaluating a storage migration, such as time partitioning, needs observed evidence first:

- the sweep's elapsed time or lock waits exceed a stated budget, or delay concurrent ingest, at a declared
  seed size, with generic and custom plans and buffer counts recorded;
- table or index bloat after repeated sweeps that autovacuum does not recover;
- growth of `telemetry_batch_events`, which has no lifecycle, beyond a deployment's storage budget.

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
