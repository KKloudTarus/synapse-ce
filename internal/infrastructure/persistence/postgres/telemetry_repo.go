package postgres

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/KKloudTarus/synapse-ce/internal/domain/detection"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/domain/telemetry"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

// TelemetryRepository is the CE columnar-tier store (migration 0075) behind ports.TelemetryStore,
// tenant-scoped via WithTenant/RLS. It is reached only through the port and appears in no domain type.
type TelemetryRepository struct {
	pool *pgxpool.Pool
	hot  time.Duration
	warm time.Duration
}

var _ ports.TelemetryStore = (*TelemetryRepository)(nil)

// NewTelemetryRepository constructs the store with the hot/warm tier boundaries (ADR 0001 config).
func NewTelemetryRepository(pool *pgxpool.Pool, hot, warm time.Duration) *TelemetryRepository {
	return &TelemetryRepository{pool: pool, hot: hot, warm: warm}
}

// telemetrySweepLockSQL and telemetryIngestLockSQL serialize the retention sweep with ingest and with
// other sweeps of the same tenant. Under READ COMMITTED every statement reads its own snapshot, so without
// the lock two overlapping sweeps each count the same hot survivor before either can see the other's
// promotion, and a redelivery that waits on a row the sweep is deleting inserts it again without seeing the
// new Sampled loss. The sweep takes the tenant key exclusively before its first statement, and ingest takes
// it shared, so ingests of one tenant still run in parallel. Each statement after the lock reads a snapshot
// that holds every commit made before the lock was granted. The keys are transaction-scoped and released
// at commit or rollback.
const (
	telemetrySweepLockSQL  = `SELECT pg_advisory_xact_lock(hashtextextended('telemetry-events:' || $1, 0))`
	telemetryIngestLockSQL = `SELECT pg_advisory_xact_lock_shared(hashtextextended('telemetry-events:' || $1, 0))`
)

// ingestTelemetryEventSQL inserts one event, idempotent on (tenant, host, class, seq, idx).
//
// The warm down-sample deletes the odd-idx rows of a batch, so the primary key alone would accept a
// redelivered copy of a thinned event, and the next sweep would drop it and count it a second time. The
// batch's Sampled loss lists the indexes the sweep deleted in dropped_idx, and an event with one of those
// indexes is not inserted again. Any other index is stored: the service can admit a prefix of a batch and a
// later delivery a longer prefix, so an index the store never held is new, not thinned. An index the
// primary key already holds is a no-op. An index whose warm survivor expired before the batch's first loss
// is listed in telemetry_expired_survivors and refused too, so neither a longer prefix nor a replay of the
// whole batch can bring it back.
const ingestTelemetryEventSQL = `
INSERT INTO telemetry_events
  (tenant_id, host_id, asset_id, agent_id, class, seq, idx, sample_rate, event, observed_at, tier)
SELECT $1::text, $2::text, $3::text, $4::text, $5::text, $6::bigint, $7::int, $8::int, $9::jsonb, $10::timestamptz, 'hot'
WHERE NOT EXISTS (
    SELECT 1 FROM telemetry_losses l
    WHERE l.tenant_id = $1::text AND l.host_id = $2::text AND l.class = $5::text AND l.seq = $6::bigint
      AND l.disposition = 'sampled' AND $7::int = ANY(l.dropped_idx))
  AND NOT EXISTS (
    SELECT 1 FROM telemetry_expired_survivors x
    WHERE x.tenant_id = $1::text AND x.host_id = $2::text AND x.class = $5::text AND x.seq = $6::bigint
      AND $7::int = ANY(x.expired_idx))
ON CONFLICT (tenant_id, host_id, class, seq, idx) DO NOTHING`

// Ingest bulk-inserts the batch's events, idempotent on (tenant, host, class, seq, idx), including events a
// warm down-sample already thinned.
func (r *TelemetryRepository) Ingest(ctx context.Context, batch ports.TelemetryBatch) error {
	if len(batch.Events) == 0 {
		return nil
	}
	// Write under the AUTHENTICATED ctx tenant (not the wire batch's self-declared tenant); the usecase
	// has already asserted they match, and RLS WITH CHECK rejects a row whose tenant_id differs from the
	// GUC — so a forged batch tenant cannot land in another partition.
	return WithContextTenant(ctx, r.pool, func(tx pgx.Tx) error {
		tenant, _ := shared.TenantFrom(ctx) // WithContextTenant already refused a missing tenant
		if _, err := tx.Exec(ctx, telemetryIngestLockSQL, tenant.String()); err != nil {
			return fmt.Errorf("lock telemetry ingest: %w", err)
		}
		for i, ev := range batch.Events {
			payload, err := json.Marshal(ev)
			if err != nil {
				return fmt.Errorf("marshal telemetry event: %w", err)
			}
			if _, err := tx.Exec(ctx, ingestTelemetryEventSQL,
				batch.TenantID.String(), batch.HostID.String(), batch.AssetID.String(), batch.AgentID.String(),
				string(batch.Class), int64(batch.Sequence), i, batch.SampleRate, payload, ev.At.UTC()); err != nil {
				return fmt.Errorf("insert telemetry event: %w", err)
			}
		}
		return nil
	})
}

// LastSequence returns the highest stored seq for a (host, class) in the ctx tenant.
func (r *TelemetryRepository) LastSequence(ctx context.Context, hostID shared.ID, class detection.Class) (uint64, error) {
	var last int64
	err := WithContextTenant(ctx, r.pool, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT COALESCE(max(seq),0) FROM telemetry_events WHERE host_id=$1 AND class=$2`,
			hostID.String(), string(class)).Scan(&last)
	})
	if err != nil {
		return 0, err
	}
	return uint64(last), nil
}

// RecordLoss persists a Truncated/Dropped loss record for the ctx tenant, idempotent on
// (host, class, seq, disposition) via the primary key, so a re-ingest records one loss.
func (r *TelemetryRepository) RecordLoss(ctx context.Context, loss ports.TelemetryLoss) error {
	if err := loss.Validate(); err != nil {
		return err
	}
	if _, ok := shared.TenantFrom(ctx); !ok {
		return fmt.Errorf("%w: telemetry loss requires a tenant in context", shared.ErrValidation)
	}
	loss.FromAt = loss.FromAt.UTC().Truncate(time.Microsecond)
	loss.ToAt = loss.ToAt.UTC().Truncate(time.Microsecond)
	return WithContextTenant(ctx, r.pool, func(tx pgx.Tx) error {
		tenant, _ := shared.TenantFrom(ctx)
		tag, err := tx.Exec(ctx, `
			INSERT INTO telemetry_losses
			  (tenant_id, host_id, asset_id, class, seq, disposition, observed_count, kept_count, dropped_count, reason, from_at, to_at)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)
			ON CONFLICT (tenant_id, host_id, class, seq, disposition) DO NOTHING`,
			tenant.String(), loss.HostID.String(), loss.AssetID.String(), string(loss.Class), int64(loss.Sequence), string(loss.Disposition),
			loss.ObservedCount, loss.KeptCount, loss.DroppedCount, loss.Reason, loss.FromAt, loss.ToAt)
		if err != nil {
			return fmt.Errorf("insert telemetry loss: %w", err)
		}
		if tag.RowsAffected() == 1 {
			return nil
		}
		var existing ports.TelemetryLoss
		var sequence int64
		if err := tx.QueryRow(ctx, `
			SELECT host_id, asset_id, class, seq, disposition,
			       observed_count, kept_count, dropped_count, reason, from_at, to_at
			FROM telemetry_losses
			WHERE tenant_id=$1 AND host_id=$2 AND class=$3 AND seq=$4 AND disposition=$5`,
			tenant.String(), loss.HostID.String(), string(loss.Class), int64(loss.Sequence), string(loss.Disposition)).Scan(
			&existing.HostID, &existing.AssetID, &existing.Class, &sequence, &existing.Disposition,
			&existing.ObservedCount, &existing.KeptCount, &existing.DroppedCount, &existing.Reason,
			&existing.FromAt, &existing.ToAt,
		); err != nil {
			return fmt.Errorf("read telemetry loss collision: %w", err)
		}
		if sequence < 0 {
			return fmt.Errorf("%w: persisted telemetry loss has a negative sequence", shared.ErrConflict)
		}
		existing.Sequence = uint64(sequence)
		existing.FromAt = existing.FromAt.UTC().Truncate(time.Microsecond)
		existing.ToAt = existing.ToAt.UTC().Truncate(time.Microsecond)
		if existing != loss {
			return fmt.Errorf("%w: telemetry loss identity is already committed to different immutable facts", shared.ErrConflict)
		}
		return nil
	})
}

// defaultHuntCap bounds how many event rows a single hunt loads into memory when the caller sets no
// Limit — a store defined by its volume must never let one query pull the whole window into RAM. The
// completeness metadata (sampled / sequence gaps) is still computed over the FULL window (cheap
// aggregate + distinct-seq queries), so a capped result is still honestly reported as incomplete.
const defaultHuntCap = 50000

// Query runs a retro-hunt over a window and reports completeness honestly (sampled + sequence gaps).
func (r *TelemetryRepository) Query(ctx context.Context, q ports.HuntQuery) (ports.HuntResult, error) {
	// Build a SARGABLE WHERE: only the set fields become predicates, so the (tenant, host, class, seq) and
	// (tenant, asset, observed_at) btrees are usable rather than defeated by `($1='' OR col=$1)`.
	conds := []string{"TRUE"}
	args := []any{}
	add := func(cond string, val any) {
		args = append(args, val)
		conds = append(conds, fmt.Sprintf(cond, len(args)))
	}
	if q.HostID != "" {
		add("host_id = $%d", q.HostID.String())
	}
	if q.AssetID != "" {
		add("asset_id = $%d", q.AssetID.String())
	}
	if q.Class != "" {
		add("class = $%d", string(q.Class))
	}
	if !q.Since.IsZero() {
		add("observed_at >= $%d", q.Since.UTC())
	}
	if !q.Until.IsZero() {
		add("observed_at <= $%d", q.Until.UTC())
	}
	where := strings.Join(conds, " AND ")
	rowCap := q.Limit
	if rowCap <= 0 || rowCap > defaultHuntCap {
		rowCap = defaultHuntCap
	}

	res := ports.HuntResult{MaxSampleRate: 1}
	seqsByHostClass := map[telemetryKey][]uint64{}
	err := WithContextTenant(ctx, r.pool, func(tx pgx.Tx) error {
		// 1. The (bounded) event rows.
		rows, err := tx.Query(ctx, `SELECT event FROM telemetry_events WHERE `+where+` ORDER BY observed_at ASC LIMIT `+fmt.Sprint(rowCap), args...)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var payload []byte
			if err := rows.Scan(&payload); err != nil {
				return err
			}
			var ev detection.Event
			if err := json.Unmarshal(payload, &ev); err != nil {
				return fmt.Errorf("unmarshal telemetry event: %w", err)
			}
			res.Events = append(res.Events, ev)
		}
		if err := rows.Err(); err != nil {
			return err
		}
		// 2. Completeness over the FULL window (not just the capped rows): max sample rate + distinct seqs.
		if err := tx.QueryRow(ctx, `SELECT COALESCE(max(sample_rate),1) FROM telemetry_events WHERE `+where, args...).Scan(&res.MaxSampleRate); err != nil {
			return err
		}
		seqRows, err := tx.Query(ctx, `SELECT host_id, class, seq FROM telemetry_events WHERE `+where+` GROUP BY host_id, class, seq ORDER BY host_id, class, seq`, args...)
		if err != nil {
			return err
		}
		defer seqRows.Close()
		for seqRows.Next() {
			var host, class string
			var seq int64
			if err := seqRows.Scan(&host, &class, &seq); err != nil {
				return err
			}
			k := telemetryKey{host: shared.ID(host), class: detection.Class(class)}
			seqsByHostClass[k] = append(seqsByHostClass[k], uint64(seq))
		}
		if err := seqRows.Err(); err != nil {
			return err
		}
		// 3. First-class losses intersecting the window, windowed by the SAME host/asset/class/time
		// dimensions as the events — so an asset-pivot hunt surfaces losses and a truncated/dropped window
		// is never presented as complete on an asset pivot (losses carry an asset_id for this).
		lossConds := []string{"TRUE"}
		lossArgs := []any{}
		laddc := func(cond string, val any) {
			lossArgs = append(lossArgs, val)
			lossConds = append(lossConds, fmt.Sprintf(cond, len(lossArgs)))
		}
		if q.HostID != "" {
			laddc("host_id = $%d", q.HostID.String())
		}
		if q.AssetID != "" {
			laddc("asset_id = $%d", q.AssetID.String())
		}
		if q.Class != "" {
			laddc("class = $%d", string(q.Class))
		}
		// Overlap, not point containment: to_at >= since AND from_at <= until.
		if !q.Since.IsZero() {
			laddc("to_at >= $%d", q.Since.UTC())
		}
		if !q.Until.IsZero() {
			laddc("from_at <= $%d", q.Until.UTC())
		}
		lossRows, err := tx.Query(ctx, `
			SELECT host_id, asset_id, class, seq, disposition, observed_count, kept_count, dropped_count, reason, from_at, to_at
			FROM telemetry_losses WHERE `+strings.Join(lossConds, " AND ")+` ORDER BY from_at ASC`, lossArgs...)
		if err != nil {
			return err
		}
		defer lossRows.Close()
		for lossRows.Next() {
			var (
				l                        ports.TelemetryLoss
				host, asset, class, disp string
				seq                      int64
			)
			if err := lossRows.Scan(&host, &asset, &class, &seq, &disp, &l.ObservedCount, &l.KeptCount, &l.DroppedCount, &l.Reason, &l.FromAt, &l.ToAt); err != nil {
				return err
			}
			l.HostID, l.AssetID, l.Class, l.Sequence, l.Disposition = shared.ID(host), shared.ID(asset), detection.Class(class), uint64(seq), telemetry.LossDisposition(disp)
			res.Losses = append(res.Losses, l)
		}
		return lossRows.Err()
	})
	if err != nil {
		return ports.HuntResult{}, fmt.Errorf("telemetry query: %w", err)
	}
	res.Sampled = res.MaxSampleRate > 1
	// A window overlapping a retention-thinned span is sampled at no less than the warm 1-in-2 rate, even
	// when no surviving row inside the window carries the doubled rate.
	for _, l := range res.Losses {
		if l.Disposition == telemetry.Sampled {
			res.Sampled = true
			if res.MaxSampleRate < 2 {
				res.MaxSampleRate = 2
			}
			break
		}
	}
	res.SequenceGaps = telemetryGaps(seqsByHostClass)
	res.Complete = !res.Sampled && len(res.SequenceGaps) == 0 && len(res.Losses) == 0
	res.RowsScanned = len(res.Events)
	return res, nil
}

// warmDownsampleSQL deletes the odd-idx hot rows that entered the warm window ($1 hotCut, $2 warmCut),
// skipping the never-shed classes in $5 (telemetry.MustNotShedClasses). In the same statement it keeps
// one Sampled loss per thinned batch: the span of the dropped events, the dropped count, and the batch's
// survivors in the window. A hunt windows the loss by its span, so a window that held only dropped events
// is reported sampled even though no survivor matches it. Every CTE reads the statement's snapshot, so
// the entering rows are seen before the UPDATE that marks them warm.
//
// The counts follow each event once. A batch that straddles hotCut is thinned over several sweeps, and a
// survivor can turn warm in a sweep that drops nothing from its batch. In recorded, a batch with drops in
// this sweep adds its drops and its entering survivors; when the batch has no loss yet, it also adds the
// survivors that turned warm in earlier sweeps, which no loss counted. already_warm includes survivors past
// warmCut: RetentionSweep expires them only after this statement, so the totals do not depend on whether a
// sweep ran between a survivor's promotion and its expiry. expired_carry adds the survivors of a batch whose
// every row expired before its first loss, kept in telemetry_expired_survivors, and consumed clears that
// count once the loss holds it. In extended, a batch that already
// has a loss and only gains survivors in this sweep adds them, so a later drop does not leave them out.
//
// dropped_idx accumulates the indexes each sweep deleted, so ingest can refuse a redelivered copy of a
// thinned event without refusing an index the store never held. A row is deleted once, so an index never
// appears twice.
//
// INSERT ... ON CONFLICT checks the row's constraints before it looks for the conflict, and the counts check
// requires dropped_count > 0, so a batch with no drops in this sweep is updated in place and never proposed
// as an insert. The two CTEs touch disjoint batches. The tenant predicate keeps a role that bypasses RLS
// from thinning, or attributing a loss to, another tenant. The statement relies on RetentionSweep holding
// the tenant's sweep lock: the counts are exact only when no other sweep or ingest of the tenant commits
// between the snapshot and the commit.
const warmDownsampleSQL = `
WITH dropped AS (
    DELETE FROM telemetry_events
    WHERE tenant_id = $3 AND observed_at <= $1 AND observed_at > $2 AND tier = 'hot' AND (idx % 2) = 1
      AND NOT (class = ANY($5::text[]))
    RETURNING host_id, asset_id, class, seq, idx, observed_at
),
thinned AS (
    SELECT host_id, class, seq, min(asset_id) AS asset_id, count(*) AS dropped_count,
           min(observed_at) AS from_at, max(observed_at) AS to_at,
           array_agg(idx ORDER BY idx) AS dropped_idx
    FROM dropped
    GROUP BY host_id, class, seq
),
entering AS (
    SELECT host_id, class, seq, count(*) AS kept_count
    FROM telemetry_events
    WHERE tenant_id = $3 AND observed_at <= $1 AND observed_at > $2 AND tier = 'hot' AND (idx % 2) = 0
    GROUP BY host_id, class, seq
),
recorded_before AS (
    SELECT host_id, class, seq
    FROM telemetry_losses
    WHERE tenant_id = $3 AND disposition = 'sampled'
),
already_warm AS (
    SELECT e.host_id, e.class, e.seq,
           count(*) FILTER (WHERE e.tier = 'warm') + COALESCE(sum(e.carried_kept), 0) AS kept_count
    FROM telemetry_events e
    JOIN thinned t ON t.host_id = e.host_id AND t.class = e.class AND t.seq = e.seq
    WHERE e.tenant_id = $3
      AND NOT EXISTS (SELECT 1 FROM recorded_before r
                      WHERE r.host_id = e.host_id AND r.class = e.class AND r.seq = e.seq)
    GROUP BY e.host_id, e.class, e.seq
),
expired_carry AS (
    SELECT x.host_id, x.class, x.seq, x.carried_kept AS kept_count
    FROM telemetry_expired_survivors x
    JOIN thinned t ON t.host_id = x.host_id AND t.class = x.class AND t.seq = x.seq
    WHERE x.tenant_id = $3 AND x.carried_kept > 0
      AND NOT EXISTS (SELECT 1 FROM recorded_before r
                      WHERE r.host_id = x.host_id AND r.class = x.class AND r.seq = x.seq)
),
consumed AS (
    UPDATE telemetry_expired_survivors x
    SET carried_kept = 0
    FROM expired_carry c
    WHERE x.tenant_id = $3 AND x.host_id = c.host_id AND x.class = c.class AND x.seq = c.seq
    RETURNING 1
),
recorded AS (
    INSERT INTO telemetry_losses (tenant_id, host_id, asset_id, class, seq, disposition,
        observed_count, kept_count, dropped_count, reason, from_at, to_at, dropped_idx)
    SELECT $3::text, t.host_id, t.asset_id, t.class, t.seq, 'sampled',
           t.dropped_count + COALESCE(n.kept_count, 0) + COALESCE(w.kept_count, 0) + COALESCE(c.kept_count, 0),
           COALESCE(n.kept_count, 0) + COALESCE(w.kept_count, 0) + COALESCE(c.kept_count, 0), t.dropped_count,
           $4::text, t.from_at, t.to_at, t.dropped_idx
    FROM thinned t
    LEFT JOIN entering n ON n.host_id = t.host_id AND n.class = t.class AND n.seq = t.seq
    LEFT JOIN already_warm w ON w.host_id = t.host_id AND w.class = t.class AND w.seq = t.seq
    LEFT JOIN expired_carry c ON c.host_id = t.host_id AND c.class = t.class AND c.seq = t.seq
    ON CONFLICT (tenant_id, host_id, class, seq, disposition) DO UPDATE SET
        observed_count = telemetry_losses.observed_count + EXCLUDED.observed_count,
        kept_count     = telemetry_losses.kept_count + EXCLUDED.kept_count,
        dropped_count  = telemetry_losses.dropped_count + EXCLUDED.dropped_count,
        from_at        = LEAST(telemetry_losses.from_at, EXCLUDED.from_at),
        to_at          = GREATEST(telemetry_losses.to_at, EXCLUDED.to_at),
        dropped_idx    = telemetry_losses.dropped_idx || EXCLUDED.dropped_idx
    RETURNING 1
),
extended AS (
    UPDATE telemetry_losses l
    SET observed_count = l.observed_count + n.kept_count,
        kept_count     = l.kept_count + n.kept_count
    FROM entering n
    WHERE l.tenant_id = $3 AND l.disposition = 'sampled'
      AND l.host_id = n.host_id AND l.class = n.class AND l.seq = n.seq
      AND NOT EXISTS (SELECT 1 FROM thinned t
                      WHERE t.host_id = n.host_id AND t.class = n.class AND t.seq = n.seq)
    RETURNING 1
)
SELECT count(*) FROM dropped`

// telemetryCarrySQL moves the count of expiring warm survivors, and any count they already carry, onto
// the oldest remaining row of their batch when the batch has no Sampled loss yet. One survivor can expire
// before the sweep that drops its neighbour records the batch's first loss; without the carry that loss
// would miss it, and the totals would depend on the sweep schedule. already_warm in warmDownsampleSQL
// adds the carried counts of every row of a thinned batch, the rows dropped in that statement included,
// since every CTE reads the same snapshot. A batch with no remaining row keeps the count in
// telemetry_expired_survivors: a later delivery can extend the accepted prefix, and the sweep that drops one
// of the new events records the first loss with it. Either way the record lists the indexes that expire, so
// neither a longer prefix nor a replay of the whole batch stores an expired event again; when a remaining
// row holds the count the record carries zero. Classes telemetry.MustNotShed protects never record a
// Sampled loss, so they are not carried. The expiring and heir lookups use the primary key (tenant, host,
// class, seq, idx). $1 = warmCut, $2 = tenant, $3 = the sweep time, $4 = the never-shed classes.
const telemetryCarrySQL = `
WITH expiring AS (
    SELECT host_id, class, seq,
           count(*) FILTER (WHERE tier = 'warm') + COALESCE(sum(carried_kept), 0) AS kept_count,
           array_agg(idx ORDER BY idx) AS expired_idx
    FROM telemetry_events
    WHERE tenant_id = $2 AND observed_at <= $1 AND NOT (class = ANY($4::text[]))
    GROUP BY host_id, class, seq
),
pending AS (
    SELECT x.host_id, x.class, x.seq, x.kept_count, x.expired_idx
    FROM expiring x
    WHERE x.kept_count > 0
      AND NOT EXISTS (SELECT 1 FROM telemetry_losses l
                      WHERE l.tenant_id = $2 AND l.disposition = 'sampled'
                        AND l.host_id = x.host_id AND l.class = x.class AND l.seq = x.seq)
),
heir AS (
    SELECT DISTINCT ON (e.host_id, e.class, e.seq) e.host_id, e.class, e.seq, e.idx
    FROM telemetry_events e
    JOIN pending p ON p.host_id = e.host_id AND p.class = e.class AND p.seq = e.seq
    WHERE e.tenant_id = $2 AND e.observed_at > $1
    ORDER BY e.host_id, e.class, e.seq, e.observed_at, e.idx
),
carried AS (
    UPDATE telemetry_events e
    SET carried_kept = (e.carried_kept + p.kept_count)::int
    FROM heir h
    JOIN pending p ON p.host_id = h.host_id AND p.class = h.class AND p.seq = h.seq
    WHERE e.tenant_id = $2 AND e.host_id = h.host_id AND e.class = h.class AND e.seq = h.seq AND e.idx = h.idx
    RETURNING 1
)
INSERT INTO telemetry_expired_survivors (tenant_id, host_id, class, seq, carried_kept, expired_idx, recorded_at)
SELECT $2::text, p.host_id, p.class, p.seq,
       CASE WHEN h.idx IS NULL THEN p.kept_count ELSE 0 END::int, p.expired_idx, $3::timestamptz
FROM pending p
LEFT JOIN heir h ON h.host_id = p.host_id AND h.class = p.class AND h.seq = p.seq
ON CONFLICT (tenant_id, host_id, class, seq) DO UPDATE SET
    carried_kept = telemetry_expired_survivors.carried_kept + EXCLUDED.carried_kept,
    expired_idx  = telemetry_expired_survivors.expired_idx || EXCLUDED.expired_idx,
    recorded_at  = EXCLUDED.recorded_at`

// RetentionSweep down-samples the warm window (drops 1-in-2 by idx for reduced resolution) and expires
// the past-warm window, for the ctx tenant. Returns the counts so the caller can audit the expiry.
func (r *TelemetryRepository) RetentionSweep(ctx context.Context, now time.Time) (ports.SweepReport, error) {
	rep := ports.SweepReport{At: now}
	hotCut := now.Add(-r.hot).UTC()
	warmCut := now.Add(-r.warm).UTC()
	err := WithContextTenant(ctx, r.pool, func(tx pgx.Tx) error {
		tenant, _ := shared.TenantFrom(ctx) // WithContextTenant already refused a missing tenant
		// Serialize with every other sweep and ingest of this tenant before the first snapshot is taken.
		if _, err := tx.Exec(ctx, telemetrySweepLockSQL, tenant.String()); err != nil {
			return fmt.Errorf("lock telemetry sweep: %w", err)
		}
		// Down-sample the warm window: drop odd-idx hot rows entering warm (reduced resolution), and record
		// each thinned batch as a Sampled loss spanning its dropped events. This runs before the expiry, so
		// a batch's first loss still counts the warm survivors that expire in this sweep. Classes
		// telemetry.MustNotShed protects are never dropped: they move to warm at full fidelity...
		protected := mustNotShedClassNames()
		if err := tx.QueryRow(ctx, warmDownsampleSQL, hotCut, warmCut, tenant.String(), telemetry.WarmDownsampleReason, protected).Scan(&rep.WarmDownsampled); err != nil {
			return fmt.Errorf("downsample telemetry: %w", err)
		}
		// ...and mark the survivors warm. A warm row stands for itself and the dropped row next to it, so
		// its sample rate doubles (capped at the INT range): a hunt over the warm window then reports
		// Sampled and never presents the reduced-resolution window as complete. Only rows still 'hot' are
		// touched, so a rerun never compounds the factor.
		// A protected-class row lost nothing, so it keeps its rate.
		if _, err := tx.Exec(ctx, `UPDATE telemetry_events
			SET tier='warm', sample_rate = CASE WHEN class = ANY($4::text[]) THEN sample_rate
				ELSE LEAST(GREATEST(sample_rate, 1)::bigint * 2, 2147483647)::int END
			WHERE tenant_id = $3 AND observed_at <= $1 AND observed_at > $2 AND tier='hot'`, hotCut, warmCut, tenant.String(), protected); err != nil {
			return fmt.Errorf("mark warm: %w", err)
		}
		// Keep the count of expiring survivors whose batch has no Sampled loss yet. This runs after the
		// down-sample, so a batch whose first loss was recorded above is not carried.
		if _, err := tx.Exec(ctx, telemetryCarrySQL, warmCut, tenant.String(), now.UTC(), protected); err != nil {
			return fmt.Errorf("carry expiring survivors: %w", err)
		}
		// Expire past-warm rows last. The statements above touch only rows newer than warmCut, apart from
		// counting the expiring warm survivors, so the order changes no other count.
		ct, err := tx.Exec(ctx, `DELETE FROM telemetry_events WHERE observed_at <= $1`, warmCut)
		if err != nil {
			return fmt.Errorf("expire telemetry: %w", err)
		}
		rep.Expired = ct.RowsAffected()
		// Forget batches whose every row expired more than one warm period ago. The record lives that long
		// so a batch whose events span less than the warm window still has it when a later delivery's
		// events are thinned; the bound keeps the table from growing with every batch that ever expired.
		if _, err := tx.Exec(ctx, `DELETE FROM telemetry_expired_survivors WHERE tenant_id = $1 AND recorded_at <= $2`,
			tenant.String(), warmCut); err != nil {
			return fmt.Errorf("prune expired telemetry batches: %w", err)
		}
		return nil
	})
	if err != nil {
		return ports.SweepReport{}, err
	}
	return rep, nil
}

// mustNotShedClassNames is the never-shed class list as a text[] query parameter.
func mustNotShedClassNames() []string {
	classes := telemetry.MustNotShedClasses()
	out := make([]string, len(classes))
	for i, c := range classes {
		out[i] = string(c)
	}
	return out
}

// Footprint reports the GLOBAL store size — an operator spend metric across all tenants, not a
// per-tenant figure. Both numbers are global and coherent: an estimated row count from the planner
// statistics (pg_class.reltuples) paired with the real on-disk size (pg_total_relation_size). These are
// catalog reads, unaffected by RLS, and carry only counts/bytes — never tenant data — so a global scope
// leaks nothing. reltuples is an estimate (refreshed by ANALYZE/autovacuum), which is the right shape for
// "predict spend, don't discover it".
func (r *TelemetryRepository) Footprint(ctx context.Context) (ports.TelemetryFootprint, error) {
	var fp ports.TelemetryFootprint
	if err := r.pool.QueryRow(ctx, `SELECT GREATEST(reltuples, 0)::bigint FROM pg_class WHERE relname = 'telemetry_events'`).Scan(&fp.Rows); err != nil {
		return ports.TelemetryFootprint{}, fmt.Errorf("telemetry footprint rows: %w", err)
	}
	if err := r.pool.QueryRow(ctx, `SELECT pg_total_relation_size('telemetry_events')`).Scan(&fp.Bytes); err != nil {
		return ports.TelemetryFootprint{}, fmt.Errorf("telemetry footprint bytes: %w", err)
	}
	return fp, nil
}

// telemetryKey uniquely identifies a (host, class) stream for grouping sequences in hunt queries.
type telemetryKey struct {
	host  shared.ID
	class detection.Class
}

func telemetryGaps(seqsByHostClass map[telemetryKey][]uint64) []ports.TelemetrySequenceGap {
	var gaps []ports.TelemetrySequenceGap
	for k, seqs := range seqsByHostClass {
		uniq := dedupSorted(seqs)
		for i := 1; i < len(uniq); i++ {
			if uniq[i] > uniq[i-1]+1 {
				gaps = append(gaps, ports.TelemetrySequenceGap{
					HostID: k.host, Class: k.class, Missing: uniq[i] - uniq[i-1] - 1, LastSeen: uniq[i-1], Incoming: uniq[i],
				})
			}
		}
	}
	sort.Slice(gaps, func(i, j int) bool { return gaps[i].LastSeen < gaps[j].LastSeen })
	return gaps
}

func dedupSorted(in []uint64) []uint64 {
	if len(in) == 0 {
		return in
	}
	sort.Slice(in, func(i, j int) bool { return in[i] < in[j] })
	out := in[:1]
	for _, v := range in[1:] {
		if v != out[len(out)-1] {
			out = append(out, v)
		}
	}
	return out
}
