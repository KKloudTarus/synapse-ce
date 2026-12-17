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

// Sweeps take the tenant lock exclusively. Ingest and hunts share it, so neither can see a
// partial sweep across statements. Writers need a fresh snapshot after each advisory lock wait.
const telemetrySharedLockSQL = `SELECT pg_advisory_xact_lock_shared(hashtextextended('telemetry-events:' || $1, 0))`

func lockTelemetryWriter(ctx context.Context, tx pgx.Tx, tenant shared.ID, sweep bool) error {
	query := telemetrySharedLockSQL
	if sweep {
		query = `SELECT pg_advisory_xact_lock(hashtextextended('telemetry-events:' || $1, 0))`
	}
	var isolation string
	if err := tx.QueryRow(ctx, query+`, current_setting('transaction_isolation')`, tenant.String()).Scan(nil, &isolation); err != nil {
		return fmt.Errorf("lock telemetry events: %w", err)
	}
	if isolation != "read committed" {
		return fmt.Errorf("telemetry writes require read committed isolation, got %q", isolation)
	}
	return nil
}

// Read the stored, thinned and expired indexes once for this batch. The aggregate returns a row
// even after every event expired. A sampled loss or expiry guard still binds the batch to its asset.
const telemetryReplaySQL = `
SELECT e.conflict OR COALESCE(l.asset_id <> $5, false) OR COALESCE(x.asset_id <> $5, false),
       COALESCE(l.expired_through, -1),
       e.stored || l.dropped_idx || x.expired_idx
FROM (
    SELECT COALESCE(bool_or(asset_id <> $5), false) AS conflict, array_agg(idx) AS stored
    FROM telemetry_events
    WHERE tenant_id = $1 AND host_id = $2 AND class = $3 AND seq = $4
) e
LEFT JOIN telemetry_losses l
    ON l.tenant_id = $1 AND l.host_id = $2 AND l.class = $3 AND l.seq = $4 AND l.disposition = 'sampled'
LEFT JOIN telemetry_expired_survivors x
    ON x.tenant_id = $1 AND x.host_id = $2 AND x.class = $3 AND x.seq = $4`

// Ingest accepts new indexes in a longer prefix without reviving a thinned or expired event.
func (r *TelemetryRepository) Ingest(ctx context.Context, batch ports.TelemetryBatch) error {
	if len(batch.Events) == 0 {
		return nil
	}
	return r.ingest(ctx, batch)
}

func (r *TelemetryRepository) ingest(ctx context.Context, batch ports.TelemetryBatch) error {
	return WithContextTenant(ctx, r.pool, func(tx pgx.Tx) error {
		tenant, _ := shared.TenantFrom(ctx)
		if batch.TenantID != tenant {
			return fmt.Errorf("%w: telemetry batch tenant mismatch", shared.ErrForbidden)
		}
		if err := lockTelemetryWriter(ctx, tx, tenant, false); err != nil {
			return err
		}
		// Lock the batch after the tenant, including on first insert when no row exists to lock.
		// Different batches can still ingest concurrently.
		host, class, seq := batch.HostID.String(), string(batch.Class), int64(batch.Sequence)
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended(
			'telemetry-batch:' || ROW($1::text, $2::text, $3::text, $4::bigint)::text, 0))`,
			tenant.String(), host, class, seq); err != nil {
			return fmt.Errorf("lock telemetry batch: %w", err)
		}
		var conflict bool
		var through int
		var seen []int32
		if err := tx.QueryRow(ctx, telemetryReplaySQL, tenant.String(), host, class, seq, batch.AssetID.String()).
			Scan(&conflict, &through, &seen); err != nil {
			return fmt.Errorf("read telemetry batch: %w", err)
		}
		if conflict {
			return fmt.Errorf("%w: telemetry batch belongs to another asset", shared.ErrConflict)
		}
		// O(delivered + remembered indexes) instead of scanning both arrays for every event.
		skip := make([]bool, len(batch.Events))
		for _, idx := range seen {
			if idx >= 0 && int(idx) < len(skip) {
				skip[idx] = true
			}
		}
		for i, ev := range batch.Events {
			if i <= through || skip[i] {
				continue
			}
			payload, err := json.Marshal(ev)
			if err != nil {
				return fmt.Errorf("marshal telemetry event: %w", err)
			}
			if _, err := tx.Exec(ctx, `INSERT INTO telemetry_events
				(tenant_id, host_id, asset_id, agent_id, class, seq, idx, sample_rate, event, observed_at, tier)
				VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,'hot')
				ON CONFLICT (tenant_id, host_id, class, seq, idx) DO NOTHING`,
				tenant.String(), host, batch.AssetID.String(), batch.AgentID.String(), class, seq,
				i, batch.SampleRate, payload, ev.At.UTC()); err != nil {
				return fmt.Errorf("insert telemetry event: %w", err)
			}
		}
		return nil
	})
}

func (r *TelemetryRepository) IngestAudited(ctx context.Context, batch ports.TelemetryBatch, coverage ports.TelemetryCoverage) error {
	if err := coverage.Validate(batch); err != nil {
		return err
	}
	tenant, ok := shared.TenantFrom(ctx)
	if !ok {
		return fmt.Errorf("%w: tenant context is required", shared.ErrValidation)
	}
	ingest := func(tx pgx.Tx) error {
		txCtx := bindTenantTransaction(ctx, tenant, tx)
		if err := r.ingest(txCtx, batch); err != nil {
			return err
		}
		if coverage.Loss != nil {
			if err := r.RecordLoss(txCtx, *coverage.Loss); err != nil {
				return fmt.Errorf("record telemetry truncation: %w", err)
			}
		}
		return coverage.Audit(txCtx)
	}
	if tx, bound, err := contextTenantTx(ctx, tenant); err != nil {
		return err
	} else if bound {
		// A caller may handle a rejected delivery and still commit its other work.
		return pgx.BeginFunc(ctx, tx, ingest)
	}
	return WithContextTenant(ctx, r.pool, ingest)
}

// The upper half of uint64 is stored as negative bigint values. Read both ranges in one snapshot,
// checking sampled losses only at or beyond the highest sequence already known in each range.
const telemetryLastSequenceSQL = `
WITH bounds AS MATERIALIZED (
    SELECT GREATEST(
        (SELECT max(seq) FROM telemetry_events WHERE tenant_id=$1 AND host_id=$2 AND class=$3 AND seq<0),
        (SELECT max(seq) FROM telemetry_expired_survivors WHERE tenant_id=$1 AND host_id=$2 AND class=$3 AND seq<0)
    ) AS upper_half,
    GREATEST(0,
        (SELECT max(seq) FROM telemetry_events WHERE tenant_id=$1 AND host_id=$2 AND class=$3 AND seq>=0),
        (SELECT max(seq) FROM telemetry_expired_survivors WHERE tenant_id=$1 AND host_id=$2 AND class=$3 AND seq>=0)
    ) AS lower_half
)
SELECT COALESCE(
    (SELECT max(seq) FROM telemetry_losses WHERE tenant_id=$1 AND host_id=$2 AND class=$3
       AND disposition='sampled' AND seq<0
       AND seq>=(SELECT COALESCE(upper_half, '-9223372036854775808'::bigint) FROM bounds)),
    upper_half,
    (SELECT max(seq) FROM telemetry_losses WHERE tenant_id=$1 AND host_id=$2 AND class=$3
       AND disposition='sampled' AND seq>lower_half),
    lower_half)
FROM bounds`

func (r *TelemetryRepository) LastSequence(ctx context.Context, hostID shared.ID, class detection.Class) (uint64, error) {
	var last int64
	err := WithContextTenant(ctx, r.pool, func(tx pgx.Tx) error {
		tenant, _ := shared.TenantFrom(ctx)
		return tx.QueryRow(ctx, telemetryLastSequenceSQL, tenant.String(), hostID.String(), string(class)).Scan(&last)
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
		// Hold expiry and promotion until the event rows, rates, sequences and losses agree.
		tenant, _ := shared.TenantFrom(ctx)
		if _, err := tx.Exec(ctx, telemetrySharedLockSQL, tenant.String()); err != nil {
			return fmt.Errorf("lock telemetry hunt: %w", err)
		}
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

// Older writers could mix assets or restore indexes that were already dropped or expired.
// Leave such batches intact for reconciliation. Check every row of each due batch, including
// newer rows beyond the cutoff. The sweep reuses only the conflicting keys as a JSON set. An
// expired_through prefix can include a legitimate survivor, so only exact indexes prove replay.
const telemetryConflictsSQL = `
WITH due AS (
    SELECT host_id, class, seq FROM telemetry_events
    WHERE tenant_id = $1 AND observed_at <= $2 AND (tier = 'hot' OR observed_at <= $3)
    UNION
    SELECT host_id, class, seq FROM telemetry_expired_survivors
    WHERE tenant_id = $1 AND recorded_at <= $3
)
SELECT jsonb_object_agg(ROW(d.host_id, d.class, d.seq)::text, true)
FROM due d
LEFT JOIN telemetry_losses l ON l.tenant_id = $1 AND l.disposition = 'sampled'
    AND l.host_id = d.host_id AND l.class = d.class AND l.seq = d.seq
LEFT JOIN telemetry_expired_survivors x ON x.tenant_id = $1
    AND x.host_id = d.host_id AND x.class = d.class AND x.seq = d.seq
CROSS JOIN LATERAL (
    SELECT min(asset_id) AS first_asset, max(asset_id) AS last_asset, array_agg(idx) AS stored
    FROM telemetry_events
    WHERE tenant_id = $1 AND host_id = d.host_id AND class = d.class AND seq = d.seq
) e
WHERE e.first_asset <> e.last_asset OR e.first_asset <> l.asset_id OR e.first_asset <> x.asset_id
   OR l.asset_id <> x.asset_id
   OR ((l.seq IS NOT NULL OR x.seq IS NOT NULL) AND EXISTS (
       SELECT unnest(e.stored) INTERSECT SELECT unnest(l.dropped_idx || x.expired_idx)
   ))`

// warmDownsampleSQL deletes the odd-idx hot rows that entered the warm window ($1 hotCut, $2 warmCut),
// skipping the never-shed classes in $6 (telemetry.MustNotShedClasses). In the same statement it keeps
// one Sampled loss per thinned batch: the span of the dropped events, the dropped count, and the batch's
// survivors in the window. A hunt windows the loss by its span, so a window that held only dropped events
// is reported sampled even though no survivor matches it. Every CTE reads the statement's snapshot, so
// the entering rows are seen before the UPDATE that marks them warm.
//
// The counts follow each event once. A batch that straddles hotCut is thinned over several sweeps, and a
// survivor can turn warm in a sweep that drops nothing from its batch. In recorded, a batch with drops in
// this sweep adds its drops and its entering survivors, including even indexes that expire directly.
// The first loss also adds survivors that turned warm in earlier sweeps. already_warm includes survivors past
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
      AND NOT (class = ANY($6::text[]))
      AND ($5::jsonb IS NULL OR NOT $5 ? ROW(host_id, class, seq)::text)
    RETURNING host_id, asset_id, class, seq, idx, observed_at
),
thinned AS (
    SELECT host_id, class, seq, asset_id, count(*) AS dropped_count,
           min(observed_at) AS from_at, max(observed_at) AS to_at,
           array_agg(idx ORDER BY idx) AS dropped_idx
    FROM dropped
    GROUP BY host_id, class, seq, asset_id
),
entering AS (
    SELECT host_id, class, seq, count(*) AS kept_count
    FROM telemetry_events
    WHERE tenant_id = $3 AND observed_at <= $1 AND tier = 'hot'
      AND ((idx % 2) = 0 OR class = ANY($6::text[]))
      AND ($5::jsonb IS NULL OR NOT $5 ? ROW(host_id, class, seq)::text)
    GROUP BY host_id, class, seq
),
recorded_before AS (
    SELECT t.host_id, t.class, t.seq
    FROM thinned t
    JOIN telemetry_losses l ON l.tenant_id = $3 AND l.disposition = 'sampled'
      AND l.host_id = t.host_id AND l.class = t.class AND l.seq = t.seq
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
// of the new events records the first loss with it. Expired indexes prevent replay even after the first
// loss. When a remaining row or the loss already holds the count, the record carries zero.
// Older writers kept some odd indexes warm. Only direct expiry from hot uses parity.
// Protected classes ($5) keep expired indexes for replay but need no carry.
// $1 = warmCut, $2 = tenant, $3 = the sweep time.
const telemetryCarrySQL = `
WITH expiring AS (
    SELECT host_id, class, seq, asset_id,
           count(*) FILTER (WHERE tier = 'warm' OR (idx % 2) = 0) + COALESCE(sum(carried_kept), 0) AS kept_count,
           array_agg(idx ORDER BY idx) AS expired_idx
    FROM telemetry_events
    WHERE tenant_id = $2 AND observed_at <= $1
      AND ($4::jsonb IS NULL OR NOT $4 ? ROW(host_id, class, seq)::text)
    GROUP BY host_id, class, seq, asset_id
),
pending AS (
    SELECT x.host_id, x.class, x.seq, x.asset_id, x.expired_idx,
           CASE WHEN x.class = ANY($5::text[]) OR EXISTS (
                    SELECT 1 FROM telemetry_losses l
                    WHERE l.tenant_id = $2 AND l.disposition = 'sampled'
                      AND l.host_id = x.host_id AND l.class = x.class AND l.seq = x.seq)
                THEN 0 ELSE x.kept_count END AS kept_count
    FROM expiring x
),
heir AS (
    SELECT DISTINCT ON (e.host_id, e.class, e.seq) e.host_id, e.class, e.seq, e.idx
    FROM telemetry_events e
    JOIN pending p ON p.host_id = e.host_id AND p.class = e.class AND p.seq = e.seq
    WHERE e.tenant_id = $2 AND e.observed_at > $1 AND p.kept_count > 0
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
INSERT INTO telemetry_expired_survivors (tenant_id, host_id, class, seq, asset_id, carried_kept, expired_idx, recorded_at)
SELECT $2::text, p.host_id, p.class, p.seq, p.asset_id,
       CASE WHEN h.idx IS NULL THEN p.kept_count ELSE 0 END::int, p.expired_idx, $3::timestamptz
FROM pending p
LEFT JOIN heir h ON h.host_id = p.host_id AND h.class = p.class AND h.seq = p.seq
ON CONFLICT (tenant_id, host_id, class, seq) DO UPDATE SET
    carried_kept = telemetry_expired_survivors.carried_kept + EXCLUDED.carried_kept,
    expired_idx  = telemetry_expired_survivors.expired_idx || EXCLUDED.expired_idx,
    recorded_at  = GREATEST(telemetry_expired_survivors.recorded_at, EXCLUDED.recorded_at)`

// RetentionSweep down-samples the warm window (drops 1-in-2 by idx for reduced resolution) and expires
// the past-warm window, for the ctx tenant. Returns the counts so the caller can audit the expiry.
func (r *TelemetryRepository) RetentionSweep(ctx context.Context, now time.Time) (ports.SweepReport, error) {
	// A shorter interval can round the sweep time and expiry cutoff to the same timestamp.
	if r.hot < time.Microsecond || r.hot > r.warm {
		return ports.SweepReport{}, fmt.Errorf("%w: telemetry retention requires 1 microsecond <= hot <= warm", shared.ErrValidation)
	}
	rep := ports.SweepReport{At: now}
	hotCut := now.Add(-r.hot).UTC()
	warmCut := now.Add(-r.warm).UTC()
	// Round guard creation up to PostgreSQL precision so pruning never shortens replay protection.
	guardAt := now.UTC().Add(time.Microsecond - time.Nanosecond).Truncate(time.Microsecond)
	err := WithContextTenant(ctx, r.pool, func(tx pgx.Tx) error {
		tenant, _ := shared.TenantFrom(ctx) // WithContextTenant already refused a missing tenant
		if err := lockTelemetryWriter(ctx, tx, tenant, true); err != nil {
			return err
		}
		var conflicts []byte
		if err := tx.QueryRow(ctx, telemetryConflictsSQL, tenant.String(), hotCut, warmCut).Scan(&conflicts); err != nil {
			return fmt.Errorf("check telemetry batch identities: %w", err)
		}
		// Down-sample the warm window: drop odd-idx hot rows entering warm (reduced resolution), and record
		// each thinned batch as a Sampled loss spanning its dropped events. This runs before the expiry, so
		// a batch's first loss still counts the warm survivors that expire in this sweep.
		protected := mustNotShedClassNames()
		if err := tx.QueryRow(ctx, warmDownsampleSQL, hotCut, warmCut, tenant.String(), telemetry.WarmDownsampleReason, conflicts, protected).Scan(&rep.WarmDownsampled); err != nil {
			return fmt.Errorf("downsample telemetry: %w", err)
		}
		// Protected rows keep their rate. Other survivors double it once on promotion to warm.
		if _, err := tx.Exec(ctx, `UPDATE telemetry_events
			SET tier='warm', sample_rate = CASE WHEN class = ANY($5::text[]) THEN sample_rate
				ELSE LEAST(GREATEST(sample_rate, 1)::bigint * 2, 2147483647)::int END
			WHERE tenant_id = $3 AND observed_at <= $1 AND observed_at > $2 AND tier='hot'
			  AND ($4::jsonb IS NULL OR NOT $4 ? ROW(host_id, class, seq)::text)`, hotCut, warmCut, tenant.String(), conflicts, protected); err != nil {
			return fmt.Errorf("mark warm: %w", err)
		}
		// Record expired indexes for replay, carrying counts only until the first Sampled loss.
		if _, err := tx.Exec(ctx, telemetryCarrySQL, warmCut, tenant.String(), guardAt, conflicts, protected); err != nil {
			return fmt.Errorf("carry expiring survivors: %w", err)
		}
		// Expire past-warm rows last. The statements above touch only rows newer than warmCut, apart from
		// counting the expiring warm survivors, so the order changes no other count.
		ct, err := tx.Exec(ctx, `DELETE FROM telemetry_events WHERE tenant_id = $2 AND observed_at <= $1
			AND ($3::jsonb IS NULL OR NOT $3 ? ROW(host_id, class, seq)::text)`, warmCut, tenant.String(), conflicts)
		if err != nil {
			return fmt.Errorf("expire telemetry: %w", err)
		}
		rep.Expired = ct.RowsAffected()
		// Protected classes cannot incur a first sampled loss, so legacy counts cannot extend their guard.
		if _, err := tx.Exec(ctx, `WITH pruned AS (
			DELETE FROM telemetry_expired_survivors x
			WHERE x.tenant_id = $1 AND x.recorded_at <= $2
			  AND ($3::jsonb IS NULL OR NOT $3 ? ROW(x.host_id, x.class, x.seq)::text)
			  AND (x.class = ANY($4::text[])
			       OR EXISTS (SELECT 1 FROM telemetry_losses l
			                  WHERE l.tenant_id = $1 AND l.host_id = x.host_id AND l.class = x.class
			                    AND l.seq = x.seq AND l.disposition = 'sampled')
			       OR NOT EXISTS (SELECT 1 FROM telemetry_events e
			                      WHERE e.tenant_id = $1 AND e.host_id = x.host_id AND e.class = x.class
			                        AND e.seq = x.seq AND (e.carried_kept > 0 OR x.carried_kept > 0)))
			RETURNING host_id, class, seq, expired_idx
		)
		UPDATE telemetry_losses l
		SET expired_through = GREATEST(l.expired_through, (SELECT max(idx) FROM unnest(p.expired_idx) AS idx))
		FROM pruned p
		WHERE l.tenant_id = $1 AND l.disposition = 'sampled'
		  AND l.host_id = p.host_id AND l.class = p.class AND l.seq = p.seq`, tenant.String(), warmCut, conflicts, protected); err != nil {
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

// Footprint reports the GLOBAL store size: an operator spend metric across all tenants, not a
// per-tenant figure. It counts the two relations that hold telemetry, each once: telemetry_events
// (the columnar tier) and telemetry_batch_events (the accepted raw batch events the shipped agent
// ingest path writes). BatchEventRows and BatchEventBytes carry the second relation's share of the
// totals. Each relation contributes an estimated row count from the planner statistics
// (pg_class.reltuples) and its real on-disk size (pg_total_relation_size). These are catalog reads,
// unaffected by RLS, and carry only counts and bytes (never tenant data), so a global scope leaks
// nothing. reltuples is an estimate (refreshed by ANALYZE/autovacuum), which is the right shape for
// "predict spend, don't discover it".
func (r *TelemetryRepository) Footprint(ctx context.Context) (ports.TelemetryFootprint, error) {
	var eventRows, eventBytes, batchRows, batchBytes int64
	if err := r.pool.QueryRow(ctx, `SELECT GREATEST(e.reltuples, 0)::bigint, pg_total_relation_size(e.oid),
			GREATEST(b.reltuples, 0)::bigint, pg_total_relation_size(b.oid)
		FROM pg_class e, pg_class b
		WHERE e.oid = 'telemetry_events'::regclass AND b.oid = 'telemetry_batch_events'::regclass`).Scan(&eventRows, &eventBytes, &batchRows, &batchBytes); err != nil {
		return ports.TelemetryFootprint{}, fmt.Errorf("telemetry footprint: %w", err)
	}
	return ports.TelemetryFootprint{
		Rows:            eventRows + batchRows,
		Bytes:           eventBytes + batchBytes,
		BatchEventRows:  batchRows,
		BatchEventBytes: batchBytes,
	}, nil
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
