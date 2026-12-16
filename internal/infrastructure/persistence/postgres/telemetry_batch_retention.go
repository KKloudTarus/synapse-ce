package postgres

import (
	"context"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

var _ ports.TelemetryBatchRetentionStore = (*TelemetryTransportRepository)(nil)
var _ ports.TelemetryBatchFootprintReader = (*TelemetryTransportRepository)(nil)

// telemetryBatchRetentionLock names the per-tenant advisory lock that orders an expiry step against
// reference insertion (the trigger in 0290) and resolution. Both take it shared. Expiry takes it
// exclusively in a separate statement so its DELETE sees every reference committed before the lock.
const telemetryBatchRetentionLock = "telemetry-batch-retention:"

// A transaction-wide snapshot could miss a reference or deletion committed during the lock wait.
func lockTelemetryBatchRetention(ctx context.Context, tx pgx.Tx, tenant shared.ID, exclusive bool) error {
	query := `SELECT pg_advisory_xact_lock_shared(hashtextextended($1,0)), current_setting('transaction_isolation')`
	if exclusive {
		query = `SELECT pg_advisory_xact_lock(hashtextextended($1,0)), current_setting('transaction_isolation')`
	}
	var isolation string
	if err := tx.QueryRow(ctx, query, telemetryBatchRetentionLock+tenant.String()).Scan(nil, &isolation); err != nil {
		return fmt.Errorf("lock telemetry batch retention: %w", err)
	}
	if isolation != "read committed" {
		return fmt.Errorf("telemetry batch retention requires read committed isolation, got %q", isolation)
	}
	return nil
}

// expireTelemetryBatchEventsSQL examines one window of the tenant's events received before the
// cutoff, in received order after the cursor, and deletes the examined events that no detection
// provenance transition references.
//
// Invariant: an event whose (stream_id, epoch, sequence, event_id) appears in the telemetry_refs of
// any detection_provenance_transitions row of the tenant is never deleted, whatever the detection's
// status or agent. The guard is evaluated in the delete statement, against the statement's snapshot.
// Matching ignores the agent on purpose: keeping an extra event is safe, deleting a referenced one is
// not. A reference matches when its four fields equal the event's as JSON values, which is what
// containment of a one-element array tests for scalar fields.
//
// Retention runs on received_at, the server's insert time, never on observed_at, which the agent
// asserts. Referenced events stay in the window and are counted as retained, and the cursor moves
// past them, so each step does bounded work however many referenced events precede it.
//
// The reference lookup reads the tenant's referencing transitions once per step and matches the
// window against them with one semi-join, so a step costs O(R + Limit) for R stored references. A
// lookup per examined row cannot use an index under RLS: jsonb containment is not leakproof, so the
// planner applies the tenant policy first and each probe rescans the tenant's transitions, which made
// a step cost O(Limit x R) while it held the exclusive tenant lock.
//
// The delete addresses the rows by ctid, so it needs no join back to the window. The ctids are stable
// within the statement because updates are forbidden (0122) and the tenant lock excludes another step.
//
// The statement also returns the first and last deleted rows in received order. A row is deleted at
// most once, so those positions name exactly one committed batch, and the audit obligation is bound
// to them. The last examined row cannot do that alone: a retained, referenced row can end two
// different deleting batches.
const expireTelemetryBatchEventsSQL = `
WITH examined AS MATERIALIZED (
    SELECT b.ctid AS row_id, b.agent_id, b.stream_id, b.epoch, b.sequence, b.event_id, b.received_at
    FROM telemetry_batch_events b
    WHERE b.tenant_id = $1
      AND b.received_at < $2
      AND (b.received_at, b.agent_id, b.stream_id, b.epoch, b.sequence, b.event_id) > ($3, $4, $5, $6, $7, $8)
    ORDER BY b.received_at, b.agent_id, b.stream_id, b.epoch, b.sequence, b.event_id
    LIMIT $9
),
tenant_refs AS MATERIALIZED (
    SELECT r.value -> 'stream_id' AS stream_id, r.value -> 'epoch' AS epoch,
           r.value -> 'sequence' AS sequence, r.value -> 'event_id' AS event_id
    FROM detection_provenance_transitions t
    CROSS JOIN LATERAL jsonb_array_elements(
        CASE WHEN jsonb_typeof(t.telemetry_refs) = 'array' THEN t.telemetry_refs ELSE '[]'::jsonb END
    ) AS r(value)
    WHERE t.tenant_id = $1
      AND t.telemetry_refs <> '[]'::jsonb AND t.telemetry_refs <> 'null'::jsonb
),
referenced AS MATERIALIZED (
    SELECT x.row_id FROM examined x
    WHERE EXISTS (
        SELECT 1 FROM tenant_refs r
        WHERE r.stream_id = to_jsonb(x.stream_id) AND r.epoch = to_jsonb(x.epoch)
          AND r.sequence = to_jsonb(x.sequence) AND r.event_id = to_jsonb(x.event_id)
    )
),
deleted AS (
    DELETE FROM telemetry_batch_events d
    WHERE d.ctid = ANY (ARRAY(
        SELECT x.row_id FROM examined x
        WHERE NOT EXISTS (SELECT 1 FROM referenced f WHERE f.row_id = x.row_id)
    ))
      AND d.tenant_id = $1
    RETURNING d.received_at, d.agent_id, d.stream_id, d.epoch, d.sequence, d.event_id
)
SELECT (SELECT count(*) FROM examined), (SELECT count(*) FROM deleted),
       l.received_at, l.agent_id, l.stream_id, l.epoch, l.sequence, l.event_id,
       f.received_at, f.agent_id, f.stream_id, f.epoch, f.sequence, f.event_id,
       z.received_at, z.agent_id, z.stream_id, z.epoch, z.sequence, z.event_id
FROM (SELECT 1) AS one
LEFT JOIN LATERAL (
    SELECT * FROM examined
    ORDER BY received_at DESC, agent_id DESC, stream_id DESC, epoch DESC, sequence DESC, event_id DESC
    LIMIT 1
) AS l ON true
LEFT JOIN LATERAL (
    SELECT * FROM deleted
    ORDER BY received_at, agent_id, stream_id, epoch, sequence, event_id
    LIMIT 1
) AS f ON true
LEFT JOIN LATERAL (
    SELECT * FROM deleted
    ORDER BY received_at DESC, agent_id DESC, stream_id DESC, epoch DESC, sequence DESC, event_id DESC
    LIMIT 1
) AS z ON true`

// ExpireBatchEvents runs one bounded expiry step for the tenant in ctx. The step is one delete
// statement in one transaction, so its row locks last for at most q.Limit deletes. A step that deletes
// also inserts its fleet audit obligation in that transaction.
func (r *TelemetryTransportRepository) ExpireBatchEvents(ctx context.Context, q ports.TelemetryBatchExpiry) (ports.TelemetryBatchExpiryResult, error) {
	if err := q.Validate(); err != nil {
		return ports.TelemetryBatchExpiryResult{}, err
	}
	if err := requireTransportTenant(ctx); err != nil {
		return ports.TelemetryBatchExpiryResult{}, err
	}
	var res ports.TelemetryBatchExpiryResult
	err := WithContextTenant(ctx, r.pool, func(tx pgx.Tx) error {
		tenant, _ := shared.TenantFrom(ctx)
		if err := lockTelemetryBatchRetention(ctx, tx, tenant, true); err != nil {
			return err
		}
		after := q.After
		var (
			examined, deleted               int64
			last, firstDeleted, lastDeleted nullableBatchCursor
		)
		targets := []any{&examined, &deleted}
		targets = append(targets, last.targets()...)
		targets = append(targets, firstDeleted.targets()...)
		targets = append(targets, lastDeleted.targets()...)
		if err := tx.QueryRow(ctx, expireTelemetryBatchEventsSQL,
			tenant.String(), q.Cutoff.UTC(), after.ReceivedAt.UTC(), after.AgentID.String(), after.StreamID.String(),
			int64(after.Epoch), int64(after.Sequence), after.EventID.String(), q.Limit,
		).Scan(targets...); err != nil {
			return fmt.Errorf("expire telemetry batch events: %w", err)
		}
		res = ports.TelemetryBatchExpiryResult{
			Examined: int(examined), Deleted: int(deleted), Retained: int(examined - deleted),
			Next: after, Done: examined < int64(q.Limit),
		}
		if c, ok := last.cursor(); ok {
			res.Next = c
		}
		if c, ok := firstDeleted.cursor(); ok {
			res.FirstDeleted = c
		}
		if c, ok := lastDeleted.cursor(); ok {
			res.LastDeleted = c
		}
		if deleted == 0 {
			return nil
		}
		// The audit obligation commits with the deletion. If the transaction rolls back, neither the
		// deletion nor the obligation exists; if it commits, the counts are durable even when the audit
		// write that follows fails or the worker stops before it.
		intent, err := ports.TelemetryBatchExpiryAudit(tenant, q, res)
		if err != nil {
			return err
		}
		intent, metadata, err := validateFleetAuditIntent(intent)
		if err != nil {
			return err
		}
		if err := insertFleetAuditTx(ctx, tx, tenant, intent, metadata); err != nil {
			return fmt.Errorf("commit telemetry batch retention audit obligation: %w", err)
		}
		res.Audit = &intent
		return nil
	})
	if err != nil {
		return ports.TelemetryBatchExpiryResult{}, err
	}
	return res, nil
}

// nullableBatchCursor scans a cursor from a LEFT JOIN LATERAL that may match no row.
type nullableBatchCursor struct {
	receivedAt               *time.Time
	agentID, streamID, event *string
	epoch, sequence          *int64
}

func (n *nullableBatchCursor) targets() []any {
	return []any{&n.receivedAt, &n.agentID, &n.streamID, &n.epoch, &n.sequence, &n.event}
}

func (n nullableBatchCursor) cursor() (ports.TelemetryBatchCursor, bool) {
	if n.receivedAt == nil {
		return ports.TelemetryBatchCursor{}, false
	}
	return ports.TelemetryBatchCursor{
		ReceivedAt: n.receivedAt.UTC(), AgentID: shared.ID(*n.agentID), StreamID: shared.ID(*n.streamID),
		Epoch: uint64(*n.epoch), Sequence: uint64(*n.sequence), EventID: shared.ID(*n.event),
	}, true
}

// BatchEventFootprint reports the global size of telemetry_batch_events: the planner's row estimate
// and the real on-disk size, both catalog reads that carry no tenant data.
func (r *TelemetryTransportRepository) BatchEventFootprint(ctx context.Context) (ports.TelemetryFootprint, error) {
	var fp ports.TelemetryFootprint
	if err := r.pool.QueryRow(ctx, `SELECT GREATEST(c.reltuples, 0)::bigint, pg_total_relation_size(c.oid)
		FROM pg_class c WHERE c.oid = 'telemetry_batch_events'::regclass`).Scan(&fp.Rows, &fp.Bytes); err != nil {
		return ports.TelemetryFootprint{}, fmt.Errorf("telemetry batch event footprint: %w", err)
	}
	fp.BatchEventRows, fp.BatchEventBytes = fp.Rows, fp.Bytes
	return fp, nil
}
