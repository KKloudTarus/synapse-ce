package ports

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
)

// MaxTelemetryBatchExpiryLimit caps the rows one expiry call examines, so one call holds its row locks
// for one bounded statement.
const MaxTelemetryBatchExpiryLimit = 5000

// TelemetryBatchRetentionStore expires accepted raw batch events (telemetry_batch_events) once they are
// older than the retention cutoff. Every call is tenant-scoped from ctx.
//
// The store never removes an event that a detection provenance transition references, whatever the
// detection's status: a detection resolves its causal telemetry from these rows, and its sealed evidence
// binds to their digests. The guard is part of the delete statement, so no caller can skip it.
//
// A step that deletes commits its audit obligation (TelemetryBatchExpiryAudit) in the same transaction
// as the deletion. The obligation stays pending in the fleet audit intent store until it reaches the
// audit chain, so a failed audit write or a stop between the deletion and its audit never loses the
// deletion counts.
type TelemetryBatchRetentionStore interface {
	// ExpireBatchEvents examines up to q.Limit events received before q.Cutoff, in received order after
	// q.After, deletes the examined events that nothing references, and, when it deleted any, commits
	// the step's audit obligation with the deletion and returns it in the result.
	ExpireBatchEvents(ctx context.Context, q TelemetryBatchExpiry) (TelemetryBatchExpiryResult, error)
	FleetAuditIntentStore
}

// TelemetryBatchRetentionAuditActor and TelemetryBatchRetentionAuditAction name the audit entry a
// deleting expiry step commits.
const (
	TelemetryBatchRetentionAuditActor  = "system:telemetry-retention"
	TelemetryBatchRetentionAuditAction = "telemetry.batch_retention"
)

// TelemetryBatchFootprintReader measures telemetry_batch_events across all tenants. It reads counts
// and sizes only, never tenant data.
type TelemetryBatchFootprintReader interface {
	BatchEventFootprint(ctx context.Context) (TelemetryFootprint, error)
}

// TelemetryBatchCursor is a position in the received order of one tenant's batch events. The zero
// cursor is the start of the order.
type TelemetryBatchCursor struct {
	ReceivedAt time.Time
	AgentID    shared.ID
	StreamID   shared.ID
	Epoch      uint64
	Sequence   uint64
	EventID    shared.ID
}

// Equal reports whether two cursors name the same position. It compares the time as an instant.
func (c TelemetryBatchCursor) Equal(o TelemetryBatchCursor) bool {
	return c.ReceivedAt.Equal(o.ReceivedAt) && c.AgentID == o.AgentID && c.StreamID == o.StreamID &&
		c.Epoch == o.Epoch && c.Sequence == o.Sequence && c.EventID == o.EventID
}

// TelemetryBatchExpiry is one bounded expiry step.
type TelemetryBatchExpiry struct {
	// Cutoff is exclusive: an event received exactly at the cutoff is kept.
	Cutoff time.Time
	After  TelemetryBatchCursor
	Limit  int
	// AuditAt is the time recorded on the step's audit obligation.
	AuditAt time.Time
}

// Validate rejects an unbounded or unanchored step, and one that could not stamp its audit obligation.
func (q TelemetryBatchExpiry) Validate() error {
	if q.Cutoff.IsZero() {
		return fmt.Errorf("%w: telemetry batch expiry needs a cutoff", shared.ErrValidation)
	}
	if q.AuditAt.IsZero() {
		return fmt.Errorf("%w: telemetry batch expiry needs an audit time", shared.ErrValidation)
	}
	if q.Limit <= 0 || q.Limit > MaxTelemetryBatchExpiryLimit {
		return fmt.Errorf("%w: telemetry batch expiry limit must be between 1 and %d", shared.ErrValidation, MaxTelemetryBatchExpiryLimit)
	}
	return nil
}

// TelemetryBatchExpiryResult reports one step. Examined counts the events the step looked at,
// Deleted the unreferenced ones it removed, and Retained the referenced ones it kept. Next is the
// last examined position; Done is true when fewer than Limit events remained before the cutoff.
// FirstDeleted and LastDeleted are the first and last deleted rows in received order, zero when the
// step deleted nothing. Audit is the obligation committed with the deletion, or nil when the step
// deleted nothing.
type TelemetryBatchExpiryResult struct {
	Examined     int
	Deleted      int
	Retained     int
	Next         TelemetryBatchCursor
	FirstDeleted TelemetryBatchCursor
	LastDeleted  TelemetryBatchCursor
	Done         bool
	Audit        *FleetAuditIntent
}

// TelemetryBatchExpiryAudit builds the audit obligation for one committed deleting step. The identity
// hashes the tenant, the cutoff, the step's starting cursor, its last examined position, and its first
// and last deleted rows, so every backend derives the same obligation for the same committed batch.
//
// The deleted rows are what keep two committed batches apart. A row is deleted at most once, so no two
// committed batches share a first deleted row. The last examined position alone is not enough: a
// retained, referenced row can end two different deleting batches, for example an exact replay that
// runs after a row committed late behind the first step's window and deletes only that row. Each
// committed batch therefore gets its own obligation with its own counts, and the durable audit counts
// sum to the rows actually deleted. A replay that deletes nothing commits no obligation. The metadata
// carries the counts and positions, so they survive in the obligation after the deleted rows are gone.
func TelemetryBatchExpiryAudit(tenantID shared.ID, q TelemetryBatchExpiry, res TelemetryBatchExpiryResult) (FleetAuditIntent, error) {
	if tenantID.IsZero() {
		return FleetAuditIntent{}, fmt.Errorf("%w: telemetry batch expiry audit needs a tenant", shared.ErrValidation)
	}
	h := sha256.New()
	parts := []string{tenantID.String(), q.Cutoff.UTC().Format(time.RFC3339Nano)}
	parts = append(parts, telemetryBatchCursorParts(q.After)...)
	parts = append(parts, telemetryBatchCursorParts(res.Next)...)
	parts = append(parts, telemetryBatchCursorParts(res.FirstDeleted)...)
	parts = append(parts, telemetryBatchCursorParts(res.LastDeleted)...)
	for _, part := range parts {
		h.Write([]byte(part))
		h.Write([]byte{0})
	}
	id := "telemetry-retention:" + hex.EncodeToString(h.Sum(nil))[:32]
	return FleetAuditIntent{ID: id, Entry: AuditEntry{
		Actor: TelemetryBatchRetentionAuditActor, Action: TelemetryBatchRetentionAuditAction,
		Target: tenantID.String(), At: q.AuditAt,
		Metadata: map[string]string{
			"idempotency_key": id,
			"cutoff":          q.Cutoff.UTC().Format(time.RFC3339Nano),
			"examined":        strconv.Itoa(res.Examined),
			"deleted":         strconv.Itoa(res.Deleted),
			"retained":        strconv.Itoa(res.Retained),
			"through":         strings.Join(telemetryBatchCursorParts(res.Next), "/"),
			"deleted_from":    strings.Join(telemetryBatchCursorParts(res.FirstDeleted), "/"),
			"deleted_through": strings.Join(telemetryBatchCursorParts(res.LastDeleted), "/"),
		},
	}}.Normalize()
}

// telemetryBatchCursorParts spells a cursor as its components, with the time at full precision.
func telemetryBatchCursorParts(c TelemetryBatchCursor) []string {
	return []string{
		c.ReceivedAt.UTC().Format(time.RFC3339Nano), c.AgentID.String(), c.StreamID.String(),
		strconv.FormatUint(c.Epoch, 10), strconv.FormatUint(c.Sequence, 10), c.EventID.String(),
	}
}
