package ports

import (
	"context"
	"fmt"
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
type TelemetryBatchRetentionStore interface {
	// ExpireBatchEvents examines up to q.Limit events received before q.Cutoff, in received order after
	// q.After, and deletes the examined events that nothing references.
	ExpireBatchEvents(ctx context.Context, q TelemetryBatchExpiry) (TelemetryBatchExpiryResult, error)
}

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
}

// Validate rejects an unbounded or unanchored step.
func (q TelemetryBatchExpiry) Validate() error {
	if q.Cutoff.IsZero() {
		return fmt.Errorf("%w: telemetry batch expiry needs a cutoff", shared.ErrValidation)
	}
	if q.Limit <= 0 || q.Limit > MaxTelemetryBatchExpiryLimit {
		return fmt.Errorf("%w: telemetry batch expiry limit must be between 1 and %d", shared.ErrValidation, MaxTelemetryBatchExpiryLimit)
	}
	return nil
}

// TelemetryBatchExpiryResult reports one step. Examined counts the events the step looked at,
// Deleted the unreferenced ones it removed, and Retained the referenced ones it kept. Next is the
// last examined position; Done is true when fewer than Limit events remained before the cutoff.
type TelemetryBatchExpiryResult struct {
	Examined int
	Deleted  int
	Retained int
	Next     TelemetryBatchCursor
	Done     bool
}
