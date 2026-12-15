package ports

import (
	"errors"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
)

func TestTelemetryBatchExpiryValidate(t *testing.T) {
	cutoff := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	auditAt := cutoff.Add(30 * 24 * time.Hour)
	for _, tc := range []struct {
		name string
		q    TelemetryBatchExpiry
		ok   bool
	}{
		{"bounded", TelemetryBatchExpiry{Cutoff: cutoff, Limit: 1, AuditAt: auditAt}, true},
		{"at max", TelemetryBatchExpiry{Cutoff: cutoff, Limit: MaxTelemetryBatchExpiryLimit, AuditAt: auditAt}, true},
		{"no cutoff", TelemetryBatchExpiry{Limit: 1, AuditAt: auditAt}, false},
		{"no audit time", TelemetryBatchExpiry{Cutoff: cutoff, Limit: 1}, false},
		{"zero limit", TelemetryBatchExpiry{Cutoff: cutoff, AuditAt: auditAt}, false},
		{"negative limit", TelemetryBatchExpiry{Cutoff: cutoff, Limit: -1, AuditAt: auditAt}, false},
		{"above max", TelemetryBatchExpiry{Cutoff: cutoff, Limit: MaxTelemetryBatchExpiryLimit + 1, AuditAt: auditAt}, false},
	} {
		err := tc.q.Validate()
		if tc.ok != (err == nil) || (!tc.ok && !errors.Is(err, shared.ErrValidation)) {
			t.Fatalf("%s: err = %v, want ok=%t", tc.name, err, tc.ok)
		}
	}
}

func TestTelemetryBatchCursorEqualComparesInstants(t *testing.T) {
	at := time.Date(2026, 12, 1, 7, 0, 0, 0, time.UTC)
	c := TelemetryBatchCursor{ReceivedAt: at, AgentID: "a", StreamID: "s", Epoch: 1, Sequence: 2, EventID: "e"}
	same := c
	same.ReceivedAt = at.In(time.FixedZone("UTC+7", 7*3600))
	if !c.Equal(same) {
		t.Fatal("one instant in two zones must be one position")
	}
	for name, mutate := range map[string]func(*TelemetryBatchCursor){
		"time":     func(x *TelemetryBatchCursor) { x.ReceivedAt = at.Add(time.Microsecond) },
		"agent":    func(x *TelemetryBatchCursor) { x.AgentID = "b" },
		"stream":   func(x *TelemetryBatchCursor) { x.StreamID = "t" },
		"epoch":    func(x *TelemetryBatchCursor) { x.Epoch = 2 },
		"sequence": func(x *TelemetryBatchCursor) { x.Sequence = 3 },
		"event":    func(x *TelemetryBatchCursor) { x.EventID = "f" },
	} {
		other := c
		mutate(&other)
		if c.Equal(other) {
			t.Fatalf("cursors that differ in %s compare equal", name)
		}
	}
}

// TestTelemetryBatchExpiryAuditIsDeterministicPerStep: the obligation for one committed step carries
// the step's counts and a stable identity, a different starting cursor, end position, deleted rows or
// tenant yields a different identity, and the result passes the shared fleet audit normalizer.
func TestTelemetryBatchExpiryAuditIsDeterministicPerStep(t *testing.T) {
	cutoff := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	q := TelemetryBatchExpiry{Cutoff: cutoff, Limit: 10, AuditAt: cutoff.Add(time.Hour)}
	res := TelemetryBatchExpiryResult{Examined: 7, Deleted: 5, Retained: 2}
	first, err := TelemetryBatchExpiryAudit("tenant-a", q, res)
	if err != nil {
		t.Fatal(err)
	}
	again, err := TelemetryBatchExpiryAudit("tenant-a", q, res)
	if err != nil || !SameFleetAuditIntent(first, again) {
		t.Fatalf("one step built two obligations: %+v / %+v (%v)", first, again, err)
	}
	if first.Entry.Actor != TelemetryBatchRetentionAuditActor || first.Entry.Action != TelemetryBatchRetentionAuditAction ||
		first.Entry.Target != "tenant-a" || first.Entry.Metadata["deleted"] != "5" || first.Entry.Metadata["retained"] != "2" ||
		first.Entry.Metadata["examined"] != "7" || first.Entry.Metadata["idempotency_key"] != first.ID {
		t.Fatalf("obligation = %+v", first)
	}
	moved := q
	moved.After = TelemetryBatchCursor{ReceivedAt: cutoff.Add(-time.Hour), AgentID: "a", StreamID: "s", Epoch: 1, Sequence: 9, EventID: "e"}
	next, err := TelemetryBatchExpiryAudit("tenant-a", moved, res)
	if err != nil || next.ID == first.ID {
		t.Fatalf("the next step reused the identity %q (%v)", next.ID, err)
	}
	other, err := TelemetryBatchExpiryAudit("tenant-b", q, res)
	if err != nil || other.ID == first.ID {
		t.Fatalf("another tenant reused the identity %q (%v)", other.ID, err)
	}
	// An exact replay of the step that commits after the first one ends at a later position, because
	// the rows the first one deleted are gone. It must get its own obligation and its own counts.
	replayed := res
	replayed.Next = TelemetryBatchCursor{ReceivedAt: cutoff.Add(-time.Minute), AgentID: "a", StreamID: "s", Epoch: 1, Sequence: 12, EventID: "e2"}
	replay, err := TelemetryBatchExpiryAudit("tenant-a", q, replayed)
	if err != nil || replay.ID == first.ID {
		t.Fatalf("a second committed batch from the same start reused the identity %q (%v)", replay.ID, err)
	}
	if replay.Entry.Metadata["through"] == first.Entry.Metadata["through"] {
		t.Fatalf("two committed batches record the same end position %q", replay.Entry.Metadata["through"])
	}
	// Sub-microsecond differences in the end position still separate two batches.
	nanos := replayed
	nanos.Next.ReceivedAt = replayed.Next.ReceivedAt.Add(500 * time.Nanosecond)
	nano, err := TelemetryBatchExpiryAudit("tenant-a", q, nanos)
	if err != nil || nano.ID == replay.ID {
		t.Fatalf("end positions 500ns apart share the identity %q (%v)", nano.ID, err)
	}
	// Two deleting batches can share the starting cursor, the end position and the counts when a
	// retained, referenced row ends both windows: A and C examined, A deleted, then B (committed late)
	// and C examined, B deleted. The deleted rows still tell them apart.
	retainedEnd := TelemetryBatchCursor{ReceivedAt: cutoff.Add(-time.Second), AgentID: "a", StreamID: "s", Epoch: 1, Sequence: 3, EventID: "c"}
	firstBatch := TelemetryBatchExpiryResult{Examined: 2, Deleted: 1, Retained: 1, Next: retainedEnd,
		FirstDeleted: TelemetryBatchCursor{ReceivedAt: cutoff.Add(-3 * time.Second), AgentID: "a", StreamID: "s", Epoch: 1, Sequence: 1, EventID: "a"}}
	firstBatch.LastDeleted = firstBatch.FirstDeleted
	secondBatch := firstBatch
	secondBatch.FirstDeleted = TelemetryBatchCursor{ReceivedAt: cutoff.Add(-2 * time.Second), AgentID: "a", StreamID: "s", Epoch: 1, Sequence: 2, EventID: "b"}
	secondBatch.LastDeleted = secondBatch.FirstDeleted
	one, err := TelemetryBatchExpiryAudit("tenant-a", q, firstBatch)
	if err != nil {
		t.Fatal(err)
	}
	two, err := TelemetryBatchExpiryAudit("tenant-a", q, secondBatch)
	if err != nil || two.ID == one.ID {
		t.Fatalf("two batches ending at one retained row share the identity %q (%v)", two.ID, err)
	}
	if one.Entry.Metadata["through"] != two.Entry.Metadata["through"] ||
		one.Entry.Metadata["deleted_from"] == two.Entry.Metadata["deleted_from"] {
		t.Fatalf("metadata does not record the deleted rows: %v / %v", one.Entry.Metadata, two.Entry.Metadata)
	}
	if _, err := TelemetryBatchExpiryAudit("", q, res); !errors.Is(err, shared.ErrValidation) {
		t.Fatalf("no tenant: err = %v, want validation", err)
	}
}
