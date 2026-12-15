package ports

import (
	"errors"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
)

func TestTelemetryBatchExpiryValidate(t *testing.T) {
	cutoff := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		name string
		q    TelemetryBatchExpiry
		ok   bool
	}{
		{"bounded", TelemetryBatchExpiry{Cutoff: cutoff, Limit: 1}, true},
		{"at max", TelemetryBatchExpiry{Cutoff: cutoff, Limit: MaxTelemetryBatchExpiryLimit}, true},
		{"no cutoff", TelemetryBatchExpiry{Limit: 1}, false},
		{"zero limit", TelemetryBatchExpiry{Cutoff: cutoff}, false},
		{"negative limit", TelemetryBatchExpiry{Cutoff: cutoff, Limit: -1}, false},
		{"above max", TelemetryBatchExpiry{Cutoff: cutoff, Limit: MaxTelemetryBatchExpiryLimit + 1}, false},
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
