package memory

import (
	"context"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/detection"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

func warmTestEvent(comm string, at time.Time) detection.Event {
	return detection.Event{Class: detection.ClassProcess, At: at.UTC(), Host: "host-1",
		Process: &detection.ProcessEvent{PID: 1, Comm: comm, Path: "/usr/bin/" + comm}}
}

// TestTelemetryWarmDownsampleReportsSampled pins #2051: once the retention sweep drops half of a warm
// window, a hunt over that window must report it sampled and incomplete, never complete.
func TestTelemetryWarmDownsampleReportsSampled(t *testing.T) {
	now := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	store := NewTelemetryStore(time.Hour, 2*time.Hour)
	tenant := shared.ID("tenant-warm")
	ctx := shared.WithTenant(context.Background(), tenant)
	ingest := func(seq uint64, rate int, at time.Time, n int) {
		t.Helper()
		events := make([]detection.Event, n)
		for i := range events {
			events[i] = warmTestEvent("p", at.Add(time.Duration(i)*time.Second))
		}
		if err := store.Ingest(ctx, ports.TelemetryBatch{TenantID: tenant, HostID: "host-1", AssetID: "asset-1",
			AgentID: "agent:1", Class: detection.ClassProcess, Sequence: seq, SampleRate: rate, Events: events}); err != nil {
			t.Fatalf("ingest seq %d: %v", seq, err)
		}
	}
	ingest(1, 1, now.Add(-90*time.Minute), 4)  // warm window, full fidelity
	ingest(2, 10, now.Add(-80*time.Minute), 2) // warm window, agent-sampled 1-in-10
	ingest(3, 1, now.Add(-10*time.Minute), 2)  // hot window

	warm := ports.HuntQuery{HostID: "host-1", Class: detection.ClassProcess, Since: now.Add(-2 * time.Hour), Until: now.Add(-time.Hour)}
	hot := ports.HuntQuery{HostID: "host-1", Class: detection.ClassProcess, Since: now.Add(-time.Hour), Until: now}

	rep, err := store.RetentionSweep(ctx, now)
	if err != nil {
		t.Fatalf("sweep: %v", err)
	}
	if rep.WarmDownsampled != 3 || rep.Expired != 0 {
		t.Fatalf("sweep report = %+v, want 3 downsampled, 0 expired", rep)
	}

	check := func(label string) {
		t.Helper()
		res, err := store.Query(ctx, warm)
		if err != nil {
			t.Fatalf("%s: warm query: %v", label, err)
		}
		if len(res.Events) != 3 {
			t.Fatalf("%s: warm window kept %d events, want 3", label, len(res.Events))
		}
		if !res.Sampled || res.Complete {
			t.Errorf("%s: a downsampled warm window must be sampled and incomplete, got sampled=%v complete=%v", label, res.Sampled, res.Complete)
		}
		if res.MaxSampleRate != 20 {
			t.Errorf("%s: max sample rate = %d, want 20 (agent 1-in-10 times the warm 1-in-2)", label, res.MaxSampleRate)
		}
		full, err := store.Query(ctx, ports.HuntQuery{HostID: "host-1", Class: detection.ClassProcess, Since: now.Add(-2 * time.Hour), Until: now.Add(-85 * time.Minute)})
		if err != nil {
			t.Fatalf("%s: full-fidelity batch query: %v", label, err)
		}
		if len(full.Events) != 2 || !full.Sampled || full.Complete || full.MaxSampleRate != 2 {
			t.Errorf("%s: warm full-fidelity batch = %d events sampled=%v complete=%v rate=%d, want 2 events, sampled, incomplete, rate 2",
				label, len(full.Events), full.Sampled, full.Complete, full.MaxSampleRate)
		}
		h, err := store.Query(ctx, hot)
		if err != nil {
			t.Fatalf("%s: hot query: %v", label, err)
		}
		if len(h.Events) != 2 || h.Sampled || !h.Complete || h.MaxSampleRate != 1 {
			t.Errorf("%s: hot window = %d events sampled=%v complete=%v rate=%d, want 2 events, complete, rate 1",
				label, len(h.Events), h.Sampled, h.Complete, h.MaxSampleRate)
		}
	}
	check("first sweep")

	// A rerun touches no hot row in the warm window, so the factor must not compound.
	rep, err = store.RetentionSweep(ctx, now)
	if err != nil {
		t.Fatalf("rerun sweep: %v", err)
	}
	if rep.WarmDownsampled != 0 {
		t.Errorf("rerun downsampled %d rows, want 0", rep.WarmDownsampled)
	}
	check("rerun")
}

func TestWarmSampleRate(t *testing.T) {
	const maxRate = 2147483647
	for _, tc := range []struct{ in, want int }{
		{0, 2}, {1, 2}, {10, 20}, {maxRate/2 - 1, maxRate - 3}, {maxRate / 2, maxRate}, {maxRate, maxRate},
	} {
		if got := warmSampleRate(tc.in); got != tc.want {
			t.Errorf("warmSampleRate(%d) = %d, want %d", tc.in, got, tc.want)
		}
	}
}
