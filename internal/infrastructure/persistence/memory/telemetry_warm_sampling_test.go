package memory

import (
	"context"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/detection"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/domain/telemetry"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

func warmTestEvent(host shared.ID, comm string, at time.Time) detection.Event {
	return detection.Event{Class: detection.ClassProcess, At: at.UTC(), Host: host,
		Process: &detection.ProcessEvent{PID: 1, Comm: comm, Path: "/usr/bin/" + comm}}
}

// TestTelemetryWarmDownsampleReportsSampled: once the retention sweep drops half of a warm window, a hunt
// over that window must report it sampled and incomplete, never complete. That holds for a narrow window
// that held only dropped events too, where no surviving row carries the doubled rate.
func TestTelemetryWarmDownsampleReportsSampled(t *testing.T) {
	now := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	store := NewTelemetryStore(time.Hour, 2*time.Hour)
	tenant := shared.ID("tenant-warm")
	ctx := shared.WithTenant(context.Background(), tenant)
	ingest := func(host shared.ID, seq uint64, rate int, at time.Time, n int) {
		t.Helper()
		events := make([]detection.Event, n)
		for i := range events {
			events[i] = warmTestEvent(host, "p", at.Add(time.Duration(i)*time.Second))
		}
		if err := store.Ingest(ctx, ports.TelemetryBatch{TenantID: tenant, HostID: host, AssetID: "asset-1",
			AgentID: "agent:1", Class: detection.ClassProcess, Sequence: seq, SampleRate: rate, Events: events}); err != nil {
			t.Fatalf("ingest %s seq %d: %v", host, seq, err)
		}
	}
	ingest("host-1", 1, 1, now.Add(-90*time.Minute), 4)  // warm window, full fidelity
	ingest("host-1", 2, 10, now.Add(-80*time.Minute), 2) // warm window, agent-sampled 1-in-10
	ingest("host-1", 3, 1, now.Add(-10*time.Minute), 2)  // hot window
	narrowAt := now.Add(-100 * time.Minute)
	ingest("host-3", 1, 1, narrowAt, 2) // warm window: events at t and t+1s
	// The same shape 500ns past a whole microsecond: the loss span must keep the dropped event's precision.
	subMicroAt := narrowAt.Add(500 * time.Nanosecond)
	ingest("host-4", 1, 1, subMicroAt, 2)

	warm := ports.HuntQuery{HostID: "host-1", Class: detection.ClassProcess, Since: now.Add(-2 * time.Hour), Until: now.Add(-time.Hour)}
	hot := ports.HuntQuery{HostID: "host-1", Class: detection.ClassProcess, Since: now.Add(-time.Hour), Until: now}
	// Only the second event of the host-3 batch lies in this window; the sweep drops exactly that event.
	narrow := ports.HuntQuery{HostID: "host-3", Class: detection.ClassProcess, Since: narrowAt.Add(time.Second), Until: narrowAt.Add(2 * time.Second)}
	subMicro := ports.HuntQuery{HostID: "host-4", Class: detection.ClassProcess, Since: subMicroAt.Add(time.Second), Until: subMicroAt.Add(2 * time.Second)}

	for label, q := range map[string]ports.HuntQuery{"narrow": narrow, "sub-microsecond": subMicro} {
		before, err := store.Query(ctx, q)
		if err != nil {
			t.Fatalf("%s query before sweep: %v", label, err)
		}
		if len(before.Events) != 1 || before.Sampled || !before.Complete {
			t.Fatalf("%s window before sweep = %d events sampled=%v complete=%v, want 1 complete event", label, len(before.Events), before.Sampled, before.Complete)
		}
	}

	rep, err := store.RetentionSweep(ctx, now)
	if err != nil {
		t.Fatalf("sweep: %v", err)
	}
	if rep.WarmDownsampled != 5 || rep.Expired != 0 {
		t.Fatalf("sweep report = %+v, want 5 downsampled, 0 expired", rep)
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
		for _, tc := range []struct {
			name  string
			q     ports.HuntQuery
			start time.Time
		}{
			{"narrow", narrow, narrowAt},
			{"sub-microsecond", subMicro, subMicroAt},
		} {
			n, err := store.Query(ctx, tc.q)
			if err != nil {
				t.Fatalf("%s: %s query: %v", label, tc.name, err)
			}
			if len(n.Events) != 0 || !n.Sampled || n.Complete || n.MaxSampleRate != 2 {
				t.Errorf("%s: %s thinned window = %d events sampled=%v complete=%v rate=%d, want 0 events, sampled, incomplete, rate 2",
					label, tc.name, len(n.Events), n.Sampled, n.Complete, n.MaxSampleRate)
			}
			dropped := tc.start.Add(time.Second)
			if len(n.Losses) != 1 || n.Losses[0].Disposition != telemetry.Sampled || n.Losses[0].Reason != telemetry.WarmDownsampleReason ||
				n.Losses[0].ObservedCount != 2 || n.Losses[0].KeptCount != 1 || n.Losses[0].DroppedCount != 1 ||
				!n.Losses[0].FromAt.Equal(dropped) || !n.Losses[0].ToAt.Equal(dropped) {
				t.Errorf("%s: %s window losses = %+v, want one sampled loss for 1 of 2 events spanning %s", label, tc.name, n.Losses, dropped)
			}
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

// TestWarmSampleRate pins the rate doubling to the Postgres expression LEAST(GREATEST(rate,1)::bigint*2,
// 2147483647): 1073741823 doubles to 2147483646, and only a larger rate saturates at the INT max.
func TestWarmSampleRate(t *testing.T) {
	const maxRate = 2147483647
	for _, tc := range []struct{ in, want int }{
		{0, 2}, {1, 2}, {10, 20}, {maxRate/2 - 1, maxRate - 3}, {maxRate / 2, maxRate - 1}, {maxRate/2 + 1, maxRate}, {maxRate, maxRate},
	} {
		if got := warmSampleRate(tc.in); got != tc.want {
			t.Errorf("warmSampleRate(%d) = %d, want %d", tc.in, got, tc.want)
		}
	}
}
