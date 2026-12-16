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

// TestTelemetryWarmDownsampleCountsEachEventOnce: the Sampled loss of a batch counts every event once,
// whether the batch enters the warm window in one sweep or straddles hotCut over several, a redelivered
// batch does not bring back an event the sweep already thinned, and a longer accepted prefix of a batch
// stores the indexes the store never held.
func TestTelemetryWarmDownsampleCountsEachEventOnce(t *testing.T) {
	now := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	store := NewTelemetryStore(time.Hour, 2*time.Hour)
	tenant := shared.ID("tenant-warm-counts")
	ctx := shared.WithTenant(context.Background(), tenant)
	batchAt := func(host shared.ID, at time.Time, n int) ports.TelemetryBatch {
		events := make([]detection.Event, n)
		for i := range events {
			events[i] = warmTestEvent(host, "p", at.Add(time.Duration(i)*time.Second))
		}
		return ports.TelemetryBatch{TenantID: tenant, HostID: host, AssetID: "asset-1", AgentID: "agent:1",
			Class: detection.ClassProcess, Sequence: 1, SampleRate: 1, Events: events}
	}
	ingest := func(b ports.TelemetryBatch) {
		t.Helper()
		if err := store.Ingest(ctx, b); err != nil {
			t.Fatalf("ingest %s: %v", b.HostID, err)
		}
	}
	sweep := func(at time.Time) ports.SweepReport {
		t.Helper()
		rep, err := store.RetentionSweep(ctx, at)
		if err != nil {
			t.Fatalf("sweep at %s: %v", at, err)
		}
		return rep
	}
	// state returns the host's stored events and its losses over a window that covers every batch.
	state := func(host shared.ID) (int, []ports.TelemetryLoss) {
		t.Helper()
		res, err := store.Query(ctx, ports.HuntQuery{HostID: host, Class: detection.ClassProcess, Since: now.Add(-3 * time.Hour), Until: now})
		if err != nil {
			t.Fatalf("query %s: %v", host, err)
		}
		return len(res.Events), res.Losses
	}
	wantLoss := func(label string, host shared.ID, events, observed, kept, dropped int) {
		t.Helper()
		n, losses := state(host)
		if n != events {
			t.Errorf("%s: %d events stored, want %d", label, n, events)
		}
		if observed == 0 {
			if len(losses) != 0 {
				t.Errorf("%s: losses = %+v, want none", label, losses)
			}
			return
		}
		if len(losses) != 1 || losses[0].Disposition != telemetry.Sampled ||
			losses[0].ObservedCount != observed || losses[0].KeptCount != kept || losses[0].DroppedCount != dropped {
			t.Errorf("%s: losses = %+v, want one sampled loss %d/%d/%d", label, losses, observed, kept, dropped)
		}
	}

	// A batch straddling hotCut: event 0 sits exactly on the cutoff of the first sweep, and each later
	// event enters one second later.
	split := now.Add(-time.Hour)
	ingest(batchAt("host-split", split, 4))
	sweep(now)
	wantLoss("event 0 enters", "host-split", 4, 0, 0, 0)
	sweep(now.Add(time.Second))
	wantLoss("event 1 dropped", "host-split", 3, 2, 1, 1)
	sweep(now.Add(2 * time.Second))
	wantLoss("event 2 enters", "host-split", 3, 3, 2, 1)
	sweep(now.Add(3 * time.Second))
	wantLoss("event 3 dropped", "host-split", 2, 4, 2, 2)

	// Redelivery after thinning: the same two-event warm batch arrives again after the sweep dropped its
	// second event.
	redelivered := batchAt("host-redelivered", now.Add(-90*time.Minute), 2)
	ingest(redelivered)
	if rep := sweep(now); rep.WarmDownsampled != 1 {
		t.Fatalf("first sweep downsampled %d rows, want 1", rep.WarmDownsampled)
	}
	wantLoss("first sweep", "host-redelivered", 1, 2, 1, 1)
	ingest(redelivered)
	wantLoss("redelivered", "host-redelivered", 1, 2, 1, 1)
	if rep := sweep(now.Add(time.Second)); rep.WarmDownsampled != 0 {
		t.Fatalf("sweep after redelivery downsampled %d rows, want 0", rep.WarmDownsampled)
	}
	wantLoss("sweep after redelivery", "host-redelivered", 1, 2, 1, 1)

	// An expanding accepted prefix: the service admitted only indexes 0 and 1 of a four-event batch whose
	// events share one time, the sweep dropped index 1, and a later delivery admits the whole batch. Index 3
	// was never stored, so it is new and is stored; only index 1, which the sweep deleted, stays out. The next
	// sweep drops index 3 and promotes index 2.
	prefixAt := now.Add(-90 * time.Minute)
	whole := batchAt("host-prefix", prefixAt, 4)
	for i := range whole.Events {
		whole.Events[i].At = prefixAt
	}
	accepted := whole
	accepted.Events = whole.Events[:2]
	ingest(accepted)
	if rep := sweep(now.Add(2 * time.Second)); rep.WarmDownsampled != 1 {
		t.Fatalf("prefix sweep downsampled %d rows, want 1", rep.WarmDownsampled)
	}
	wantLoss("prefix thinned", "host-prefix", 1, 2, 1, 1)
	ingest(whole)
	wantLoss("longer prefix delivered", "host-prefix", 3, 2, 1, 1)
	if rep := sweep(now.Add(3 * time.Second)); rep.WarmDownsampled != 1 {
		t.Fatalf("sweep after the longer prefix downsampled %d rows, want 1", rep.WarmDownsampled)
	}
	wantLoss("sweep after the longer prefix", "host-prefix", 2, 4, 2, 2)
}

// TestTelemetryWarmDownsampleTotalsIgnoreSweepCadence: with 1h hot and 2h warm retention, a two-event batch
// at t and t+1s ends with the same Sampled loss whether the sweeps run at t+1h and t+2h, or also at t+1h+1s.
// Event 0 turns warm at t+1h and expires at t+2h; in the first schedule event 1 is dropped in that same
// sweep, so the batch's first loss must still count event 0 as kept. The prefix cases admit only event 0
// first and the full batch right before a later sweep: the survivor may expire with no row of its batch
// left, and the first loss must still count it. The replay cases admit the full batch first and deliver it
// again right before a later sweep: a survivor that expired while a row of its batch remained must not be
// stored again.
func TestTelemetryWarmDownsampleTotalsIgnoreSweepCadence(t *testing.T) {
	t0 := time.Date(2026, 12, 15, 9, 30, 0, 0, time.UTC)
	for _, tc := range []struct {
		name   string
		second time.Duration // offset of the batch's second event, the one the sweep drops
		sweeps []time.Duration
		// fullBefore, when set, ingests the full batch right before the sweep at this offset. wantStored is
		// the number of events a hunt sees after that ingest.
		fullBefore time.Duration
		wantStored int
		// replay makes the first ingest the full batch too, so the later ingest replays it. Without it the
		// first ingest holds only event 0.
		replay bool
	}{
		{"promotion and expiry sweeps", time.Second, []time.Duration{time.Hour, 2 * time.Hour}, 0, 0, false},
		{"with an intermediate sweep", time.Second, []time.Duration{time.Hour, time.Hour + time.Second, 2 * time.Hour}, 0, 0, false},
		// The survivor turns warm at t+90m. Its neighbour at t+61m turns warm, and is dropped, at t+121m.
		{"staggered events", 61 * time.Minute, []time.Duration{90 * time.Minute, 121 * time.Minute}, 0, 0, false},
		// The extra sweep at t+120m expires the survivor before any loss exists for the batch.
		{"survivor expires before the first loss", 61 * time.Minute, []time.Duration{90 * time.Minute, 120 * time.Minute, 121 * time.Minute}, 0, 0, false},
		// Control: the longer prefix arrives while the survivor is still stored.
		{"longer prefix before the survivor expires", 61 * time.Minute, []time.Duration{90 * time.Minute, 121 * time.Minute}, 121 * time.Minute, 2, false},
		// The survivor expires at t+120m with no row of its batch left. The redelivered event 0 is refused,
		// so only event 1 is stored.
		{"longer prefix after the survivor expires", 61 * time.Minute, []time.Duration{90 * time.Minute, 120 * time.Minute, 121 * time.Minute}, 121 * time.Minute, 1, false},
		// Control: the full batch is replayed while both events are still stored.
		{"full batch replayed before the survivor expires", 61 * time.Minute, []time.Duration{90 * time.Minute, 121 * time.Minute}, 121 * time.Minute, 2, true},
		// The survivor expires at t+120m and event 1 holds its count. The replayed event 0 is refused, so
		// only event 1 is stored.
		{"full batch replayed after the survivor expires", 61 * time.Minute, []time.Duration{90 * time.Minute, 120 * time.Minute, 121 * time.Minute}, 121 * time.Minute, 1, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dropped := t0.Add(tc.second)
			store := NewTelemetryStore(time.Hour, 2*time.Hour)
			tenant := shared.ID("tenant-warm-cadence")
			ctx := shared.WithTenant(context.Background(), tenant)
			host := shared.ID("host-cadence")
			batch := ports.TelemetryBatch{TenantID: tenant, HostID: host, AssetID: "asset-1", AgentID: "agent:1",
				Class: detection.ClassProcess, Sequence: 1, SampleRate: 1,
				Events: []detection.Event{warmTestEvent(host, "p", t0), warmTestEvent(host, "p", dropped)}}
			first := batch
			if tc.fullBefore > 0 && !tc.replay {
				first.Events = batch.Events[:1]
			}
			if err := store.Ingest(ctx, first); err != nil {
				t.Fatalf("ingest: %v", err)
			}
			for _, d := range tc.sweeps {
				if tc.fullBefore > 0 && d == tc.fullBefore {
					if err := store.Ingest(ctx, batch); err != nil {
						t.Fatalf("ingest the full batch: %v", err)
					}
					stored, err := store.Query(ctx, ports.HuntQuery{HostID: host, Class: detection.ClassProcess,
						Since: t0.Add(-time.Hour), Until: t0.Add(3 * time.Hour)})
					if err != nil {
						t.Fatalf("query after the full batch: %v", err)
					}
					if len(stored.Events) != tc.wantStored {
						t.Errorf("%d events stored after the full batch, want %d", len(stored.Events), tc.wantStored)
					}
				}
				if _, err := store.RetentionSweep(ctx, t0.Add(d)); err != nil {
					t.Fatalf("sweep at t+%s: %v", d, err)
				}
			}
			res, err := store.Query(ctx, ports.HuntQuery{HostID: host, Class: detection.ClassProcess,
				Since: t0.Add(-time.Hour), Until: t0.Add(3 * time.Hour)})
			if err != nil {
				t.Fatalf("query: %v", err)
			}
			if len(res.Events) != 0 {
				t.Errorf("%d events stored, want 0", len(res.Events))
			}
			if len(res.Losses) != 1 {
				t.Fatalf("losses = %+v, want one sampled loss", res.Losses)
			}
			l := res.Losses[0]
			if l.Disposition != telemetry.Sampled || l.ObservedCount != 2 || l.KeptCount != 1 || l.DroppedCount != 1 {
				t.Errorf("loss = %+v, want sampled 2/1/1", l)
			}
			if !l.FromAt.Equal(dropped) || !l.ToAt.Equal(dropped) {
				t.Errorf("loss span = %s..%s, want the dropped event at %s", l.FromAt, l.ToAt, dropped)
			}
		})
	}
}
