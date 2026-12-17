package memory

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/detection"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/domain/telemetry"
	"github.com/KKloudTarus/synapse-ce/internal/domain/telemetryschema"
	telemetryuc "github.com/KKloudTarus/synapse-ce/internal/usecase/fleet/telemetry"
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

	// A historical writer kept both indexes 0 and 1 warm. Expiring them before the
	// first drop must count the same survivors as expiring them alongside it.
	seedLegacy := func(host shared.ID) {
		t.Helper()
		b := batchAt(host, now.Add(-121*time.Minute), 4)
		b.Events[1].At = b.Events[0].At
		b.Events[2].At, b.Events[3].At = now.Add(-time.Hour), now.Add(-time.Hour)
		ingest(b)
		for i, row := range store.rows[tenant] {
			if row.host == host && row.idx < 2 {
				store.rows[tenant][i].warm = true
			}
		}
	}
	seedLegacy("host-early")
	sweep(now.Add(-time.Minute))
	wantLoss("legacy survivors expired", "host-early", 2, 0, 0, 0)
	seedLegacy("host-together")
	sweep(now)
	wantLoss("expiry with first drop", "host-together", 1, 4, 3, 1)
	wantLoss("expiry before first drop", "host-early", 1, 4, 3, 1)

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
	rejectAssetChange := func(b ports.TelemetryBatch) {
		t.Helper()
		b.AssetID = "asset-2"
		if err := store.Ingest(ctx, b); !errors.Is(err, shared.ErrConflict) {
			t.Errorf("reassigning %s to another asset: got %v, want conflict", b.HostID, err)
		}
	}
	rejectAssetChange(accepted)
	wantLoss("conflicting redelivery", whole.HostID, 2, 0, 0, 0)
	if rep := sweep(now.Add(2 * time.Second)); rep.WarmDownsampled != 1 {
		t.Fatalf("prefix sweep downsampled %d rows, want 1", rep.WarmDownsampled)
	}
	wantLoss("prefix thinned", "host-prefix", 1, 2, 1, 1)
	rejectAssetChange(whole)
	wantLoss("conflicting longer prefix", whole.HostID, 1, 2, 1, 1)
	ingest(whole)
	wantLoss("longer prefix delivered", "host-prefix", 3, 2, 1, 1)
	if rep := sweep(now.Add(3 * time.Second)); rep.WarmDownsampled != 1 {
		t.Fatalf("sweep after the longer prefix downsampled %d rows, want 1", rep.WarmDownsampled)
	}
	wantLoss("sweep after the longer prefix", "host-prefix", 2, 4, 2, 2)

	// A delayed sweep can have an earlier cutoff than the sweep that promoted index 0.
	late := batchAt("host-delayed", now.Add(-time.Hour), 2)
	late.Events[1].At = now.Add(-105 * time.Minute)
	first := late
	first.Events = late.Events[:1]
	ingest(first)
	sweep(now)
	ingest(late)
	sweep(now.Add(-30 * time.Minute))
	wantLoss("delayed sweep", late.HostID, 1, 2, 1, 1)

	// An odd index can expire directly without contributing to any survivor count.
	odd := batchAt("host-odd", now.Add(-time.Hour), 2)
	odd.Events[1].At = now.Add(-2 * time.Hour)
	ingest(odd)
	sweep(now)
	ingest(odd)
	wantLoss("replay of expired odd index", odd.HostID, 1, 0, 0, 0)

	// The second expiry arrives out of order. Its older timestamp must not shorten replay protection.
	delayed := batchAt("host-expiry", now.Add(-2*time.Hour), 2)
	delayed.Events[1].At = now.Add(-150 * time.Minute)
	first = delayed
	first.Events = delayed.Events[:1]
	ingest(first)
	sweep(now)
	ingest(delayed)
	sweep(now.Add(-30 * time.Minute))
	sweep(now.Add(90 * time.Minute))
	ingest(delayed)
	wantLoss("replay after delayed expiry", delayed.HostID, 0, 0, 0, 0)
	sweep(now.Add(2 * time.Hour))
	ingest(delayed)
	wantLoss("unsampled batch after pruning", delayed.HostID, 2, 0, 0, 0)

	// The sampled four-event prefix expired at +90m. Pruning still permits indexes 4 and 5.
	sweep(now.Add(210 * time.Minute))
	ingest(whole)
	wantLoss("sampled prefix after pruning", whole.HostID, 0, 4, 2, 2)
	extended := batchAt(whole.HostID, prefixAt, 6)
	copy(extended.Events, whole.Events)
	rejectAssetChange(extended)
	wantLoss("conflicting prefix with only a loss left", whole.HostID, 0, 4, 2, 2)
	ingest(extended)
	wantLoss("longer prefix after pruning", whole.HostID, 2, 4, 2, 2)
}

func TestTelemetryWarmDownsampleExpiredAsset(t *testing.T) {
	const tenant, host = "tenant-expiry", "host-expiry"
	ctx := shared.WithTenant(context.Background(), tenant)
	t0 := time.Date(2026, 12, 15, 9, 30, 0, 0, time.UTC)
	for _, prune := range []bool{false, true} {
		store := NewTelemetryStore(time.Hour, 2*time.Hour)
		prefix := ports.TelemetryBatch{TenantID: tenant, HostID: host, AssetID: "asset-a", AgentID: "agent:1",
			Class: detection.ClassProcess, Sequence: 1, SampleRate: 1, Events: []detection.Event{warmTestEvent(host, "p", t0)}}
		if err := store.Ingest(ctx, prefix); err != nil {
			t.Fatal(err)
		}
		if _, err := store.RetentionSweep(ctx, t0.Add(2*time.Hour)); err != nil {
			t.Fatal(err)
		}
		other := prefix
		other.AssetID = "asset-b"
		if prune {
			if _, err := store.RetentionSweep(ctx, t0.Add(4*time.Hour)); err != nil {
				t.Fatal(err)
			}
			if err := store.Ingest(ctx, other); err != nil {
				t.Fatalf("asset guard outlived the standalone expiry record: %v", err)
			}
			continue
		}
		if err := store.Ingest(ctx, other); !errors.Is(err, shared.ErrConflict) {
			t.Errorf("replay of only expired indexes under another asset: %v", err)
		}
		other.Events = append(other.Events, warmTestEvent(host, "p", t0.Add(61*time.Minute)))
		if err := store.Ingest(ctx, other); !errors.Is(err, shared.ErrConflict) {
			t.Errorf("longer prefix under another asset: %v", err)
		}
		prefix.Events = other.Events
		if err := store.Ingest(ctx, prefix); err != nil {
			t.Fatalf("longer prefix under original asset: %v", err)
		}
		if _, err := store.RetentionSweep(ctx, t0.Add(121*time.Minute)); err != nil {
			t.Fatal(err)
		}
		res, err := store.Query(ctx, ports.HuntQuery{HostID: host})
		if err != nil || len(res.Losses) != 1 || res.Losses[0].AssetID != prefix.AssetID ||
			res.Losses[0].ObservedCount != 2 || res.Losses[0].KeptCount != 1 || res.Losses[0].DroppedCount != 1 {
			t.Fatalf("want original asset with 2/1/1, got %+v, err=%v", res.Losses, err)
		}
	}
}

func TestTelemetryWarmDownsampleMixedAssets(t *testing.T) {
	const tenant = "tenant-mixed"
	ctx := shared.WithTenant(context.Background(), tenant)
	store := NewTelemetryStore(time.Hour, 2*time.Hour)
	now := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	for _, host := range []shared.ID{"mixed", "unaffected"} {
		for i := range 2 {
			asset := shared.ID("asset-a")
			if host == "mixed" && i == 1 {
				asset = "asset-b"
			}
			store.rows[tenant] = append(store.rows[tenant], telemetryRow{host: host, asset: asset,
				class: detection.ClassProcess, seq: 1, idx: i, sampleRate: 1,
				event: warmTestEvent(host, "p", now.Add(-90*time.Minute))})
		}
	}
	for i, at := range []time.Time{now, now.Add(time.Hour)} {
		rep, err := store.RetentionSweep(ctx, at)
		if err != nil || rep.WarmDownsampled != int64(1-i) || rep.Expired != int64(i) {
			t.Fatalf("sweep %d should process only the unaffected batch: %+v err=%v", i, rep, err)
		}
		res, err := store.Query(ctx, ports.HuntQuery{HostID: "mixed"})
		if err != nil || len(res.Events) != 2 || len(res.Losses) != 0 || res.MaxSampleRate != 1 {
			t.Fatalf("mixed batch changed before reconciliation: %+v err=%v", res, err)
		}
	}
}

func TestTelemetryWarmDownsampleRestoredIndexes(t *testing.T) {
	const tenant, asset = "tenant-restored", "asset-a"
	ctx := shared.WithTenant(context.Background(), tenant)
	store := NewTelemetryStore(time.Hour, 2*time.Hour)
	now := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	row := func(host shared.ID, idx int, age time.Duration) telemetryRow {
		return telemetryRow{host: host, asset: asset, class: detection.ClassProcess, seq: 1, idx: idx,
			sampleRate: 1, event: warmTestEvent(host, "p", now.Add(-age))}
	}
	dropped := row("thinned", 1, 90*time.Minute)
	expired := row("expired", 0, 2*time.Hour)
	store.rows[tenant] = []telemetryRow{row("thinned", 0, 90*time.Minute), dropped, expired}
	if _, err := store.RetentionSweep(ctx, now); err != nil {
		t.Fatal(err)
	}
	// An older writer restored two rows without checking their exact replay guards.
	store.rows[tenant] = append(store.rows[tenant], dropped, expired)
	for _, at := range []time.Time{now, now.Add(2 * time.Hour)} {
		rep, err := store.RetentionSweep(ctx, at)
		if err != nil || rep.WarmDownsampled != 0 || rep.Expired != 0 {
			t.Fatalf("restored batch changed before reconciliation: %+v err=%v", rep, err)
		}
	}
	res, err := store.Query(ctx, ports.HuntQuery{AssetID: asset})
	if err != nil || len(res.Events) != 3 || len(res.Losses) != 1 || res.Losses[0].ObservedCount != 2 {
		t.Fatalf("restored events or counts changed: %+v err=%v", res, err)
	}
	if len(store.expired[tenant]) != 1 {
		t.Fatal("pruned an unresolved batch's expiry record")
	}
}

func TestTelemetryWarmDownsamplePreloadedLosses(t *testing.T) {
	const tenant, host, asset = "tenant-sampled", "host-sampled", "asset-1"
	ctx := shared.WithTenant(context.Background(), tenant)
	store := NewTelemetryStore(time.Hour, 2*time.Hour)
	now := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	at := now.Add(-90 * time.Minute)
	const batches = 256
	for seq := uint64(1); seq <= batches; seq++ {
		store.losses[tenant] = append(store.losses[tenant], ports.TelemetryLoss{
			HostID: host, AssetID: asset, Class: detection.ClassProcess, Sequence: seq, Disposition: telemetry.Sampled,
			ObservedCount: 2, KeptCount: 1, DroppedCount: 1, Reason: telemetry.WarmDownsampleReason, FromAt: at, ToAt: at,
		})
		// Half the batches only gain a survivor. The others lose one more event too.
		for idx := 2; idx <= 2+int(seq%2); idx++ {
			store.rows[tenant] = append(store.rows[tenant], telemetryRow{
				host: host, asset: asset, class: detection.ClassProcess, seq: seq, idx: idx, sampleRate: 1,
				event: warmTestEvent(host, "p", at),
			})
		}
	}
	if _, err := store.RetentionSweep(ctx, now); err != nil {
		t.Fatal(err)
	}
	res, err := store.Query(ctx, ports.HuntQuery{AssetID: asset})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Losses) != batches || len(res.Events) != batches {
		t.Fatalf("got %d losses and %d survivors, want %d of each", len(res.Losses), len(res.Events), batches)
	}
	for _, loss := range res.Losses {
		dropped := 1 + int(loss.Sequence%2)
		if loss.KeptCount != 2 || loss.DroppedCount != dropped || loss.ObservedCount != 2+dropped {
			t.Fatalf("preloaded loss updated incorrectly: %+v", loss)
		}
	}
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
		{"direct expiry and first loss", time.Second, []time.Duration{120 * time.Minute, 121 * time.Minute}, 121 * time.Minute, 0, true},
		{"direct expiry before a longer prefix", 61 * time.Minute, []time.Duration{120 * time.Minute, 121 * time.Minute}, 121 * time.Minute, 1, false},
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
		{"replay after sampling then expiry", time.Second, []time.Duration{90 * time.Minute, 120 * time.Minute, 121 * time.Minute}, 121 * time.Minute, 0, true},
		{"replay after pruning expired indexes", time.Second, []time.Duration{90 * time.Minute, 120 * time.Minute, 240 * time.Minute, 241 * time.Minute}, 241 * time.Minute, 0, true},
		{"replay while a later event carries the count", 181 * time.Minute, []time.Duration{120 * time.Minute, 240 * time.Minute, 241 * time.Minute}, 241 * time.Minute, 1, true},
		// The prefix grows at +230m. Its new row has no carry, but the expiry record still counts index 0.
		{"longer prefix while the expiry record carries the count", 181 * time.Minute, []time.Duration{120 * time.Minute, 240 * time.Minute, 241 * time.Minute}, 240 * time.Minute, 1, false},
		{"replay after sampling and expiry in one sweep", time.Second, []time.Duration{time.Hour, 120 * time.Minute, 121 * time.Minute}, 121 * time.Minute, 0, true},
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
						Since: t0.Add(-time.Hour), Until: t0.Add(4 * time.Hour)})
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
				Since: t0.Add(-time.Hour), Until: t0.Add(4 * time.Hour)})
			if err != nil {
				t.Fatalf("query: %v", err)
			}
			if len(res.Events) != 0 {
				t.Errorf("%d events stored, want 0", len(res.Events))
			}
			if len(res.Losses) != 1 {
				t.Fatalf("losses = %+v, want one sampled loss", res.Losses)
			}
			if last, err := store.LastSequence(ctx, host, batch.Class); err != nil || last != batch.Sequence {
				t.Errorf("remembered sampled sequence = %d, %v, want %d", last, err, batch.Sequence)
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

func TestTelemetryUnsignedSequenceHistory(t *testing.T) {
	const high uint64 = 1 << 63
	at := time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC)
	tenant := shared.ID("tenant")
	ctx := shared.WithTenant(t.Context(), tenant)
	store := NewTelemetryStore(time.Hour, 2*time.Hour)
	svc, err := telemetryuc.NewService(store, discardAudit{}, fixedClock{at: at}, 2)
	if err != nil {
		t.Fatal(err)
	}
	batch := ports.TelemetryBatch{
		TenantID: tenant, HostID: "host", AgentID: "agent", AssetID: "asset",
		Class: detection.ClassProcess, SchemaVersion: telemetryschema.Current, Sequence: high, SampleRate: 1,
		Events: []detection.Event{{Host: "host", Class: detection.ClassProcess, At: at}, {Host: "host", Class: detection.ClassProcess, At: at}},
	}
	checkLast := func(want uint64) {
		t.Helper()
		if got, err := store.LastSequence(ctx, batch.HostID, batch.Class); err != nil || got != want {
			t.Errorf("last sequence = %d, %v, want %d", got, err, want)
		}
	}
	if err := store.Ingest(ctx, batch); err != nil {
		t.Fatal(err)
	}
	checkLast(high)
	batch.Sequence++
	if report, err := svc.Ingest(ctx, batch); err != nil || report.Gap != nil {
		t.Errorf("consecutive delivery above signed maximum: gap=%+v, err=%v", report.Gap, err)
	}

	// A lower positive sequence stays live as the upper half moves through both retention guards.
	batch.Events = batch.Events[:1]
	batch.Sequence = high + 2
	if err := store.Ingest(ctx, batch); err != nil {
		t.Fatal(err)
	}
	batch.Sequence = high - 1
	batch.Events[0].At = at.Add(4 * time.Hour)
	if err := store.Ingest(ctx, batch); err != nil {
		t.Fatal(err)
	}
	checkLast(high + 2)
	for _, d := range []time.Duration{time.Hour, 2 * time.Hour, 4 * time.Hour} {
		if _, err := store.RetentionSweep(ctx, at.Add(d)); err != nil {
			t.Fatal(err)
		}
		if d == 4*time.Hour {
			checkLast(high + 1) // Only sampled losses remember these high sequences after pruning.
		} else {
			checkLast(high + 2)
		}
	}
}

func TestTelemetryRetentionDurationOrder(t *testing.T) {
	const tenant = "tenant"
	ctx := shared.WithTenant(t.Context(), tenant)
	now := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	before := []telemetryRow{
		{host: "mixed", asset: "a", class: detection.ClassProcess, seq: 1, idx: 0, sampleRate: 1, event: warmTestEvent("mixed", "old", now.Add(-90*time.Minute))},
		{host: "mixed", asset: "b", class: detection.ClassProcess, seq: 1, idx: 1, sampleRate: 1, event: warmTestEvent("mixed", "new", now)},
	}
	for _, limits := range []struct{ hot, warm time.Duration }{
		{2 * time.Hour, time.Hour}, {0, 0}, {0, time.Hour}, {time.Hour, 0},
		{-time.Hour, time.Hour}, {-2 * time.Hour, -time.Hour}, {-1 << 63, time.Hour}, {-1 << 63, -1 << 63},
		{time.Nanosecond, time.Hour}, {time.Microsecond - 1, time.Microsecond - 1},
	} {
		store := NewTelemetryStore(limits.hot, limits.warm)
		store.rows[tenant] = slices.Clone(before)
		audit := &recordingAudit{}
		svc, err := telemetryuc.NewService(store, audit, fixedClock{at: now}, 2)
		if err != nil {
			t.Fatal(err)
		}
		if report, err := svc.Sweep(ctx); !errors.Is(err, shared.ErrValidation) || report != (ports.SweepReport{}) {
			t.Errorf("hot=%s warm=%s: %+v, %v, want validation error", limits.hot, limits.warm, report, err)
		}
		if !slices.Equal(before, store.rows[tenant]) || len(store.losses[tenant]) != 0 || len(store.expired[tenant]) != 0 || len(audit.entries) != 0 {
			t.Errorf("hot=%s warm=%s: invalid sweep changed telemetry or audit", limits.hot, limits.warm)
		}
	}

	equal := NewTelemetryStore(time.Microsecond, time.Microsecond)
	equal.rows[tenant] = before[:1]
	if report, err := equal.RetentionSweep(ctx, now); err != nil || report.Expired != 1 || report.WarmDownsampled != 0 {
		t.Fatalf("equal limits should expire directly: %+v, %v", report, err)
	}
}

func TestTelemetryWarmDownsampleExpiryGuardPrecision(t *testing.T) {
	base := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		name                      string
		hot, warm, first, guarded time.Duration
	}{
		{"minimum", time.Microsecond, time.Microsecond, 999 * time.Nanosecond, time.Microsecond},
		{"aligned", time.Hour, 2 * time.Hour, 0, 0},
		{"ordinary", time.Hour, 2 * time.Hour, time.Nanosecond, time.Microsecond},
		{"fractional duration", time.Hour, 2*time.Hour + 123*time.Nanosecond, 500 * time.Nanosecond, time.Microsecond},
	} {
		t.Run(tc.name, func(t *testing.T) {
			const tenant = "tenant"
			ctx := shared.WithTenant(t.Context(), tenant)
			store := NewTelemetryStore(tc.hot, tc.warm)
			batch := ports.TelemetryBatch{TenantID: tenant, HostID: "host", AgentID: "agent", AssetID: "asset",
				Class: detection.ClassProcess, Sequence: 1, SampleRate: 1,
				Events: []detection.Event{{Host: "host", Class: detection.ClassProcess, At: base.Add(-2 * tc.warm)}}}
			if err := store.Ingest(ctx, batch); err != nil {
				t.Fatal(err)
			}
			first := base.Add(tc.first)
			if report, err := store.RetentionSweep(ctx, first); err != nil || report.Expired != 1 || !report.At.Equal(first) {
				t.Fatalf("initial expiry: %+v, %v", report, err)
			}
			checkReplay := func(at time.Time, want int) {
				t.Helper()
				if _, err := store.RetentionSweep(ctx, at); err != nil {
					t.Fatal(err)
				}
				if err := store.Ingest(ctx, batch); err != nil {
					t.Fatal(err)
				}
				if got, err := store.Query(ctx, ports.HuntQuery{HostID: batch.HostID}); err != nil || len(got.Events) != want {
					t.Fatalf("replay at %s: events=%d, %v, want %d", at, len(got.Events), err, want)
				}
			}
			if tc.first != 0 {
				checkReplay(base.Add(tc.warm), 0)
			}
			deadline := base.Add(tc.guarded + tc.warm)
			checkReplay(deadline.Add(-time.Nanosecond), 0)
			checkReplay(deadline, 1)
		})
	}
}

func TestTelemetryWarmDownsampleEventPrecision(t *testing.T) {
	now := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		name             string
		age, offset      time.Duration
		expired, dropped int64
		kept, replayed   int
	}{
		{"warm boundary", 2 * time.Hour, 500 * time.Nanosecond, 2, 0, 0, 2},
		{"after warm", 2 * time.Hour, time.Microsecond, 1, 1, 0, 0},
		{"hot boundary", time.Hour, 500 * time.Nanosecond, 1, 1, 0, 0},
		{"after hot", time.Hour, time.Microsecond, 1, 0, 1, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			const tenant = "tenant"
			ctx := shared.WithTenant(t.Context(), tenant)
			store := NewTelemetryStore(time.Hour, 2*time.Hour)
			at := now.Add(-tc.age + tc.offset)
			batch := ports.TelemetryBatch{TenantID: tenant, HostID: "host", AgentID: "agent", AssetID: "asset",
				Class: detection.ClassProcess, Sequence: 1, SampleRate: 1,
				Events: []detection.Event{{Host: "host", Class: detection.ClassProcess, At: now.Add(-3 * time.Hour)},
					{Host: "host", Class: detection.ClassProcess, At: at}}}
			if err := store.Ingest(ctx, batch); err != nil {
				t.Fatal(err)
			}
			window := ports.HuntQuery{HostID: batch.HostID, Since: at, Until: at}
			if got, err := store.Query(ctx, window); err != nil || len(got.Events) != 1 || !got.Events[0].At.Equal(at) {
				t.Fatalf("original event timestamp: %+v, %v", got, err)
			}
			if report, err := store.RetentionSweep(ctx, now); err != nil || report.Expired != tc.expired || report.WarmDownsampled != tc.dropped {
				t.Errorf("first sweep: %+v, %v", report, err)
			}
			got, err := store.Query(ctx, window)
			if err != nil || len(got.Events) != tc.kept || len(got.Losses) != int(tc.dropped) {
				t.Errorf("window after sweep: %+v, %v", got, err)
			}
			if len(got.Losses) == 1 {
				want := at
				if got.Complete || !got.Sampled || !got.Losses[0].FromAt.Equal(want) || !got.Losses[0].ToAt.Equal(want) {
					t.Errorf("sampled window: %+v, want loss at %s", got, want)
				}
			}
			if _, err := store.RetentionSweep(ctx, now.Add(2*time.Hour)); err != nil {
				t.Fatal(err)
			}
			if err := store.Ingest(ctx, batch); err != nil {
				t.Fatal(err)
			}
			if got, err := store.Query(ctx, ports.HuntQuery{HostID: batch.HostID}); err != nil || len(got.Events) != tc.replayed {
				t.Fatalf("replayed %d events, %v, want %d", len(got.Events), err, tc.replayed)
			}
		})
	}
}
