package memory

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/detection"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/domain/telemetry"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

func classEvent(c detection.Class, at time.Time) detection.Event {
	e := detection.Event{Class: c, At: at.UTC(), Host: "host-1"}
	switch c {
	case detection.ClassPrivilege:
		e.Privilege = &detection.PrivilegeEvent{PID: 1, Comm: "su", FromUID: 1000, ToUID: 0, Kind: "setuid"}
	case detection.ClassFile:
		e.File = &detection.FileEvent{Path: "/etc/shadow", Op: "read", PID: 1, Comm: "cat"}
	default:
		e.Process = &detection.ProcessEvent{PID: 1, Comm: "p", Path: "/usr/bin/p"}
	}
	return e
}

// TestTelemetryWarmDownsampleKeepsMustNotShedClasses: the warm down-sample never drops a class
// telemetry.MustNotShed protects. Those rows move to warm at full fidelity and keep their rate, while
// sheddable classes in the same window are down-sampled and reported sampled.
func TestTelemetryWarmDownsampleKeepsMustNotShedClasses(t *testing.T) {
	now := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	store := NewTelemetryStore(time.Hour, 2*time.Hour)
	tenant := shared.ID("tenant-mns")
	ctx := shared.WithTenant(context.Background(), tenant)
	warmAt := now.Add(-90 * time.Minute)
	var protected []ports.TelemetryBatch
	for seq, c := range []detection.Class{detection.ClassPrivilege, detection.ClassFile, detection.ClassProcess} {
		events := make([]detection.Event, 4)
		for i := range events {
			events[i] = classEvent(c, warmAt.Add(time.Duration(i)*time.Second))
		}
		batch := ports.TelemetryBatch{TenantID: tenant, HostID: "host-1", AssetID: "asset-1",
			AgentID: "agent:1", Class: c, Sequence: uint64(seq + 1), SampleRate: 1, Events: events}
		if c != detection.ClassProcess {
			protected = append(protected, batch)
		}
		if err := store.Ingest(ctx, batch); err != nil {
			t.Fatalf("ingest %s: %v", c, err)
		}
	}
	// A second host holds a protected and a sheddable batch that start 500ns past a whole microsecond,
	// with a window over each batch's second event only. The sheddable window must still read as sampled
	// once its only event is dropped, and the protected window must stay complete.
	subAt := now.Add(-100 * time.Minute).Add(500 * time.Nanosecond)
	for seq, c := range []detection.Class{detection.ClassPrivilege, detection.ClassProcess} {
		events := []detection.Event{classEvent(c, subAt), classEvent(c, subAt.Add(time.Second))}
		if err := store.Ingest(ctx, ports.TelemetryBatch{TenantID: tenant, HostID: "host-2", AssetID: "asset-1",
			AgentID: "agent:1", Class: c, Sequence: uint64(seq + 1), SampleRate: 1, Events: events}); err != nil {
			t.Fatalf("ingest sub-microsecond %s: %v", c, err)
		}
	}
	subWindow := func(c detection.Class) ports.HuntQuery {
		return ports.HuntQuery{HostID: "host-2", Class: c, Since: subAt.Add(time.Second), Until: subAt.Add(2 * time.Second)}
	}
	for _, c := range []detection.Class{detection.ClassPrivilege, detection.ClassProcess} {
		res, err := store.Query(ctx, subWindow(c))
		if err != nil {
			t.Fatalf("sub-microsecond %s query before sweep: %v", c, err)
		}
		if len(res.Events) != 1 || res.Sampled || !res.Complete {
			t.Fatalf("sub-microsecond %s window before sweep = %d events sampled=%v complete=%v, want 1 complete event", c, len(res.Events), res.Sampled, res.Complete)
		}
	}

	for round := 1; round <= 2; round++ {
		rep, err := store.RetentionSweep(ctx, now)
		if err != nil {
			t.Fatalf("sweep %d: %v", round, err)
		}
		wantDropped := int64(3) // two from the host-1 process batch, one from the host-2 process batch
		if round == 2 {
			wantDropped = 0
		}
		if rep.WarmDownsampled != wantDropped || rep.Expired != 0 {
			t.Fatalf("sweep %d report = %+v, want %d downsampled (process only), 0 expired", round, rep, wantDropped)
		}
		for _, tc := range []struct {
			class    detection.Class
			events   int
			sampled  bool
			complete bool
			rate     int
			losses   int
		}{
			{detection.ClassPrivilege, 4, false, true, 1, 0},
			{detection.ClassFile, 4, false, true, 1, 0},
			{detection.ClassProcess, 2, true, false, 2, 1}, // one sampled loss for the thinned batch
		} {
			res, err := store.Query(ctx, ports.HuntQuery{HostID: "host-1", Class: tc.class, Since: now.Add(-2 * time.Hour), Until: now.Add(-time.Hour)})
			if err != nil {
				t.Fatalf("sweep %d: query %s: %v", round, tc.class, err)
			}
			if len(res.Events) != tc.events || res.Sampled != tc.sampled || res.Complete != tc.complete || res.MaxSampleRate != tc.rate {
				t.Errorf("sweep %d: %s warm window = %d events sampled=%v complete=%v rate=%d, want %d events sampled=%v complete=%v rate=%d",
					round, tc.class, len(res.Events), res.Sampled, res.Complete, res.MaxSampleRate, tc.events, tc.sampled, tc.complete, tc.rate)
			}
			if len(res.Losses) != tc.losses {
				t.Errorf("sweep %d: %s warm window losses = %+v, want %d", round, tc.class, res.Losses, tc.losses)
			}
		}
		for _, tc := range []struct {
			class    detection.Class
			events   int
			sampled  bool
			complete bool
			rate     int
			losses   int
		}{
			{detection.ClassPrivilege, 1, false, true, 1, 0},
			{detection.ClassProcess, 0, true, false, 2, 1},
		} {
			res, err := store.Query(ctx, subWindow(tc.class))
			if err != nil {
				t.Fatalf("sweep %d: sub-microsecond %s query: %v", round, tc.class, err)
			}
			if len(res.Events) != tc.events || res.Sampled != tc.sampled || res.Complete != tc.complete || res.MaxSampleRate != tc.rate || len(res.Losses) != tc.losses {
				t.Errorf("sweep %d: sub-microsecond %s window = %d events sampled=%v complete=%v rate=%d losses=%d, want %d events sampled=%v complete=%v rate=%d losses=%d",
					round, tc.class, len(res.Events), res.Sampled, res.Complete, res.MaxSampleRate, len(res.Losses),
					tc.events, tc.sampled, tc.complete, tc.rate, tc.losses)
			}
		}
	}

	// Protected rows still expire at the warm cutoff.
	rep, err := store.RetentionSweep(ctx, now.Add(time.Hour))
	if err != nil {
		t.Fatalf("expiry sweep: %v", err)
	}
	if rep.Expired != 13 {
		t.Errorf("expiry sweep expired %d rows, want all 13 survivors", rep.Expired)
	}

	// Replay the expired batch, then extend it with a new index. Only the new event can return.
	for _, batch := range protected {
		wrong := batch
		wrong.AssetID = "asset-2"
		if err := store.Ingest(ctx, wrong); !errors.Is(err, shared.ErrConflict) {
			t.Fatalf("replay %s with a different asset: got %v, want conflict", batch.Class, err)
		}
		for want := 0; want <= 1; want++ {
			if want == 1 {
				next := batch.Events[0]
				next.At = now.Add(time.Hour)
				batch.Events = append(batch.Events, next)
			}
			if err := store.Ingest(ctx, batch); err != nil {
				t.Fatalf("replay %s: %v", batch.Class, err)
			}
			res, err := store.Query(ctx, ports.HuntQuery{HostID: batch.HostID, Class: batch.Class})
			if err != nil {
				t.Fatalf("query replayed %s: %v", batch.Class, err)
			}
			if len(res.Events) != want || (want == 1 && !res.Events[0].At.Equal(now.Add(time.Hour))) || !res.Complete || res.MaxSampleRate != 1 {
				t.Errorf("replay %s: got %d events, complete=%v rate=%d, want %d new events at full fidelity", batch.Class, len(res.Events), res.Complete, res.MaxSampleRate, want)
			}
		}
	}
}

// TestTelemetryCarrySkipsMustNotShedClasses: a protected class never records a Sampled loss, so an expiring
// warm survivor of a protected batch leaves no carried count on the batch's remaining row. A sheddable
// batch with the same timing carries its survivor, and its first loss later counts it.
func TestTelemetryCarrySkipsMustNotShedClasses(t *testing.T) {
	t0 := time.Date(2026, 12, 15, 9, 30, 0, 0, time.UTC)
	store := NewTelemetryStore(time.Hour, 2*time.Hour)
	tenant := shared.ID("tenant-mns-carry")
	ctx := shared.WithTenant(context.Background(), tenant)
	for seq, c := range []detection.Class{detection.ClassPrivilege, detection.ClassProcess} {
		events := []detection.Event{classEvent(c, t0), classEvent(c, t0.Add(61*time.Minute))}
		if err := store.Ingest(ctx, ports.TelemetryBatch{TenantID: tenant, HostID: "host-1", AssetID: "asset-1",
			AgentID: "agent:1", Class: c, Sequence: uint64(seq + 1), SampleRate: 1, Events: events}); err != nil {
			t.Fatalf("ingest %s: %v", c, err)
		}
	}
	// The first event of each batch turns warm at t+90m and expires at t+120m, while the second is hot.
	for _, d := range []time.Duration{90 * time.Minute, 120 * time.Minute} {
		if _, err := store.RetentionSweep(ctx, t0.Add(d)); err != nil {
			t.Fatalf("sweep at t+%s: %v", d, err)
		}
	}
	carried := map[detection.Class]int{}
	store.mu.Lock()
	for _, r := range store.rows[tenant] {
		carried[r.class] += r.carried
	}
	store.mu.Unlock()
	if carried[detection.ClassPrivilege] != 0 {
		t.Errorf("protected batch carries %d survivors, want 0", carried[detection.ClassPrivilege])
	}
	if carried[detection.ClassProcess] != 1 {
		t.Errorf("sheddable batch carries %d survivors, want 1", carried[detection.ClassProcess])
	}
}

func TestTelemetryWarmDownsampleDirectExpiryAfterUpgrade(t *testing.T) {
	now := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	store := NewTelemetryStore(time.Hour, 2*time.Hour)
	tenant := shared.ID("telemetry-upgrade")
	ctx := shared.WithTenant(context.Background(), tenant)
	batch := ports.TelemetryBatch{TenantID: tenant, HostID: "host-1", AssetID: "asset-1", AgentID: "agent:1",
		Class: detection.ClassPrivilege, Sequence: 1, SampleRate: 1}
	for i := range 4 {
		batch.Events = append(batch.Events, classEvent(batch.Class, now.Add(-3*time.Hour+time.Duration(i)*time.Second)))
	}

	// Before the exemption, index 0 was warm and index 1 was dropped.
	store.rows[tenant] = []telemetryRow{{host: batch.HostID, asset: batch.AssetID, agent: batch.AgentID,
		class: batch.Class, seq: batch.Sequence, event: batch.Events[0], sampleRate: 2, warm: true}}
	dropped := batch.Events[1].At
	store.losses[tenant] = []ports.TelemetryLoss{{HostID: batch.HostID, AssetID: batch.AssetID, Class: batch.Class,
		Sequence: batch.Sequence, Disposition: telemetry.Sampled, Reason: telemetry.WarmDownsampleReason,
		ObservedCount: 2, KeptCount: 1, DroppedCount: 1, FromAt: dropped, ToAt: dropped}}
	key := telemetryBatchKey{host: batch.HostID, class: batch.Class, seq: batch.Sequence}
	store.sampledBatches(tenant)[key].dropped[1] = struct{}{}

	for round := 1; round <= 2; round++ {
		if err := store.Ingest(ctx, batch); err != nil {
			t.Fatal(err)
		}
		if _, err := store.RetentionSweep(ctx, now); err != nil {
			t.Fatal(err)
		}
		res, err := store.Query(ctx, ports.HuntQuery{HostID: batch.HostID, Class: batch.Class})
		if err != nil {
			t.Fatal(err)
		}
		if len(res.Events) != 0 || len(res.Losses) != 1 || !res.Sampled || res.Complete || res.MaxSampleRate != 2 {
			t.Fatalf("round %d: got %d events, %d losses, sampled=%v complete=%v rate=%d", round, len(res.Events), len(res.Losses), res.Sampled, res.Complete, res.MaxSampleRate)
		}
		loss := res.Losses[0]
		if loss.ObservedCount != 4 || loss.KeptCount != 3 || loss.DroppedCount != 1 || !loss.FromAt.Equal(dropped) || !loss.ToAt.Equal(dropped) {
			t.Errorf("round %d: loss = %+v, want 4/3/1 with the original drop at %s", round, loss, dropped)
		}
	}

	// Once the expiry record is pruned, the original sampled loss still guards the entire prefix.
	for _, offset := range []time.Duration{2 * time.Hour, 4 * time.Hour} {
		if _, err := store.RetentionSweep(ctx, now.Add(offset)); err != nil {
			t.Fatal(err)
		}
	}
	if err := store.Ingest(ctx, batch); err != nil {
		t.Fatal(err)
	}
	got, err := store.Query(ctx, ports.HuntQuery{HostID: batch.HostID, Class: batch.Class})
	if err != nil || len(got.Events) != 0 || len(got.Losses) != 1 || got.Losses[0].ObservedCount != 4 || got.Losses[0].DroppedCount != 1 {
		t.Fatalf("replay after pruning: %d events, losses=%+v, err=%v", len(got.Events), got.Losses, err)
	}
}

func TestTelemetryWarmDownsampleProtectedCarryAfterUpgrade(t *testing.T) {
	at := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		name            string
		onRow, onRecord int
	}{
		{"row arrived before expiry", 1, 0},
		{"row arrived after expiry", 0, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			const tenant = "tenant"
			ctx := shared.WithTenant(t.Context(), tenant)
			store := NewTelemetryStore(time.Hour, 2*time.Hour)
			batch := ports.TelemetryBatch{TenantID: tenant, HostID: "host", AgentID: "agent", AssetID: "asset",
				Class: detection.ClassPrivilege, Sequence: 1, SampleRate: 1}
			for _, age := range []time.Duration{-2 * time.Hour, -30 * time.Minute, 2 * time.Hour} {
				batch.Events = append(batch.Events, detection.Event{Host: batch.HostID, Class: batch.Class,
					At: at.Add(age), Privilege: &detection.PrivilegeEvent{PID: 1, Kind: "setuid"}})
			}

			// The old sweep put the count for index 0 on index 1 if present, otherwise on the expiry record.
			key := telemetryBatchKey{host: batch.HostID, class: batch.Class, seq: batch.Sequence}
			store.expired[tenant] = map[telemetryBatchKey]*expiredBatch{
				key: {asset: batch.AssetID, idx: map[int]struct{}{0: {}}, carried: tc.onRecord, at: at},
			}
			store.rows[tenant] = []telemetryRow{{host: batch.HostID, asset: batch.AssetID, agent: batch.AgentID,
				class: batch.Class, seq: batch.Sequence, idx: 1, event: batch.Events[1], sampleRate: 1, carried: tc.onRow}}
			if _, err := store.RetentionSweep(ctx, at.Add(90*time.Minute)); err != nil {
				t.Fatal(err)
			}
			replay := func(want int) {
				t.Helper()
				if err := store.Ingest(ctx, batch); err != nil {
					t.Fatal(err)
				}
				got, err := store.Query(ctx, ports.HuntQuery{HostID: batch.HostID, Class: batch.Class})
				if err != nil {
					t.Fatal(err)
				}
				if len(got.Events) != want || !got.Complete || got.MaxSampleRate != 1 || len(got.Losses) != 0 {
					t.Fatalf("replay events=%d, complete=%v, rate=%d, losses=%d, want %d at full fidelity",
						len(got.Events), got.Complete, got.MaxSampleRate, len(got.Losses), want)
				}
			}
			replay(1)
			deadline := at.Add(210 * time.Minute)
			if _, err := store.RetentionSweep(ctx, deadline.Add(-time.Nanosecond)); err != nil {
				t.Fatal(err)
			}
			replay(1)
			if _, err := store.RetentionSweep(ctx, deadline); err != nil {
				t.Fatal(err)
			}
			replay(3)
		})
	}
}
