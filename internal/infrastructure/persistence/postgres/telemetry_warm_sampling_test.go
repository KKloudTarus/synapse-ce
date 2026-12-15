package postgres

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/detection"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/domain/telemetry"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

// TestTelemetryWarmDownsampleReportsSampled pins the Postgres tier: once the retention sweep drops half
// of a warm window, a hunt over that window reports it sampled and incomplete, including a narrow window
// that held only dropped events; a rerun does not compound the factor; and the rate doubling matches the
// memory twin at the INT boundary.
func TestTelemetryWarmDownsampleReportsSampled(t *testing.T) {
	dsn := os.Getenv("SYNAPSE_TEST_DB_DSN")
	if dsn == "" {
		t.Skip("set SYNAPSE_TEST_DB_DSN to run the postgres integration test")
	}
	ctx := context.Background()
	if err := MigrateLocked(ctx, dsn); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	pool, err := Connect(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)

	tenant := shared.ID("tel-warm-" + randHex(t))
	if _, err := pool.Exec(ctx, `INSERT INTO tenants(id,name) VALUES($1,$1)`, tenant.String()); err != nil {
		t.Fatalf("seed tenant: %v", err)
	}
	t.Cleanup(func() {
		bg := context.Background()
		_, _ = pool.Exec(bg, `DELETE FROM telemetry_events WHERE tenant_id = $1`, tenant.String())
		_, _ = pool.Exec(bg, `DELETE FROM telemetry_losses WHERE tenant_id = $1`, tenant.String())
		_, _ = pool.Exec(bg, `DELETE FROM tenants WHERE id = $1`, tenant.String())
	})

	now := time.Now().UTC().Truncate(time.Second)
	repo := NewTelemetryRepository(pool, time.Hour, 2*time.Hour)
	tctx := shared.WithTenant(ctx, tenant)
	ingest := func(host shared.ID, seq uint64, rate int, at time.Time, n int) {
		t.Helper()
		events := make([]detection.Event, n)
		for i := range events {
			events[i] = detection.Event{Class: detection.ClassProcess, At: at.Add(time.Duration(i) * time.Second), Host: host,
				Process: &detection.ProcessEvent{PID: 1, Comm: "p", Path: "/usr/bin/p"}}
		}
		if err := repo.Ingest(tctx, ports.TelemetryBatch{TenantID: tenant, HostID: host, AssetID: "asset-1", AgentID: "agent:1",
			Class: detection.ClassProcess, Sequence: seq, SampleRate: rate, Events: events}); err != nil {
			t.Fatalf("ingest %s seq %d: %v", host, seq, err)
		}
	}
	ingest("host-1", 1, 1, now.Add(-90*time.Minute), 4)  // warm window, full fidelity
	ingest("host-1", 2, 10, now.Add(-80*time.Minute), 2) // warm window, agent-sampled 1-in-10
	ingest("host-1", 3, 1, now.Add(-10*time.Minute), 2)  // hot window
	ingest("host-2", 1, 2147483647, now.Add(-90*time.Minute), 1)
	ingest("host-4", 1, 1073741823, now.Add(-90*time.Minute), 1) // doubles to 2147483646, as in memory
	narrowAt := now.Add(-100 * time.Minute)
	ingest("host-3", 1, 1, narrowAt, 2) // warm window: events at t and t+1s

	warm := ports.HuntQuery{HostID: "host-1", Class: detection.ClassProcess, Since: now.Add(-2 * time.Hour), Until: now.Add(-time.Hour)}
	hot := ports.HuntQuery{HostID: "host-1", Class: detection.ClassProcess, Since: now.Add(-time.Hour), Until: now}
	// Only the second event of the host-3 batch lies in this window; the sweep drops exactly that event.
	narrow := ports.HuntQuery{HostID: "host-3", Class: detection.ClassProcess, Since: narrowAt.Add(time.Second), Until: narrowAt.Add(2 * time.Second)}

	before, err := repo.Query(tctx, narrow)
	if err != nil {
		t.Fatalf("narrow query before sweep: %v", err)
	}
	if len(before.Events) != 1 || before.Sampled || !before.Complete {
		t.Fatalf("narrow window before sweep = %d events sampled=%v complete=%v, want 1 complete event", len(before.Events), before.Sampled, before.Complete)
	}

	rep, err := repo.RetentionSweep(tctx, now)
	if err != nil {
		t.Fatalf("sweep: %v", err)
	}
	if rep.WarmDownsampled != 4 || rep.Expired != 0 {
		t.Fatalf("sweep report = %+v, want 4 downsampled, 0 expired", rep)
	}

	check := func(label string) {
		t.Helper()
		res, err := repo.Query(tctx, warm)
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
		full, err := repo.Query(tctx, ports.HuntQuery{HostID: "host-1", Class: detection.ClassProcess, Since: now.Add(-2 * time.Hour), Until: now.Add(-85 * time.Minute)})
		if err != nil {
			t.Fatalf("%s: full-fidelity batch query: %v", label, err)
		}
		if len(full.Events) != 2 || !full.Sampled || full.Complete || full.MaxSampleRate != 2 {
			t.Errorf("%s: warm full-fidelity batch = %d events sampled=%v complete=%v rate=%d, want 2 events, sampled, incomplete, rate 2",
				label, len(full.Events), full.Sampled, full.Complete, full.MaxSampleRate)
		}
		h, err := repo.Query(tctx, hot)
		if err != nil {
			t.Fatalf("%s: hot query: %v", label, err)
		}
		if len(h.Events) != 2 || h.Sampled || !h.Complete || h.MaxSampleRate != 1 {
			t.Errorf("%s: hot window = %d events sampled=%v complete=%v rate=%d, want 2 events, complete, rate 1",
				label, len(h.Events), h.Sampled, h.Complete, h.MaxSampleRate)
		}
		capped, err := repo.Query(tctx, ports.HuntQuery{HostID: "host-2", Class: detection.ClassProcess})
		if err != nil {
			t.Fatalf("%s: capped query: %v", label, err)
		}
		if capped.MaxSampleRate != 2147483647 || !capped.Sampled {
			t.Errorf("%s: an extreme agent rate must stay capped at the INT max, got rate=%d sampled=%v", label, capped.MaxSampleRate, capped.Sampled)
		}
		boundary, err := repo.Query(tctx, ports.HuntQuery{HostID: "host-4", Class: detection.ClassProcess})
		if err != nil {
			t.Fatalf("%s: boundary query: %v", label, err)
		}
		if boundary.MaxSampleRate != 2147483646 {
			t.Errorf("%s: rate 1073741823 doubled to %d, want 2147483646 (the memory twin's value)", label, boundary.MaxSampleRate)
		}
		n, err := repo.Query(tctx, narrow)
		if err != nil {
			t.Fatalf("%s: narrow query: %v", label, err)
		}
		if len(n.Events) != 0 || !n.Sampled || n.Complete || n.MaxSampleRate != 2 {
			t.Errorf("%s: narrow thinned window = %d events sampled=%v complete=%v rate=%d, want 0 events, sampled, incomplete, rate 2",
				label, len(n.Events), n.Sampled, n.Complete, n.MaxSampleRate)
		}
		dropped := narrowAt.Add(time.Second)
		if len(n.Losses) != 1 || n.Losses[0].Disposition != telemetry.Sampled || n.Losses[0].Reason != telemetry.WarmDownsampleReason ||
			n.Losses[0].ObservedCount != 2 || n.Losses[0].KeptCount != 1 || n.Losses[0].DroppedCount != 1 ||
			!n.Losses[0].FromAt.Equal(dropped) || !n.Losses[0].ToAt.Equal(dropped) {
			t.Errorf("%s: narrow window losses = %+v, want one sampled loss for 1 of 2 events spanning %s", label, n.Losses, dropped)
		}
	}
	check("first sweep")

	rep, err = repo.RetentionSweep(tctx, now)
	if err != nil {
		t.Fatalf("rerun sweep: %v", err)
	}
	if rep.WarmDownsampled != 0 {
		t.Errorf("rerun downsampled %d rows, want 0", rep.WarmDownsampled)
	}
	check("rerun")
}

// TestTelemetryWarmDownsampleCountsEachEventOnce pins the Postgres tier to the memory twin: the Sampled
// loss of a batch counts every event once when the batch straddles hotCut over several sweeps, and a
// redelivered batch does not bring back an event the sweep already thinned.
func TestTelemetryWarmDownsampleCountsEachEventOnce(t *testing.T) {
	dsn := os.Getenv("SYNAPSE_TEST_DB_DSN")
	if dsn == "" {
		t.Skip("set SYNAPSE_TEST_DB_DSN to run the postgres integration test")
	}
	ctx := context.Background()
	if err := MigrateLocked(ctx, dsn); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	pool, err := Connect(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)

	tenant := shared.ID("tel-warm-counts-" + randHex(t))
	if _, err := pool.Exec(ctx, `INSERT INTO tenants(id,name) VALUES($1,$1)`, tenant.String()); err != nil {
		t.Fatalf("seed tenant: %v", err)
	}
	t.Cleanup(func() {
		bg := context.Background()
		_, _ = pool.Exec(bg, `DELETE FROM telemetry_events WHERE tenant_id = $1`, tenant.String())
		_, _ = pool.Exec(bg, `DELETE FROM telemetry_losses WHERE tenant_id = $1`, tenant.String())
		_, _ = pool.Exec(bg, `DELETE FROM tenants WHERE id = $1`, tenant.String())
	})

	now := time.Now().UTC().Truncate(time.Second)
	repo := NewTelemetryRepository(pool, time.Hour, 2*time.Hour)
	tctx := shared.WithTenant(ctx, tenant)
	batchAt := func(host shared.ID, at time.Time, n int) ports.TelemetryBatch {
		events := make([]detection.Event, n)
		for i := range events {
			events[i] = detection.Event{Class: detection.ClassProcess, At: at.Add(time.Duration(i) * time.Second), Host: host,
				Process: &detection.ProcessEvent{PID: 1, Comm: "p", Path: "/usr/bin/p"}}
		}
		return ports.TelemetryBatch{TenantID: tenant, HostID: host, AssetID: "asset-1", AgentID: "agent:1",
			Class: detection.ClassProcess, Sequence: 1, SampleRate: 1, Events: events}
	}
	ingest := func(b ports.TelemetryBatch) {
		t.Helper()
		if err := repo.Ingest(tctx, b); err != nil {
			t.Fatalf("ingest %s: %v", b.HostID, err)
		}
	}
	sweep := func(at time.Time) ports.SweepReport {
		t.Helper()
		rep, err := repo.RetentionSweep(tctx, at)
		if err != nil {
			t.Fatalf("sweep at %s: %v", at, err)
		}
		return rep
	}
	wantLoss := func(label string, host shared.ID, events, observed, kept, dropped int) {
		t.Helper()
		res, err := repo.Query(tctx, ports.HuntQuery{HostID: host, Class: detection.ClassProcess, Since: now.Add(-3 * time.Hour), Until: now})
		if err != nil {
			t.Fatalf("%s: query %s: %v", label, host, err)
		}
		if len(res.Events) != events {
			t.Errorf("%s: %d events stored, want %d", label, len(res.Events), events)
		}
		if observed == 0 {
			if len(res.Losses) != 0 {
				t.Errorf("%s: losses = %+v, want none", label, res.Losses)
			}
			return
		}
		if len(res.Losses) != 1 || res.Losses[0].Disposition != telemetry.Sampled ||
			res.Losses[0].ObservedCount != observed || res.Losses[0].KeptCount != kept || res.Losses[0].DroppedCount != dropped {
			t.Errorf("%s: losses = %+v, want one sampled loss %d/%d/%d", label, res.Losses, observed, kept, dropped)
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
}
