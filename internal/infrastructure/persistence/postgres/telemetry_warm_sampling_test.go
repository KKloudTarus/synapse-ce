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
// loss of a batch counts every event once when the batch straddles hotCut over several sweeps, a
// redelivered batch does not bring back an event the sweep already thinned, and a longer accepted prefix
// of a batch stores the indexes the store never held.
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

// TestTelemetryWarmDownsampleSerializesConcurrentWriters runs the two interleavings that overcounted with
// two READ COMMITTED connections. In each, sweep A runs inside an open transaction, the second writer starts
// on another connection, PostgreSQL reports it waiting on A through pg_blocking_pids, and only then does A
// commit. Overlapping survivor-only sweeps must account for the promotion once, and a redelivery that races
// the first deletion must not bring the deleted event back. Both end with the serial result: one survivor
// and a Sampled loss of 2/1/1.
func TestTelemetryWarmDownsampleSerializesConcurrentWriters(t *testing.T) {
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
	// The observer reads pg_blocking_pids on its own pool, so two writers holding every connection of the
	// writers' pool cannot make it wait before sweep A is released.
	observer, err := Connect(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(observer.Close)

	tenant := shared.ID("tel-warm-race-" + randHex(t))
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
	runner := NewTenantTransactionRunner(pool)
	tctx := shared.WithTenant(ctx, tenant)
	cut := now.Add(-time.Hour) // hotCut of a sweep at now
	// batch builds a two-event batch: index 0 observed at first, index 1 at second.
	batch := func(host shared.ID, first, second time.Time) ports.TelemetryBatch {
		event := func(at time.Time, pid int) detection.Event {
			return detection.Event{Class: detection.ClassProcess, At: at, Host: host,
				Process: &detection.ProcessEvent{PID: pid, Comm: "p", Path: "/usr/bin/p"}}
		}
		return ports.TelemetryBatch{TenantID: tenant, HostID: host, AssetID: "asset-1", AgentID: "agent:1",
			Class: detection.ClassProcess, Sequence: 1, SampleRate: 1, Events: []detection.Event{event(first, 1), event(second, 2)}}
	}
	ingest := func(b ports.TelemetryBatch) {
		t.Helper()
		if err := repo.Ingest(tctx, b); err != nil {
			t.Fatalf("ingest %s: %v", b.HostID, err)
		}
	}
	sweep := func(at time.Time) {
		t.Helper()
		if _, err := repo.RetentionSweep(tctx, at); err != nil {
			t.Fatalf("sweep at %s: %v", at, err)
		}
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
		if len(res.Losses) != 1 || res.Losses[0].Disposition != telemetry.Sampled ||
			res.Losses[0].ObservedCount != observed || res.Losses[0].KeptCount != kept || res.Losses[0].DroppedCount != dropped {
			t.Errorf("%s: losses = %+v, want one sampled loss %d/%d/%d", label, res.Losses, observed, kept, dropped)
		}
	}
	// overlap runs sweep A at "at" in an open tenant transaction, starts second on another connection, waits
	// until PostgreSQL reports second blocked by A's backend, then commits A and waits for second.
	overlap := func(label string, at time.Time, second func() error) {
		t.Helper()
		started := make(chan int, 1) // A's backend pid once its sweep ran, or 0 on failure
		release := make(chan struct{})
		aDone := make(chan error, 1)
		go func() {
			aDone <- runner.Run(ctx, tenant, func(txCtx context.Context) error {
				bound, _ := txCtx.Value(tenantTransactionKey{}).(tenantTransaction)
				var pid int
				if err := bound.tx.QueryRow(txCtx, `SELECT pg_backend_pid()`).Scan(&pid); err != nil {
					started <- 0
					return err
				}
				if _, err := repo.RetentionSweep(txCtx, at); err != nil {
					started <- 0
					return err
				}
				started <- pid
				<-release
				return nil
			})
		}()
		pid := <-started
		if pid == 0 {
			t.Fatalf("%s: sweep A: %v", label, <-aDone)
		}
		bDone := make(chan error, 1)
		go func() { bDone <- second() }()
		deadline := time.Now().Add(10 * time.Second)
		for waiting := 0; waiting == 0; {
			select {
			case err := <-bDone:
				close(release)
				<-aDone
				t.Fatalf("%s: the second writer finished before sweep A committed (err %v)", label, err)
			default:
			}
			// Each read has its own timeout, so a stalled observer fails the test instead of hanging while
			// sweep A still holds its transaction open.
			qctx, cancel := context.WithTimeout(ctx, 2*time.Second)
			err := observer.QueryRow(qctx, `SELECT count(*) FROM pg_stat_activity WHERE $1::int = ANY(pg_blocking_pids(pid))`, pid).Scan(&waiting)
			cancel()
			if err != nil {
				close(release)
				<-aDone
				t.Fatalf("%s: read blocking pids: %v", label, err)
			}
			if waiting == 0 && time.Now().After(deadline) {
				close(release)
				<-aDone
				t.Fatalf("%s: the second writer never waited on sweep A", label)
			}
			if waiting == 0 {
				time.Sleep(10 * time.Millisecond)
			}
		}
		close(release)
		if err := <-aDone; err != nil {
			t.Fatalf("%s: sweep A: %v", label, err)
		}
		if err := <-bDone; err != nil {
			t.Fatalf("%s: second writer: %v", label, err)
		}
	}

	// Overlapping survivor-only sweeps: odd index 1 sits on the first cutoff and even index 0 one second
	// later. The first sweep drops index 1, and the next sweep, which only promotes index 0, runs in A and B.
	ingest(batch("host-overlap", cut.Add(time.Second), cut))
	sweep(now)
	wantLoss("index 1 dropped", "host-overlap", 1, 1, 0, 1)
	overlap("overlapping sweeps", now.Add(time.Second), func() error {
		_, err := repo.RetentionSweep(tctx, now.Add(time.Second))
		return err
	})
	wantLoss("overlapping sweeps", "host-overlap", 1, 2, 1, 1)

	// Redelivery during the first deletion: index 0 turns warm first, then A drops index 1 at the next
	// cutoff while B redelivers the batch. Another sweep afterwards must find nothing to drop.
	raceAt := cut.Add(10 * time.Second)
	race := batch("host-redelivery", raceAt, raceAt.Add(time.Second))
	ingest(race)
	sweep(now.Add(10 * time.Second))
	overlap("redelivery during deletion", now.Add(11*time.Second), func() error {
		return repo.Ingest(tctx, race)
	})
	wantLoss("redelivery during deletion", "host-redelivery", 1, 2, 1, 1)
	sweep(now.Add(12 * time.Second))
	wantLoss("sweep after the raced redelivery", "host-redelivery", 1, 2, 1, 1)
	wantLoss("overlapping sweeps after later sweeps", "host-overlap", 1, 2, 1, 1)
}

// TestTelemetryWarmDownsampleTotalsIgnoreSweepCadence pins the Postgres tier to the memory twin: with 1h hot
// and 2h warm retention, a two-event batch at t and t+1s ends with the same Sampled loss whether the sweeps
// run at t+1h and t+2h, or also at t+1h+1s. Event 0 turns warm at t+1h and expires at t+2h; in the first
// schedule event 1 is dropped in that same sweep, so the batch's first loss must still count event 0 as kept.
// The prefix cases admit only event 0 first and the full batch right before a later sweep: the survivor may
// expire with no row of its batch left, and the first loss must still count it. The replay cases admit the
// full batch first and deliver it again right before a later sweep: a survivor that expired while a row of
// its batch remained must not be stored again. Each schedule runs in its own tenant, because a sweep covers
// every batch of its tenant.
func TestTelemetryWarmDownsampleTotalsIgnoreSweepCadence(t *testing.T) {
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

	t0 := time.Now().UTC().Truncate(time.Second).Add(-150 * time.Minute)
	repo := NewTelemetryRepository(pool, time.Hour, 2*time.Hour)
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
			tenant := shared.ID("tel-warm-cadence-" + randHex(t))
			if _, err := pool.Exec(ctx, `INSERT INTO tenants(id,name) VALUES($1,$1)`, tenant.String()); err != nil {
				t.Fatalf("seed tenant: %v", err)
			}
			t.Cleanup(func() {
				bg := context.Background()
				_, _ = pool.Exec(bg, `DELETE FROM telemetry_events WHERE tenant_id = $1`, tenant.String())
				_, _ = pool.Exec(bg, `DELETE FROM telemetry_losses WHERE tenant_id = $1`, tenant.String())
				_, _ = pool.Exec(bg, `DELETE FROM telemetry_expired_survivors WHERE tenant_id = $1`, tenant.String())
				_, _ = pool.Exec(bg, `DELETE FROM tenants WHERE id = $1`, tenant.String())
			})
			tctx := shared.WithTenant(ctx, tenant)
			host := shared.ID("host-cadence")
			event := func(at time.Time, pid int) detection.Event {
				return detection.Event{Class: detection.ClassProcess, At: at, Host: host,
					Process: &detection.ProcessEvent{PID: pid, Comm: "p", Path: "/usr/bin/p"}}
			}
			batch := ports.TelemetryBatch{TenantID: tenant, HostID: host, AssetID: "asset-1", AgentID: "agent:1",
				Class: detection.ClassProcess, Sequence: 1, SampleRate: 1,
				Events: []detection.Event{event(t0, 1), event(dropped, 2)}}
			first := batch
			if tc.fullBefore > 0 && !tc.replay {
				first.Events = batch.Events[:1]
			}
			if err := repo.Ingest(tctx, first); err != nil {
				t.Fatalf("ingest: %v", err)
			}
			for _, d := range tc.sweeps {
				if tc.fullBefore > 0 && d == tc.fullBefore {
					if err := repo.Ingest(tctx, batch); err != nil {
						t.Fatalf("ingest the full batch: %v", err)
					}
					stored, err := repo.Query(tctx, ports.HuntQuery{HostID: host, Class: detection.ClassProcess,
						Since: t0.Add(-time.Hour), Until: t0.Add(3 * time.Hour)})
					if err != nil {
						t.Fatalf("query after the full batch: %v", err)
					}
					if len(stored.Events) != tc.wantStored {
						t.Errorf("%d events stored after the full batch, want %d", len(stored.Events), tc.wantStored)
					}
				}
				if _, err := repo.RetentionSweep(tctx, t0.Add(d)); err != nil {
					t.Fatalf("sweep at t+%s: %v", d, err)
				}
			}
			res, err := repo.Query(tctx, ports.HuntQuery{HostID: host, Class: detection.ClassProcess,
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
