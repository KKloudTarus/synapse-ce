package postgres

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/KKloudTarus/synapse-ce/internal/domain/detection"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/domain/telemetryschema"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/fleet/telemetry"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

func newTelemetryRetentionFixture(t *testing.T) (*rls817Fixture, context.Context) {
	t.Helper()
	f := newRLS817Fixture(t)
	ctx, cancel := context.WithTimeout(shared.WithTenant(t.Context(), rls817TenantA), 30*time.Second)
	t.Cleanup(cancel)
	t.Cleanup(func() {
		tenants := []string{rls817TenantA.String(), rls817TenantB.String()}
		for _, table := range []string{"telemetry_batch_events", "telemetry_events", "telemetry_losses", "telemetry_expired_survivors"} {
			if _, err := f.owner.Exec(context.Background(), "DELETE FROM "+table+" WHERE tenant_id = ANY($1)", tenants); err != nil {
				t.Errorf("remove %s fixture: %v", table, err)
			}
		}
	})
	return f, ctx
}

func waitForTelemetryBlock[T any](t *testing.T, ctx context.Context, f *rls817Fixture, blocker int, done <-chan T) int {
	t.Helper()
	tick := time.NewTicker(10 * time.Millisecond)
	defer tick.Stop()
	for {
		var pid int
		if err := f.owner.QueryRow(ctx, `SELECT COALESCE((SELECT pid FROM pg_stat_activity
			WHERE datname=current_database() AND $1 = ANY(pg_blocking_pids(pid)) LIMIT 1), 0)`, blocker).Scan(&pid); err != nil {
			t.Fatal(err)
		}
		if pid != 0 {
			return pid
		}
		select {
		case res := <-done:
			t.Fatalf("operation finished without waiting for backend %d: %+v", blocker, res)
		case <-ctx.Done():
			t.Fatalf("waiting for a lock held by backend %d: %v", blocker, ctx.Err())
		case <-tick.C:
		}
	}
}

func TestTelemetryTruncatedRetryPreservesExpiredOwner(t *testing.T) {
	f, ctx := newTelemetryRetentionFixture(t)
	repo := NewTelemetryRepository(f.runtime, time.Hour, 2*time.Hour)
	audit := NewAuditLog(f.runtime)
	at := time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC)
	svc, err := telemetry.NewService(repo, audit, aupTestClock{now: at}, 2)
	if err != nil {
		t.Fatal(err)
	}
	full := ports.TelemetryBatch{
		TenantID: rls817TenantA, AgentID: "agent", AssetID: "asset-a", HostID: "host-1",
		Class: detection.ClassProcess, SchemaVersion: telemetryschema.Current, Sequence: 1, SampleRate: 1,
		Events: []detection.Event{telEvent("old", at.Add(-2*time.Hour)), telEvent("kept", at), telEvent("tail", at.Add(time.Second))},
	}
	first := full
	first.Events = full.Events[:1]
	for _, seq := range []uint64{1, 2} {
		first.Sequence = seq
		if _, err := svc.Ingest(ctx, first); err != nil {
			t.Fatal(err)
		}
	}
	if rep, err := repo.RetentionSweep(ctx, at); err != nil || rep.Expired != 2 {
		t.Fatalf("expire prefix: %+v, %v", rep, err)
	}

	// Suppressing the expired rows must not make an ordered replay look like a gap.
	for _, seq := range []uint64{1, 2, 1, 2} {
		first.Sequence = seq
		if report, err := svc.Ingest(ctx, first); err != nil || report.Gap != nil {
			t.Errorf("replay sequence %d: gap=%+v, err=%v", seq, report.Gap, err)
		}
	}

	wrong := full
	wrong.AssetID = "asset-b"
	ordinary := wrong
	ordinary.Events = full.Events[:2]
	gap := ordinary
	gap.Sequence = 2
	for _, retry := range []ports.TelemetryBatch{ordinary, gap, wrong} {
		if report, err := svc.Ingest(ctx, retry); !errors.Is(err, shared.ErrConflict) || report.Accepted != 0 {
			t.Errorf("other asset sequence %d: %+v, %v, want conflict with no acceptance", retry.Sequence, report, err)
		}
	}
	if got, err := svc.Hunt(ctx, ports.HuntQuery{}); err != nil || len(got.Events) != 0 || len(got.Losses) != 0 {
		t.Errorf("rejected prefix left events=%d losses=%+v err=%v", len(got.Events), got.Losses, err)
	}
	if entries, err := audit.List(ctx, 2); err != nil || len(entries) != 0 {
		t.Errorf("audit after rejection: %+v, %v", entries, err)
	}
	if _, err := svc.Ingest(ctx, full); err != nil {
		t.Fatalf("original asset retry: %v", err)
	}
	got, err := svc.Hunt(ctx, ports.HuntQuery{AssetID: full.AssetID})
	if err != nil || len(got.Events) != 1 || !got.Events[0].At.Equal(at) || len(got.Losses) != 1 ||
		got.Losses[0].KeptCount != 2 || got.Losses[0].DroppedCount != 1 {
		t.Fatalf("original asset retry: %+v, %v", got, err)
	}
	if entries, err := audit.List(ctx, 2); err != nil || len(entries) != 1 || entries[0].Action != "telemetry.overflow" {
		t.Fatalf("audit after retry: %+v, %v", entries, err)
	}
	// A standalone truncation record is not proof that a prefix was admitted.
	standalone := got.Losses[0]
	standalone.Sequence = 3
	if err := repo.RecordLoss(ctx, standalone); err != nil {
		t.Fatal(err)
	}
	next := full
	next.Sequence = 4
	next.Events = full.Events[1:2]
	if report, err := svc.Ingest(ctx, next); err != nil || report.Gap == nil || report.Gap.LastSeen != 2 || report.Gap.Missing != 1 {
		t.Fatalf("missing sequence 3: gap=%+v, err=%v", report.Gap, err)
	}
}

func TestTelemetryTruncationRollsBackOnAuditFailure(t *testing.T) {
	f, ctx := newTelemetryRetentionFixture(t)
	repo := NewTelemetryRepository(f.runtime, time.Hour, 2*time.Hour)
	audit := NewAuditLog(f.runtime)
	at := time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC)
	svc, err := telemetry.NewService(repo, redriveAuditFailure{next: audit}, aupTestClock{now: at}, 1)
	if err != nil {
		t.Fatal(err)
	}
	full := ports.TelemetryBatch{
		TenantID: rls817TenantA, AgentID: "agent", AssetID: "asset-a", HostID: "host-1",
		Class: detection.ClassProcess, SchemaVersion: telemetryschema.Current, Sequence: 1, SampleRate: 1,
		Events: []detection.Event{telEvent("kept", at), telEvent("tail", at.Add(time.Second))},
	}
	// Even a caller that handles saturation and commits its own work must not commit the failed ingest.
	err = NewTenantTransactionRunner(f.runtime).Run(ctx, full.TenantID, func(txCtx context.Context) error {
		gap := full
		gap.Sequence = 2
		gap.Events = full.Events[:1]
		for _, batch := range []ports.TelemetryBatch{full, gap} {
			if report, err := svc.Ingest(txCtx, batch); !errors.Is(err, shared.ErrSaturated) || report.Accepted != 0 {
				return fmt.Errorf("audit failure for sequence %d = %+v, %v, want saturation with no acceptance", batch.Sequence, report, err)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if got, err := svc.Hunt(ctx, ports.HuntQuery{}); err != nil || len(got.Events) != 0 || len(got.Losses) != 0 {
		t.Errorf("failed audit left events=%d losses=%+v err=%v", len(got.Events), got.Losses, err)
	}
	if entries, err := audit.List(ctx, 2); err != nil || len(entries) != 0 {
		t.Errorf("failed audit left audit entries: %+v, %v", entries, err)
	}
}

func TestTelemetryRetentionBoundaries(t *testing.T) {
	f, ctx := newTelemetryRetentionFixture(t)
	checkTelemetryIndexes(t, ctx, f)
	now := time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC)
	warm, hot := now.Add(-2*time.Hour), now.Add(-time.Hour)
	const tick = time.Microsecond
	tenants := []string{rls817TenantA.String(), rls817TenantB.String()}

	type identity struct {
		tenant, host, class string
		seq, idx            int
	}
	before, after := map[identity]string{}, map[identity]string{}
	// Expected tiers are labeled independently of the repository predicates. Empty means removed.
	for _, row := range []struct {
		host      string
		at        time.Time
		tier      string
		even, odd string
	}{
		{"before-warm", warm.Add(-tick), "hot", "", ""},
		{"at-warm", warm, "hot", "", ""},
		{"at-warm-already-warm", warm, "warm", "", ""},
		{"after-warm", warm.Add(tick), "hot", "warm", ""},
		{"before-hot", hot.Add(-tick), "hot", "warm", ""},
		{"at-hot", hot, "hot", "warm", ""},
		{"at-hot-already-warm", hot, "warm", "warm", "warm"},
		{"after-hot", hot.Add(tick), "hot", "hot", "hot"},
	} {
		for _, tenant := range tenants {
			for idx, want := range []string{row.even, row.odd} {
				id := identity{tenant, row.host, "process", 1, idx}
				_, err := f.owner.Exec(ctx, `INSERT INTO telemetry_events
					(tenant_id, host_id, asset_id, agent_id, class, seq, idx, event, observed_at, tier)
					VALUES ($1,$2,'asset','agent','process',1,$3,'{}',$4,$5)`, tenant, row.host, idx, row.at, row.tier)
				if err != nil {
					t.Fatal(err)
				}
				before[id] = row.tier
				if tenant != rls817TenantA.String() {
					want = row.tier
				}
				if want != "" {
					after[id] = want
				}
			}
		}
	}
	_, err := f.owner.Exec(ctx, `INSERT INTO telemetry_batch_events
		(tenant_id,agent_id,stream_id,asset_id,epoch,sequence,event_id,class,digest,schema_version,payload,observed_at)
		VALUES ($1,'agent','stream','asset',1,1,'raw','process',repeat('a',64),1,'raw',$2)`, tenants[0], warm.Add(-tick))
	if err != nil {
		t.Fatal(err)
	}
	raw := func() string {
		t.Helper()
		var body string
		if err := f.owner.QueryRow(ctx, `SELECT jsonb_agg(to_jsonb(r))::text FROM telemetry_batch_events r
			WHERE tenant_id = ANY($1)`, tenants).Scan(&body); err != nil {
			t.Fatal(err)
		}
		return body
	}
	original := raw()
	checkRows := func(want map[identity]string) {
		t.Helper()
		rows, err := f.owner.Query(ctx, `SELECT tenant_id, host_id, class, seq, idx, tier
			FROM telemetry_events WHERE tenant_id = ANY($1)`, tenants)
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		got := map[identity]string{}
		for rows.Next() {
			var id identity
			var tier string
			if err := rows.Scan(&id.tenant, &id.host, &id.class, &id.seq, &id.idx, &tier); err != nil {
				t.Fatal(err)
			}
			if _, exists := got[id]; exists {
				t.Fatalf("duplicate event %+v", id)
			}
			got[id] = tier
		}
		if err := rows.Err(); err != nil {
			t.Fatal(err)
		}
		if !maps.Equal(got, want) || raw() != original {
			t.Fatalf("committed tiers or transport control changed: got %v, want %v", got, want)
		}
	}

	checkRows(before)
	audit := NewAuditLog(f.runtime)
	svc, err := telemetry.NewService(NewTelemetryRepository(f.runtime, time.Hour, 2*time.Hour), audit, aupTestClock{now: now}, 8)
	if err != nil {
		t.Fatal(err)
	}
	// Hold an expiring row until the sweep owns the tenant lock and the fresh delivery waits behind it.
	lock, err := f.owner.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = lock.Rollback(context.Background()) }()
	var pid int
	if err := lock.QueryRow(ctx, `SELECT pg_backend_pid() FROM telemetry_events
		WHERE tenant_id=$1 AND host_id='at-warm' AND idx=0 FOR UPDATE`, tenants[0]).Scan(&pid); err != nil {
		t.Fatal(err)
	}
	type result struct {
		report ports.SweepReport
		err    error
	}
	done := make(chan result, 1)
	go func() {
		report, err := svc.Sweep(ctx)
		done <- result{report, err}
	}()
	sweepPID := waitForTelemetryBlock(t, ctx, f, pid, done)

	batch := ports.TelemetryBatch{
		TenantID: rls817TenantA, AgentID: "agent", AssetID: "asset", HostID: "fresh",
		Class: detection.ClassProcess, SchemaVersion: telemetryschema.Current, Sequence: 1, SampleRate: 1,
		Events: []detection.Event{{At: now, Host: "fresh", Class: detection.ClassProcess}, {At: now.Add(tick), Host: "fresh", Class: detection.ClassProcess}},
	}
	ingested := make(chan error, 1)
	go func() {
		for range 2 {
			report, err := svc.Ingest(ctx, batch)
			if err != nil || report.Accepted != len(batch.Events) || report.Dropped != 0 {
				ingested <- fmt.Errorf("fresh batch: %+v, %v", report, err)
				return
			}
		}
		ingested <- nil
	}()
	waitForTelemetryBlock(t, ctx, f, sweepPID, ingested)
	checkRows(before)
	if err := lock.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	if err := <-ingested; err != nil {
		t.Fatal(err)
	}
	for idx := range batch.Events {
		after[identity{tenants[0], "fresh", "process", 1, idx}] = "hot"
	}

	for i, want := range []ports.SweepReport{{At: now, Expired: 6, WarmDownsampled: 3}, {At: now}} {
		var res result
		if i == 0 {
			res = <-done
		} else {
			res.report, res.err = svc.Sweep(ctx)
		}
		if res.err != nil || res.report != want {
			t.Fatalf("sweep %d got %+v, %v, want %+v", i, res.report, res.err, want)
		}
		checkRows(after)
		entries, err := audit.List(ctx, 3)
		if err != nil || len(entries) != i+1 {
			t.Fatalf("sweep %d: got %d audit entries, %v", i, len(entries), err)
		}
		e := entries[0]
		if e.Action != "telemetry.retention_sweep" || e.Actor != "system:telemetry-retention" || !e.At.Equal(now) ||
			e.Metadata["expired"] != fmt.Sprint(want.Expired) || e.Metadata["warm_downsampled"] != fmt.Sprint(want.WarmDownsampled) {
			t.Fatalf("sweep %d audit mismatch: %+v", i, e)
		}
		t.Logf("sweep=%d expired=%d downsampled=%d retained=%d other=16 fresh=2 raw=1 audit=matched", i+1, want.Expired, want.WarmDownsampled, len(after)-16)
	}
}

// Start expiry after the event rows have been read and before the completeness queries.
type telemetryHuntBarrier func(int)

func (b telemetryHuntBarrier) TraceQueryStart(ctx context.Context, conn *pgx.Conn, data pgx.TraceQueryStartData) context.Context {
	if strings.Contains(data.SQL, "max(sample_rate)") {
		b(int(conn.PgConn().PID()))
	}
	return ctx
}

func (telemetryHuntBarrier) TraceQueryEnd(context.Context, *pgx.Conn, pgx.TraceQueryEndData) {}

func TestTelemetryRetentionHuntDuringExpiry(t *testing.T) {
	f, ctx := newTelemetryRetentionFixture(t)
	repo := NewTelemetryRepository(f.runtime, time.Hour, 2*time.Hour)
	at := time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC)
	batch := ports.TelemetryBatch{
		TenantID: rls817TenantA, AgentID: "agent", AssetID: "asset", HostID: "sampled",
		Class: detection.ClassProcess, Sequence: 1, SampleRate: 1,
		Events: []detection.Event{{At: at, Host: "sampled", Class: detection.ClassProcess},
			{At: at.Add(time.Second), Host: "sampled", Class: detection.ClassProcess}},
	}
	if err := repo.Ingest(ctx, batch); err != nil {
		t.Fatal(err)
	}
	if rep, err := repo.RetentionSweep(ctx, at.Add(time.Hour+time.Second)); err != nil || rep.WarmDownsampled != 1 || rep.Expired != 0 {
		t.Fatalf("initial sweep: %+v, %v", rep, err)
	}

	// Exclude the dropped neighbour so only the survivor can reveal the sampling rate.
	q := ports.HuntQuery{HostID: batch.HostID, Since: at, Until: at}
	expired := make(chan error, 1)
	started := false
	cfg := f.runtime.Config()
	cfg.ConnConfig.Tracer = telemetryHuntBarrier(func(pid int) {
		if started {
			return
		}
		started = true
		go func() {
			rep, err := repo.RetentionSweep(ctx, at.Add(2*time.Hour))
			if err == nil && rep.Expired != 1 {
				err = fmt.Errorf("expected one expired survivor, got %+v", rep)
			}
			expired <- err
		}()
		waitForTelemetryBlock(t, ctx, f, pid, expired)
	})
	reader, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	got, err := NewTelemetryRepository(reader, time.Hour, 2*time.Hour).Query(ctx, q)
	if err != nil || !started {
		t.Fatalf("hunt did not reach the sample-rate read: %v", err)
	}
	if err := <-expired; err != nil {
		t.Fatal(err)
	}
	if len(got.Events) != 1 || !got.Events[0].At.Equal(at) || !got.Sampled || got.Complete || got.MaxSampleRate != 2 || len(got.Losses) != 0 {
		t.Fatalf("hunt mixed a surviving event with post-expiry completeness: %+v", got)
	}
	if after, err := repo.Query(ctx, q); err != nil || len(after.Events) != 0 {
		t.Fatalf("survivor after expiry: %+v, %v", after, err)
	}
}

func TestTelemetryRetentionRejectsRepeatableReadWrites(t *testing.T) {
	f, ctx := newTelemetryRetentionFixture(t)
	repo := NewTelemetryRepository(f.runtime, time.Hour, 2*time.Hour)
	tx, err := f.runtime.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(context.Background()) }()
	if _, err := tx.Exec(ctx, `SELECT set_config('app.current_tenant',$1,true)`, rls817TenantA.String()); err != nil {
		t.Fatal(err)
	}
	ctx = bindTenantTransaction(ctx, rls817TenantA, tx)
	at := time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC)
	batch := ports.TelemetryBatch{
		TenantID: rls817TenantA, AgentID: "agent", AssetID: "asset", HostID: "repeatable",
		Class: detection.ClassProcess, Sequence: 1, SampleRate: 1,
		Events: []detection.Event{{At: at, Host: "repeatable", Class: detection.ClassProcess}},
	}
	if err := repo.Ingest(ctx, batch); err == nil || !strings.Contains(strings.ToLower(err.Error()), "read committed") {
		t.Errorf("ingest must refuse a stale snapshot, got %v", err)
	}
	if _, err := repo.RetentionSweep(ctx, at); err == nil || !strings.Contains(strings.ToLower(err.Error()), "read committed") {
		t.Errorf("sweep must refuse a stale snapshot, got %v", err)
	}
	if got, err := repo.Query(ctx, ports.HuntQuery{HostID: batch.HostID}); err != nil || len(got.Events) != 0 {
		t.Fatalf("read after refused writes: %+v, %v", got, err)
	}
}

func checkTelemetryIndexes(t *testing.T, ctx context.Context, f *rls817Fixture) {
	t.Helper()
	for _, index := range []struct{ table, name, method, columns string }{
		{"telemetry_events", "telemetry_events_pkey", "btree", "tenant_id, host_id, class, seq, idx"},
		{"telemetry_events", "idx_telemetry_observed", "brin", "observed_at"},
		{"telemetry_events", "idx_telemetry_asset", "btree", "tenant_id, asset_id, observed_at"},
		{"telemetry_batch_events", "telemetry_batch_events_pkey", "btree", "tenant_id, agent_id, stream_id, epoch, sequence, event_id"},
		{"telemetry_batch_events", "idx_telemetry_batch_events_stream", "btree", "tenant_id, agent_id, stream_id, epoch, sequence"},
	} {
		var kind, method, cols string
		var primary bool
		err := f.owner.QueryRow(ctx, `SELECT t.relkind::text, a.amname, i.indisprimary,
			(SELECT string_agg(pg_get_indexdef(i.indexrelid, n, true), ', ' ORDER BY n)
			 FROM generate_series(1,i.indnkeyatts) n)
			FROM pg_index i JOIN pg_class t ON t.oid=i.indrelid
			JOIN pg_class x ON x.oid=i.indexrelid JOIN pg_am a ON a.oid=x.relam
			WHERE t.oid=$1::regclass AND x.relname=$2 AND i.indisvalid`, index.table, index.name).Scan(&kind, &method, &primary, &cols)
		if err != nil || kind != "r" || method != index.method || cols != index.columns || primary != (index.name == index.table+"_pkey") {
			t.Fatalf("%s: kind=%s method=%s primary=%t columns=%s error=%v", index.name, kind, method, primary, cols, err)
		}
		t.Logf("%s kind=%s %s %s (%s)", index.table, kind, index.name, method, cols)
	}
}
