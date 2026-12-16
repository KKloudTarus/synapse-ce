package postgres

import (
	"context"
	"fmt"
	"maps"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/detection"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/domain/telemetryschema"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/fleet/telemetry"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

func TestTelemetryRetentionBoundaries(t *testing.T) {
	f := newRLS817Fixture(t)
	ctx, cancel := context.WithTimeout(shared.WithTenant(t.Context(), rls817TenantA), 30*time.Second)
	defer cancel()
	checkTelemetryIndexes(t, ctx, f)

	now := time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC)
	warm, hot := now.Add(-2*time.Hour), now.Add(-time.Hour)
	const tick = time.Microsecond
	tenants := []string{rls817TenantA.String(), rls817TenantB.String()}
	t.Cleanup(func() {
		for _, table := range []string{"telemetry_batch_events", "telemetry_events"} {
			if _, err := f.owner.Exec(context.Background(), "DELETE FROM "+table+" WHERE tenant_id = ANY($1)", tenants); err != nil {
				t.Errorf("remove %s fixture: %v", table, err)
			}
		}
	})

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
	// Hold an expiring row so the writer must commit during the actual sweep transaction.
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
	for {
		var blocked bool
		if err := f.owner.QueryRow(ctx, `SELECT EXISTS (SELECT FROM pg_stat_activity
			WHERE datname=current_database() AND $1 = ANY(pg_blocking_pids(pid)))`, pid).Scan(&blocked); err != nil {
			t.Fatal(err)
		}
		if blocked {
			break
		}
		select {
		case res := <-done:
			t.Fatalf("sweep never waited for the expiry row: %+v", res)
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		case <-time.After(10 * time.Millisecond):
		}
	}

	batch := ports.TelemetryBatch{
		TenantID: rls817TenantA, AgentID: "agent", AssetID: "asset", HostID: "fresh",
		Class: detection.ClassProcess, SchemaVersion: telemetryschema.Current, Sequence: 1, SampleRate: 1,
		Events: []detection.Event{{At: now, Host: "fresh", Class: detection.ClassProcess}, {At: now.Add(tick), Host: "fresh", Class: detection.ClassProcess}},
	}
	for range 2 {
		report, err := svc.Ingest(ctx, batch)
		if err != nil || report.Accepted != len(batch.Events) || report.Dropped != 0 {
			t.Fatalf("fresh batch: %+v, %v", report, err)
		}
	}
	for idx := range batch.Events {
		id := identity{tenants[0], "fresh", "process", 1, idx}
		before[id], after[id] = "hot", "hot"
	}
	checkRows(before)
	if err := lock.Rollback(ctx); err != nil {
		t.Fatal(err)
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
