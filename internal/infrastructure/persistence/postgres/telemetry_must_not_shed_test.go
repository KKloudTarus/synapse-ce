package postgres

import (
	"context"
	"errors"
	"os"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/detection"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/domain/telemetry"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

// TestTelemetryWarmDownsampleKeepsMustNotShedClasses pins the Postgres tier: the warm down-sample
// never drops a class telemetry.MustNotShed protects, those rows keep their rate, sheddable classes in the
// same window are down-sampled and reported sampled, and protected rows still expire at the warm cutoff.
func TestTelemetryWarmDownsampleKeepsMustNotShedClasses(t *testing.T) {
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

	tenant := shared.ID("tel-mns-" + randHex(t))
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

	now := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	repo := NewTelemetryRepository(pool, time.Hour, 2*time.Hour)
	tctx := shared.WithTenant(ctx, tenant)
	warmAt := now.Add(-90 * time.Minute)
	var protected []ports.TelemetryBatch
	for seq, c := range []detection.Class{detection.ClassPrivilege, detection.ClassFile, detection.ClassProcess} {
		events := make([]detection.Event, 4)
		for i := range events {
			e := detection.Event{Class: c, At: warmAt.Add(time.Duration(i) * time.Second), Host: "host-1"}
			switch c {
			case detection.ClassPrivilege:
				e.Privilege = &detection.PrivilegeEvent{PID: 1, Comm: "su", FromUID: 1000, ToUID: 0, Kind: "setuid"}
			case detection.ClassFile:
				e.File = &detection.FileEvent{Path: "/etc/shadow", Op: "read", PID: 1, Comm: "cat"}
			default:
				e.Process = &detection.ProcessEvent{PID: 1, Comm: "p", Path: "/usr/bin/p"}
			}
			events[i] = e
		}
		batch := ports.TelemetryBatch{TenantID: tenant, HostID: "host-1", AssetID: "asset-1", AgentID: "agent:1",
			Class: c, Sequence: uint64(seq + 1), SampleRate: 1, Events: events}
		if c != detection.ClassProcess {
			protected = append(protected, batch)
		}
		if err := repo.Ingest(tctx, batch); err != nil {
			t.Fatalf("ingest %s: %v", c, err)
		}
	}

	for round := 1; round <= 2; round++ {
		rep, err := repo.RetentionSweep(tctx, now)
		if err != nil {
			t.Fatalf("sweep %d: %v", round, err)
		}
		wantDropped := int64(2)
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
			res, err := repo.Query(tctx, ports.HuntQuery{HostID: "host-1", Class: tc.class, Since: now.Add(-2 * time.Hour), Until: now.Add(-time.Hour)})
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
	}

	var tiers int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM telemetry_events WHERE tenant_id = $1 AND tier = 'warm'`, tenant.String()).Scan(&tiers); err != nil {
		t.Fatalf("count warm rows: %v", err)
	}
	if tiers != 10 {
		t.Errorf("warm rows = %d, want 10 (8 protected + 2 process survivors)", tiers)
	}

	rep, err := repo.RetentionSweep(tctx, now.Add(time.Hour))
	if err != nil {
		t.Fatalf("expiry sweep: %v", err)
	}
	if rep.Expired != 10 {
		t.Errorf("expiry sweep expired %d rows, want all 10 survivors", rep.Expired)
	}

	// Replay the expired batch, then extend it with a new index. Only the new event can return.
	for _, batch := range protected {
		wrong := batch
		wrong.AssetID = "asset-2"
		if err := repo.Ingest(tctx, wrong); !errors.Is(err, shared.ErrConflict) {
			t.Fatalf("replay %s with a different asset: got %v, want conflict", batch.Class, err)
		}
		for want := 0; want <= 1; want++ {
			if want == 1 {
				next := batch.Events[0]
				next.At = now.Add(time.Hour)
				batch.Events = append(batch.Events, next)
			}
			if err := repo.Ingest(tctx, batch); err != nil {
				t.Fatalf("replay %s: %v", batch.Class, err)
			}
			res, err := repo.Query(tctx, ports.HuntQuery{HostID: batch.HostID, Class: batch.Class})
			if err != nil {
				t.Fatalf("query replayed %s: %v", batch.Class, err)
			}
			if len(res.Events) != want || (want == 1 && !res.Events[0].At.Equal(now.Add(time.Hour))) || !res.Complete || res.MaxSampleRate != 1 {
				t.Errorf("replay %s: got %d events, complete=%v rate=%d, want %d new events at full fidelity", batch.Class, len(res.Events), res.Complete, res.MaxSampleRate, want)
			}
		}
	}
	var carried int
	if err := pool.QueryRow(ctx, `SELECT COALESCE(sum(carried_kept), 0) FROM telemetry_expired_survivors WHERE tenant_id = $1`, tenant.String()).Scan(&carried); err != nil {
		t.Fatal(err)
	}
	if carried != 0 {
		t.Errorf("protected batches carry %d survivors, want 0", carried)
	}
}

func TestTelemetryWarmDownsampleExtendsProtectedBatchAfterUpgrade(t *testing.T) {
	t.Run("warm", func(t *testing.T) { testProtectedBatchAfterUpgrade(t, 90*time.Minute, 3) })
	t.Run("direct expiry", func(t *testing.T) { testProtectedBatchAfterUpgrade(t, 3*time.Hour, 0) })
}

func testProtectedBatchAfterUpgrade(t *testing.T, age time.Duration, wantEvents int) {
	t.Helper()
	ctx, pool := setupTestDB(t)
	tenant := shared.ID("telemetry-upgrade")
	if _, err := pool.Exec(ctx, `INSERT INTO tenants(id,name) VALUES($1,$1)`, tenant.String()); err != nil {
		t.Fatal(err)
	}
	ctx = shared.WithTenant(ctx, tenant)
	repo := NewTelemetryRepository(pool, time.Hour, 2*time.Hour)
	now := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	batch := ports.TelemetryBatch{TenantID: tenant, HostID: "host-1", AssetID: "asset-1", AgentID: "agent:1",
		Class: detection.ClassPrivilege, Sequence: 1, SampleRate: 1}
	for i := range 4 {
		batch.Events = append(batch.Events, detection.Event{Class: batch.Class, Host: batch.HostID,
			At: now.Add(-age + time.Duration(i)*time.Second), Privilege: &detection.PrivilegeEvent{PID: 1, Kind: "setuid"}})
	}

	// Before the exemption, the sweep kept index 0 at rate 2 and recorded index 1 as dropped.
	prefix := batch
	prefix.Events = batch.Events[:1]
	if err := repo.Ingest(ctx, prefix); err != nil {
		t.Fatal(err)
	}
	dropped := batch.Events[1].At
	if _, err := pool.Exec(ctx, `WITH prior AS (
		UPDATE telemetry_events SET tier = 'warm', sample_rate = 2 WHERE tenant_id = $1
		RETURNING tenant_id, host_id, asset_id, class, seq
	)
	INSERT INTO telemetry_losses (tenant_id, host_id, asset_id, class, seq, disposition,
		observed_count, kept_count, dropped_count, reason, from_at, to_at, dropped_idx)
	SELECT tenant_id, host_id, asset_id, class, seq, 'sampled', 2, 1, 1, $2, $3, $3, ARRAY[1] FROM prior`,
		tenant.String(), telemetry.WarmDownsampleReason, dropped); err != nil {
		t.Fatal(err)
	}

	for round := 1; round <= 2; round++ {
		if err := repo.Ingest(ctx, batch); err != nil {
			t.Fatal(err)
		}
		if _, err := repo.RetentionSweep(ctx, now); err != nil {
			t.Fatal(err)
		}
		res, err := repo.Query(ctx, ports.HuntQuery{HostID: batch.HostID, Class: batch.Class})
		if err != nil {
			t.Fatal(err)
		}
		if len(res.Events) != wantEvents || len(res.Losses) != 1 || !res.Sampled || res.Complete || res.MaxSampleRate != 2 {
			t.Fatalf("round %d: got %d events, %d losses, sampled=%v complete=%v rate=%d", round, len(res.Events), len(res.Losses), res.Sampled, res.Complete, res.MaxSampleRate)
		}
		loss := res.Losses[0]
		if loss.ObservedCount != 4 || loss.KeptCount != 3 || loss.DroppedCount != 1 || !loss.FromAt.Equal(dropped) || !loss.ToAt.Equal(dropped) {
			t.Errorf("round %d: loss = %+v, want 4/3/1 with the original drop at %s", round, loss, dropped)
		}
	}

	// Once the expiry record is pruned, the original sampled loss still guards the entire prefix.
	for _, offset := range []time.Duration{2 * time.Hour, 4 * time.Hour} {
		if _, err := repo.RetentionSweep(ctx, now.Add(offset)); err != nil {
			t.Fatal(err)
		}
	}
	if err := repo.Ingest(ctx, batch); err != nil {
		t.Fatal(err)
	}
	got, err := repo.Query(ctx, ports.HuntQuery{HostID: batch.HostID, Class: batch.Class})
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
			f, ctx := newTelemetryRetentionFixture(t)
			tenant := rls817TenantA
			store := NewTelemetryRepository(f.runtime, time.Hour, 2*time.Hour)
			batch := ports.TelemetryBatch{TenantID: tenant, HostID: "host", AgentID: "agent", AssetID: "asset",
				Class: detection.ClassPrivilege, Sequence: 1, SampleRate: 1}
			for _, age := range []time.Duration{-2 * time.Hour, -30 * time.Minute, 2 * time.Hour} {
				batch.Events = append(batch.Events, detection.Event{Host: batch.HostID, Class: batch.Class,
					At: at.Add(age), Privilege: &detection.PrivilegeEvent{PID: 1, Kind: "setuid"}})
			}

			// The old sweep put the count for index 0 on index 1 if present, otherwise on the expiry record.
			if _, err := f.owner.Exec(ctx, `INSERT INTO telemetry_expired_survivors
				(tenant_id, host_id, asset_id, class, seq, carried_kept, expired_idx, recorded_at)
				VALUES ($1, 'host', 'asset', 'privilege', 1, $2, ARRAY[0], $3)`, tenant.String(), tc.onRecord, at); err != nil {
				t.Fatal(err)
			}
			prefix := batch
			prefix.Events = batch.Events[:2]
			if err := store.Ingest(ctx, prefix); err != nil {
				t.Fatal(err)
			}
			if _, err := f.owner.Exec(ctx, `UPDATE telemetry_events SET carried_kept=$2
				WHERE tenant_id=$1 AND host_id='host' AND idx=1`, tenant.String(), tc.onRow); err != nil {
				t.Fatal(err)
			}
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
