package postgres

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/detection"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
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
		_, _ = pool.Exec(bg, `DELETE FROM tenants WHERE id = $1`, tenant.String())
	})

	now := time.Now().UTC().Truncate(time.Second)
	repo := NewTelemetryRepository(pool, time.Hour, 2*time.Hour)
	tctx := shared.WithTenant(ctx, tenant)
	warmAt := now.Add(-90 * time.Minute)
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
		if err := repo.Ingest(tctx, ports.TelemetryBatch{TenantID: tenant, HostID: "host-1", AssetID: "asset-1", AgentID: "agent:1",
			Class: c, Sequence: uint64(seq + 1), SampleRate: 1, Events: events}); err != nil {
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
}
