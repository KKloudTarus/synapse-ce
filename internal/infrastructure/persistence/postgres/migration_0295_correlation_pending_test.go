package postgres

import (
	"context"
	"database/sql"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/correlation"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/jackc/pgx/v5"
)

func TestCorrelationPendingMigrationBackfillsExistingDetections(t *testing.T) {
	pool, _ := ownershipMigrationDatabase(t, 294, 0, func(db *sql.DB) {
		for _, tenant := range []string{"pending-a", "pending-b"} {
			tx, err := db.Begin()
			if err != nil {
				t.Fatal(err)
			}
			statements := []struct {
				query string
				args  []any
			}{
				{`INSERT INTO tenants(id,name) VALUES($1,$1)`, []any{tenant}},
				{`SELECT set_config('app.current_tenant',$1,true)`, []any{tenant}},
				{`INSERT INTO engagements(id,tenant_id,name) VALUES($1,$2,$1)`, []any{tenant + "-eng", tenant}},
				{`INSERT INTO evidence(id,tenant_id,engagement_id,kind,sha256,previous_hash,storage_ref,content,created_by,hash_scheme)
                  VALUES($1,$2,$3,'detection','deadbeef','','','{}','agent:1',1)`, []any{tenant + "-evidence", tenant, tenant + "-eng"}},
				{`INSERT INTO detections(tenant_id,id,engagement_id,asset_id,agent_id,rule_id,rule_version,class,severity,host_id,observed_at,evidence_id,batch_seq,detection,recorded_at)
                  VALUES($1,'late',$2,'asset','agent','rule',1,'process','low','host',now(),$3,1,'{}',now()-interval '2 days')`, []any{tenant, tenant + "-eng", tenant + "-evidence"}},
			}
			for _, s := range statements {
				if _, err := tx.Exec(s.query, s.args...); err != nil {
					_ = tx.Rollback()
					t.Fatalf("seed %s: %v", tenant, err)
				}
			}
			if _, err := tx.Exec(`INSERT INTO detections(tenant_id,id,engagement_id,asset_id,agent_id,rule_id,rule_version,class,severity,host_id,observed_at,evidence_id,batch_seq,detection,recorded_at)
                SELECT tenant_id, 'item-' || lpad(n::text, 4, '0'), engagement_id, asset_id, agent_id, rule_id, rule_version, class, severity, host_id, observed_at, evidence_id, batch_seq, detection, recorded_at
                FROM detections CROSS JOIN generate_series(1,1001) n WHERE tenant_id=$1`, tenant); err != nil {
				_ = tx.Rollback()
				t.Fatalf("seed batch boundary: %v", err)
			}
			if err := tx.Commit(); err != nil {
				t.Fatal(err)
			}
		}
	})
	repo := NewCorrelationStateRepository(pool)
	for _, tenant := range []shared.ID{"pending-a", "pending-b"} {
		ctx := shared.WithTenant(context.Background(), tenant)
		if err := WithContextTenant(ctx, pool, func(tx pgx.Tx) error {
			var count int
			if err := tx.QueryRow(ctx, `SELECT count(*) FROM correlation_pending_detections`).Scan(&count); err != nil {
				return err
			}
			if count != 1002 {
				t.Errorf("tenant %s pending count = %d, want 1002", tenant, count)
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		got, err := repo.HasLateCorrelationDetection(ctx, shared.ID(tenant.String()+"-eng"), correlation.SourcePosition{RecordedAt: time.Now().UTC(), ID: "end"}, time.Now().UTC())
		if err != nil || !got {
			t.Fatalf("backfilled detection for %s = %v, %v", tenant, got, err)
		}
	}
}

func TestCorrelationPendingMigrationResumesCheckpoint(t *testing.T) {
	pool, _ := ownershipMigrationDatabase(t, 295, 0, func(db *sql.DB) {
		tx, err := db.Begin()
		if err != nil {
			t.Fatal(err)
		}
		queries := []string{
			`INSERT INTO tenants(id,name) VALUES('restart-tenant','restart')`,
			`SELECT set_config('app.current_tenant','restart-tenant',true)`,
			`INSERT INTO engagements(id,tenant_id,name) VALUES('restart-eng','restart-tenant','restart')`,
			`INSERT INTO evidence(id,tenant_id,engagement_id,kind,sha256,previous_hash,storage_ref,content,created_by,hash_scheme)
             VALUES('restart-evidence','restart-tenant','restart-eng','detection','deadbeef','','','{}','agent:1',1)`,
			`INSERT INTO detections(tenant_id,id,engagement_id,asset_id,agent_id,rule_id,rule_version,class,severity,host_id,observed_at,evidence_id,batch_seq,detection,recorded_at)
             SELECT 'restart-tenant', 'd'||n, 'restart-eng','asset','agent','rule',1,'process','low','host',now(),'restart-evidence',1,'{}',now()-interval '2 days' FROM generate_series(1,3) n`,
			`DELETE FROM correlation_pending_detections WHERE signal_id IN ('d2','d3')`,
			`CREATE TABLE correlation_pending_backfill_progress (singleton BOOLEAN PRIMARY KEY DEFAULT true CHECK (singleton), tenant_id TEXT NOT NULL, engagement_id TEXT NOT NULL DEFAULT '', signal_id TEXT NOT NULL DEFAULT '')`,
			`INSERT INTO correlation_pending_backfill_progress VALUES(true,'restart-tenant','restart-eng','d1')`,
		}
		for _, query := range queries {
			if _, err := tx.Exec(query); err != nil {
				_ = tx.Rollback()
				t.Fatalf("seed checkpoint: %v", err)
			}
		}
		if err := tx.Commit(); err != nil {
			t.Fatal(err)
		}
	})
	ctx := shared.WithTenant(context.Background(), "restart-tenant")
	if err := WithContextTenant(ctx, pool, func(tx pgx.Tx) error {
		var count int
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM correlation_pending_detections`).Scan(&count); err != nil {
			return err
		}
		if count != 3 {
			t.Errorf("resumed pending count = %d, want 3", count)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func TestCorrelationPendingMigrationResumesAfterDeadline(t *testing.T) {
	isolated := newIsolatedMigrationDB(t, 295, 295)
	tx, err := isolated.db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	queries := []string{
		`INSERT INTO tenants(id,name) VALUES('deadline-tenant','deadline')`,
		`SELECT set_config('app.current_tenant','deadline-tenant',true)`,
		`INSERT INTO engagements(id,tenant_id,name) VALUES('deadline-eng','deadline-tenant','deadline')`,
		`INSERT INTO evidence(id,tenant_id,engagement_id,kind,sha256,previous_hash,storage_ref,content,created_by,hash_scheme)
          VALUES('deadline-evidence','deadline-tenant','deadline-eng','detection','deadbeef','','','{}','agent:1',1)`,
		`INSERT INTO detections(tenant_id,id,engagement_id,asset_id,agent_id,rule_id,rule_version,class,severity,host_id,observed_at,evidence_id,batch_seq,detection,recorded_at)
          SELECT 'deadline-tenant', 'd'||lpad(n::text,4,'0'), 'deadline-eng','asset','agent','rule',1,'process','low','host',now(),'deadline-evidence',1,'{}',now()-interval '2 days' FROM generate_series(1,1001) n`,
		`DELETE FROM correlation_pending_detections WHERE tenant_id='deadline-tenant'`,
		`CREATE FUNCTION test_stall_second_batch() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN IF NEW.signal_id='d1001' THEN PERFORM pg_sleep(60); END IF; RETURN NEW; END $$`,
		`CREATE TRIGGER test_stall_second_batch BEFORE INSERT ON correlation_pending_detections FOR EACH ROW EXECUTE FUNCTION test_stall_second_batch()`,
	}
	for _, query := range queries {
		if _, err := tx.Exec(query); err != nil {
			_ = tx.Rollback()
			t.Fatalf("seed timeout test: %v", err)
		}
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := MigrateLocked(ctx, isolated.dsn); err == nil || ctx.Err() != context.DeadlineExceeded {
		t.Fatalf("stalled migration = %v, context = %v; want deadline", err, ctx.Err())
	}
	var tenant, engagement, signal string
	if err := isolated.db.QueryRow(`SELECT tenant_id,engagement_id,signal_id FROM correlation_pending_backfill_progress WHERE singleton`).Scan(&tenant, &engagement, &signal); err != nil {
		t.Fatalf("read committed checkpoint: %v", err)
	}
	if tenant != "deadline-tenant" || engagement != "deadline-eng" || signal != "d1000" {
		t.Fatalf("checkpoint = %s/%s/%s, want deadline-tenant/deadline-eng/d1000", tenant, engagement, signal)
	}
	if _, err := isolated.db.Exec(`DROP TRIGGER test_stall_second_batch ON correlation_pending_detections`); err != nil {
		t.Fatal(err)
	}
	if err := MigrateLocked(context.Background(), isolated.dsn); err != nil {
		t.Fatalf("resume migration: %v", err)
	}
	tx, err = isolated.db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`SELECT set_config('app.current_tenant','deadline-tenant',true)`); err != nil {
		t.Fatal(err)
	}
	var count int
	if err := tx.QueryRow(`SELECT count(*) FROM correlation_pending_detections WHERE tenant_id='deadline-tenant'`).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 1001 {
		t.Fatalf("pending after retry = %d, want 1001", count)
	}
}
