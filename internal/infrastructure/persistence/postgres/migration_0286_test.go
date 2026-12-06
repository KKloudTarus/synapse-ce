package postgres

import (
	"database/sql"
	"errors"
	"testing"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/pressly/goose/v3"
)

// migration0286Keys are the tenant keys 0286 adds, with the delete action each must carry.
var migration0286Keys = map[string]string{
	"fk_detection_provenance_current_engagement_tenant":     "r", // RESTRICT, as the 0117 key
	"fk_detection_provenance_transitions_engagement_tenant": "r",
	"fk_detections_engagement_tenant":                       "c", // CASCADE, as the 0074 key
}

// TestMigration0286KeysDetectionRowsToTheirTenantsEngagement (#1825): before 0286 a detection row of
// tenant A could name tenant B's engagement, because the engagement key ignored the tenant and PostgreSQL
// checks it outside RLS. After 0286 the database refuses that row in all three tables, still accepts a
// row naming the tenant's own engagement, and keeps a foreign row written earlier (the keys are NOT
// VALID). A run that stopped part way completes on the next run. The down step removes exactly the three
// keys.
func TestMigration0286KeysDetectionRowsToTheirTenantsEngagement(t *testing.T) {
	isolated := newIsolatedMigrationDB(t, 286, 285)
	db := isolated.db
	const tenantA, tenantB, engA, engB = "m286-tenant-a", "m286-tenant-b", "m286-eng-a", "m286-eng-b"
	if _, err := db.Exec(`INSERT INTO tenants(id,name) VALUES ($1,$1),($2,$2)`, tenantA, tenantB); err != nil {
		t.Fatalf("seed tenants: %v", err)
	}
	for tenant, engagement := range map[string]string{tenantA: engA, tenantB: engB} {
		withMigrationTenant(t, db, tenant, func(tx *sql.Tx) {
			if _, err := tx.Exec(`INSERT INTO engagements(id,tenant_id,name) VALUES ($1,$2,$1)`, engagement, tenant); err != nil {
				t.Fatalf("seed engagement: %v", err)
			}
		})
	}
	withMigrationTenant(t, db, tenantA, func(tx *sql.Tx) {
		if _, err := tx.Exec(`INSERT INTO evidence(id,tenant_id,engagement_id,kind,sha256,previous_hash,storage_ref,content,created_by,hash_scheme)
			VALUES ('m286-ev',$1,$2,'detection','deadbeef','','','{}','agent:1',1)`, tenantA, engA); err != nil {
			t.Fatalf("seed evidence: %v", err)
		}
	})

	const (
		insertCurrent = `INSERT INTO detection_provenance_current(tenant_id,engagement_id,detection_id,status,pending_input,updated_at)
			VALUES ($1,$2,$3,'pending','\x00',now())`
		insertTransition = `INSERT INTO detection_provenance_transitions(tenant_id,engagement_id,detection_id,sequence,kind,status,entry_hash,occurred_at)
			VALUES ($1,$2,$3,1,'received','pending','h-' || $3,now())`
		insertDetection = `INSERT INTO detections(tenant_id,id,engagement_id,asset_id,agent_id,rule_id,rule_version,class,severity,host_id,observed_at,evidence_id,batch_seq,detection)
			VALUES ($1,$3,$2,'asset-1','agent:1','det.process_enumeration',1,'process','low','host-1',now(),'m286-ev',1,'{}')`
	)
	inserts := map[string]string{
		"fk_detection_provenance_current_engagement_tenant":     insertCurrent,
		"fk_detection_provenance_transitions_engagement_tenant": insertTransition,
		"fk_detections_engagement_tenant":                       insertDetection,
	}

	// Before 0286 the defect: tenant A writes rows that name tenant B's engagement.
	withMigrationTenant(t, db, tenantA, func(tx *sql.Tx) {
		for _, insert := range inserts {
			if _, err := tx.Exec(insert, tenantA, engB, "m286-before"); err != nil {
				t.Fatalf("before 0286 a foreign engagement row was refused: %v", err)
			}
		}
	})

	// A run that stopped after its first step (a lock wait over lock_timeout) left one key behind. The file
	// runs again from the start and must skip it.
	if _, err := db.Exec(`ALTER TABLE detection_provenance_current ADD CONSTRAINT fk_detection_provenance_current_engagement_tenant
		FOREIGN KEY (tenant_id, engagement_id) REFERENCES engagements(tenant_id, id) ON DELETE RESTRICT NOT VALID`); err != nil {
		t.Fatalf("leave a partial run behind: %v", err)
	}
	if err := goose.UpTo(db, ".", 286); err != nil {
		t.Fatalf("migrate up to 0286: %v", err)
	}
	requireMigration0286Keys(t, db, true)

	for constraint, insert := range inserts {
		t.Run(constraint, func(t *testing.T) {
			tx, err := db.Begin()
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = tx.Rollback() }()
			if _, err := tx.Exec(`SELECT set_config('app.current_tenant',$1,true)`, tenantA); err != nil {
				t.Fatal(err)
			}
			if _, err := tx.Exec(`SAVEPOINT foreign_row`); err != nil {
				t.Fatal(err)
			}
			_, err = tx.Exec(insert, tenantA, engB, "m286-after")
			var pgErr *pgconn.PgError
			if !errors.As(err, &pgErr) || pgErr.Code != sqlStateForeignKeyViolation || pgErr.ConstraintName != constraint {
				t.Fatalf("foreign engagement row: %v, want 23503 on %s", err, constraint)
			}
			if _, err := tx.Exec(`ROLLBACK TO SAVEPOINT foreign_row`); err != nil {
				t.Fatal(err)
			}
			if _, err := tx.Exec(insert, tenantA, engA, "m286-own"); err != nil {
				t.Fatalf("own engagement row refused: %v", err)
			}
		})
	}

	var kept int
	withMigrationTenant(t, db, tenantA, func(tx *sql.Tx) {
		if err := tx.QueryRow(`SELECT (SELECT count(*) FROM detection_provenance_current WHERE detection_id='m286-before')
			+ (SELECT count(*) FROM detection_provenance_transitions WHERE detection_id='m286-before')
			+ (SELECT count(*) FROM detections WHERE id='m286-before')`).Scan(&kept); err != nil {
			t.Fatal(err)
		}
	})
	if kept != 3 {
		t.Fatalf("rows written before 0286 = %d, want the 3 kept: the keys must not read existing rows", kept)
	}

	if err := goose.DownTo(db, ".", 285); err != nil {
		t.Fatalf("migrate down to 0285: %v", err)
	}
	requireMigration0286Keys(t, db, false)
	if err := goose.UpTo(db, ".", 286); err != nil {
		t.Fatalf("migrate up to 0286 again: %v", err)
	}
	requireMigration0286Keys(t, db, true)
}

func requireMigration0286Keys(t *testing.T, db *sql.DB, present bool) {
	t.Helper()
	for name, onDelete := range migration0286Keys {
		var validated bool
		var action string
		err := db.QueryRow(`SELECT convalidated, confdeltype::text FROM pg_constraint WHERE conname=$1 AND contype='f'`, name).Scan(&validated, &action)
		switch {
		case !present && errors.Is(err, sql.ErrNoRows):
		case !present:
			t.Fatalf("%s after the down step: err=%v", name, err)
		case err != nil:
			t.Fatalf("%s: %v", name, err)
		case validated || action != onDelete:
			t.Fatalf("%s validated=%t on delete=%s, want NOT VALID and %s", name, validated, action, onDelete)
		}
	}
}
