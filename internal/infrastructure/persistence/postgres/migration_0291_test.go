package postgres

import (
	"context"
	"database/sql"
	"testing"

	"github.com/pressly/goose/v3"
)

func TestMigration0291RecordsObservedCountWithoutInventingLegacyOutcomes(t *testing.T) {
	isolated := newIsolatedMigrationDB(t, 291, 288)
	db := isolated.db
	const tenant, engagement = "recon-observed-tenant", "recon-observed-engagement"
	if _, err := db.Exec(`INSERT INTO tenants(id,name) VALUES ($1,$1)`, tenant); err != nil {
		t.Fatal(err)
	}
	withMigrationTenant(t, db, tenant, func(tx *sql.Tx) {
		if _, err := tx.Exec(`INSERT INTO engagements(id,tenant_id,name) VALUES ($1,$2,$1)`, engagement, tenant); err != nil {
			t.Fatal(err)
		}
	})
	// A run stored before the column existed: succeeded with zero in-scope results.
	if _, err := db.Exec(`INSERT INTO recon_runs(id,engagement_id,tool,target,status,result_count,started_at,finished_at)
		VALUES ('legacy-empty',$1,'subfinder','example.com','succeeded',0,now(),now())`, engagement); err != nil {
		t.Fatal(err)
	}

	migrateUp := func() {
		t.Helper()
		if err := Migrate(context.Background(), isolated.dsn); err != nil {
			t.Fatal(err)
		}
	}
	migrateUp()
	// 0291 depends on 0289 and 0290, which are numbered below it and unreleased. Starting from 0288,
	// one upgrade must apply all three in order; a database already at 0291 would refuse the
	// lower-numbered files later.
	requireAppliedVersions := func(want ...int64) {
		t.Helper()
		for _, version := range want {
			var applied bool
			if err := db.QueryRow(`SELECT EXISTS (SELECT 1 FROM goose_db_version WHERE version_id=$1 AND is_applied)`, version).Scan(&applied); err != nil || !applied {
				t.Fatalf("migration %d applied=%t, err=%v; the combined upgrade from 0288 must apply 0289, 0290 and 0291", version, applied, err)
			}
		}
	}
	requireAppliedVersions(289, 290, 291)

	// Later migrations force row-level security on recon_runs, so every read and write below runs
	// with the run's tenant bound, as the runtime does.
	var legacy sql.NullInt64
	withMigrationTenant(t, db, tenant, func(tx *sql.Tx) {
		if err := tx.QueryRow(`SELECT observed_count FROM recon_runs WHERE id='legacy-empty'`).Scan(&legacy); err != nil || legacy.Valid {
			t.Fatalf("legacy run observed_count=%v, err=%v; want NULL (outcome not recorded)", legacy, err)
		}
	})

	insert := `INSERT INTO recon_runs(id,engagement_id,tool,target,status,result_count,observed_count,started_at,finished_at)
		VALUES ($1,$2,'subfinder','example.com',$3,$4,$5,now(),now())`
	accepted := []struct {
		id, status       string
		inScope, observe any
	}{
		{"nothing-reported", "succeeded", 0, 0},
		{"all-out-of-scope", "succeeded", 0, 4},
		{"some-in-scope", "succeeded", 2, 5},
		{"failed-unrecorded", "failed", 0, nil},
	}
	withMigrationTenant(t, db, tenant, func(tx *sql.Tx) {
		for _, c := range accepted {
			if _, err := tx.Exec(insert, c.id, engagement, c.status, c.inScope, c.observe); err != nil {
				t.Fatalf("insert %s: %v", c.id, err)
			}
		}
	})
	tx, err := db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback() }()
	// Bind the tenant so each rejection below comes from the observed_count rule, not from the
	// row-level security check on an unbound insert.
	if _, err := tx.Exec(`SELECT set_config('app.current_tenant',$1,true)`, tenant); err != nil {
		t.Fatal(err)
	}
	// Control: a valid write in the same bound transaction is accepted, so the rejections below
	// are not explained by the tenant binding.
	if _, err := tx.Exec(insert, "control-accepted", engagement, "succeeded", 1, 1); err != nil {
		t.Fatalf("valid write in the bound transaction: %v", err)
	}
	requireMigrationWriteRejected(t, tx, insert, "observed-below-in-scope", engagement, "succeeded", 3, 2)
	requireMigrationWriteRejected(t, tx, insert, "observed-on-failed", engagement, "failed", 0, 0)
	requireMigrationWriteRejected(t, tx, insert, "observed-on-running", engagement, "running", 0, 1)
	requireMigrationWriteRejected(t, tx, insert, "negative-observed", engagement, "succeeded", 0, -1)
	if err := tx.Rollback(); err != nil {
		t.Fatal(err)
	}

	if err := goose.DownTo(db, ".", 288); err != nil {
		t.Fatal(err)
	}
	var gone bool
	if err := db.QueryRow(`SELECT NOT EXISTS (SELECT 1 FROM information_schema.columns
		WHERE table_name='recon_runs' AND column_name='observed_count')`).Scan(&gone); err != nil || !gone {
		t.Fatalf("observed_count removed=%t, err=%v", gone, err)
	}
	migrateUp()
	requireAppliedVersions(289, 290, 291)
}
