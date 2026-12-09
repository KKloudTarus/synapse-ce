package postgres

import (
	"context"
	"database/sql"
	"testing"

	"github.com/pressly/goose/v3"
)

func TestMigration0287RebuildsLegalHoldHistoryIndexAndPreservesActiveUniqueness(t *testing.T) {
	isolated := newIsolatedMigrationDB(t, 287, 286)
	db := isolated.db
	const tenant, engagement = "hold-history-tenant", "hold-history-engagement"
	if _, err := db.Exec(`INSERT INTO tenants(id,name) VALUES ($1,$1)`, tenant); err != nil {
		t.Fatal(err)
	}
	withMigrationTenant(t, db, tenant, func(tx *sql.Tx) {
		if _, err := tx.Exec(`INSERT INTO engagements(id,tenant_id,name) VALUES ($1,$2,$1)`, engagement, tenant); err != nil {
			t.Fatal(err)
		}
		if _, err := tx.Exec(`INSERT INTO legal_holds(tenant_id,engagement_id,reason,placed_by,placed_at,released_at)
			VALUES ($1,$2,'history','operator',now(),now()), ($1,$2,'active','operator',now(),NULL)`, tenant, engagement); err != nil {
			t.Fatal(err)
		}
	})

	// A failed concurrent unique build leaves an invalid index of the same name.
	const historyIndex = "legal_holds_engagement_history_idx"
	if _, err := db.Exec(`CREATE UNIQUE INDEX CONCURRENTLY ` + historyIndex + ` ON legal_holds (tenant_id)`); err == nil {
		t.Fatal("unique build accepted duplicate tenant IDs")
	}
	var valid bool
	if err := db.QueryRow(`SELECT indisvalid FROM pg_index WHERE indexrelid = to_regclass($1)`, historyIndex).Scan(&valid); err != nil || valid {
		t.Fatalf("failed build left valid=%t, err=%v", valid, err)
	}

	migrateUp := func() {
		t.Helper()
		if err := Migrate(context.Background(), isolated.dsn); err != nil {
			t.Fatal(err)
		}
		var coversHistory bool
		if err := db.QueryRow(`SELECT indisvalid AND NOT indisunique AND indpred IS NULL AND indnatts=2
			AND indrelid='legal_holds'::regclass AND pg_get_indexdef(indexrelid,1,true)='tenant_id'
			AND pg_get_indexdef(indexrelid,2,true)='engagement_id'
			FROM pg_index WHERE indexrelid=to_regclass($1)`, historyIndex).Scan(&coversHistory); err != nil || !coversHistory {
			t.Fatalf("history index covers all holds by tenant and engagement=%t, err=%v", coversHistory, err)
		}
	}
	migrateUp()
	if err := goose.DownTo(db, ".", 286); err != nil {
		t.Fatal(err)
	}
	var gone bool
	if err := db.QueryRow(`SELECT to_regclass($1) IS NULL`, historyIndex).Scan(&gone); err != nil || !gone {
		t.Fatalf("history index removed=%t, err=%v", gone, err)
	}
	withMigrationTenant(t, db, tenant, func(tx *sql.Tx) {
		requireMigrationWriteRejected(t, tx, `INSERT INTO legal_holds(tenant_id,engagement_id,reason,placed_by,placed_at)
			VALUES ($1,$2,'another active hold','operator',now())`, tenant, engagement)
	})
	migrateUp()
}
