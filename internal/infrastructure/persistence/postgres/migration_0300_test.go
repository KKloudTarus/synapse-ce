package postgres

import (
	"context"
	"database/sql"
	"testing"

	"github.com/pressly/goose/v3"

	"github.com/KKloudTarus/synapse-ce/internal/domain/sbom"
)

// Rows from before the migration, and rows that an older binary still writes after it, name no image.
func TestMigration0300KeepsImportedFindingsWithoutAnImage(t *testing.T) {
	ctx := context.Background()
	isolated := newIsolatedMigrationDB(t, 300, 299)
	const insert = `INSERT INTO imported_findings(id,tenant_id,engagement_id,severity,title,message,tool_name,tool_version,rule_id,source_digest,ingested_by,ingested_at)
		VALUES ($1,'default','eng','high','t','m','semgrep','1',$1,'digest','human:alice',now())`
	add := func(id string) {
		withMigrationTenant(t, isolated.db, "default", func(tx *sql.Tx) {
			if _, err := tx.Exec(insert, id); err != nil {
				t.Fatalf("insert %q without the new columns: %v", id, err)
			}
		})
	}
	add("before")
	if err := Migrate(ctx, isolated.dsn); err != nil {
		t.Fatal(err)
	}
	add("after")
	pool, err := Connect(ctx, isolated.dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	list, err := NewImportedFindingRepository(pool).ListByEngagement(ctx, "default", "eng")
	if err != nil || len(list) != 2 || list[0].Image != (sbom.DeclaredImage{}) || list[1].Image != (sbom.DeclaredImage{}) {
		t.Fatalf("list = %+v, %v; want two findings without an image", list, err)
	}

	if err := goose.DownTo(isolated.db, ".", 299); err != nil {
		t.Fatalf("roll back 0300: %v", err)
	}
	var rows, columns int
	withMigrationTenant(t, isolated.db, "default", func(tx *sql.Tx) {
		if err := tx.QueryRow(`SELECT (SELECT count(*) FROM imported_findings),
			(SELECT count(*) FROM information_schema.columns WHERE table_name='imported_findings' AND column_name LIKE 'image%')`).Scan(&rows, &columns); err != nil || rows != 2 || columns != 0 {
			t.Fatalf("after the rollback: %d rows, %d image columns, %v; want 2 and 0", rows, columns, err)
		}
	})
}
