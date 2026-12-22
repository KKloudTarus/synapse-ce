package postgres

import (
	"context"
	"testing"

	"github.com/pressly/goose/v3"
)

// TestMigration0294KeepsWithheldAdvisoryRecords: 0294 adds the global withheld-record tables without row
// level security (advisories are reference data), deleting a record cascades to its package keys, and
// rolling the migration back drops both tables.
func TestMigration0294KeepsWithheldAdvisoryRecords(t *testing.T) {
	isolated := newIsolatedMigrationDB(t, 294, 293)
	db := isolated.db
	if err := Migrate(context.Background(), isolated.dsn); err != nil {
		t.Fatal(err)
	}
	for _, table := range []string{"advisory_withheld_records", "advisory_withheld_packages"} {
		var rls bool
		if err := db.QueryRow(`SELECT relrowsecurity FROM pg_class WHERE oid=$1::regclass`, table).Scan(&rls); err != nil {
			t.Fatalf("%s: %v", table, err)
		}
		if rls {
			t.Fatalf("%s enables row level security; withheld records are global reference data", table)
		}
	}
	if _, err := db.Exec(`INSERT INTO advisory_withheld_records(source_id, record_id, reason, identities, data)
		VALUES ('cli-osv-bulk','GHSA-AAAA-AAAA-AAAA','multiple_cve_identities','{CVE-2099-0001,CVE-2099-0002}','{}')`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO advisory_withheld_packages(source_id, record_id, ecosystem, package)
		VALUES ('cli-osv-bulk','GHSA-AAAA-AAAA-AAAA','npm','path-to-regexp')`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO advisory_withheld_packages(source_id, record_id, ecosystem, package)
		VALUES ('cli-osv-bulk','GHSA-MISSING','npm','left-pad')`); err == nil {
		t.Fatal("a package key without its withheld record was accepted")
	}
	if _, err := db.Exec(`DELETE FROM advisory_withheld_records WHERE record_id='GHSA-AAAA-AAAA-AAAA'`); err != nil {
		t.Fatal(err)
	}
	var keys int
	if err := db.QueryRow(`SELECT count(*) FROM advisory_withheld_packages`).Scan(&keys); err != nil || keys != 0 {
		t.Fatalf("package keys after deleting the record = %d, err=%v; want 0", keys, err)
	}

	if err := goose.DownTo(db, ".", 293); err != nil {
		t.Fatalf("roll back 0294: %v", err)
	}
	for _, table := range []string{"advisory_withheld_records", "advisory_withheld_packages"} {
		var exists bool
		if err := db.QueryRow(`SELECT to_regclass($1) IS NOT NULL`, table).Scan(&exists); err != nil || exists {
			t.Fatalf("%s exists=%t after rollback, err=%v", table, exists, err)
		}
	}
}
