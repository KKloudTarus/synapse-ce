package postgres

import (
	"context"
	"database/sql"
	"strconv"
	"testing"

	"github.com/pressly/goose/v3"
)

// TestMigration0292AdmitsSampledTelemetryLosses: before 0292 telemetry_losses refuses a 'sampled'
// disposition; after it the retention sweep's Sampled loss is accepted while an unknown disposition is
// still refused, dropped_idx exists with an empty default for rows that do not name it, telemetry_events
// gains carried_kept, and telemetry_expired_survivors exists with RLS forced. Rolling 0292 back with
// Sampled rows in two tenants, run as the RLS-subject migration owner with no tenant set, deletes every
// tenant's Sampled rows, keeps the other losses, restores the narrower constraint, drops dropped_idx,
// carried_kept and telemetry_expired_survivors, and leaves RLS forced on telemetry_losses.
func TestMigration0292AdmitsSampledTelemetryLosses(t *testing.T) {
	isolated := newIsolatedMigrationDB(t, 292, 291)
	db := isolated.db
	const tenant, otherTenant = "sampled-loss-tenant", "sampled-loss-other-tenant"
	for _, id := range []string{tenant, otherTenant} {
		if _, err := db.Exec(`INSERT INTO tenants(id,name) VALUES ($1,$1)`, id); err != nil {
			t.Fatal(err)
		}
	}
	insertLossIn := func(owner string, seq int, disposition string) string {
		return `INSERT INTO telemetry_losses (tenant_id,host_id,asset_id,class,seq,disposition,
			observed_count,kept_count,dropped_count,reason,from_at,to_at)
			VALUES ('` + owner + `','host-1','asset-1','process',` + strconv.Itoa(seq) + `,'` + disposition + `',2,1,1,'retention warm down-sample keeps one event in two',now(),now())`
	}
	insertLoss := func(seq int, disposition string) string { return insertLossIn(tenant, seq, disposition) }

	withMigrationTenant(t, db, tenant, func(tx *sql.Tx) {
		requireMigrationWriteRejected(t, tx, insertLoss(1, "sampled"))
	})

	hasColumn := func(table, column string) bool {
		t.Helper()
		var n int
		if err := db.QueryRow(`SELECT count(*) FROM information_schema.columns
			WHERE table_name = $1 AND column_name = $2`, table, column).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n == 1
	}
	hasDroppedIdx := func() bool { return hasColumn("telemetry_losses", "dropped_idx") }
	hasCarriedKept := func() bool { return hasColumn("telemetry_events", "carried_kept") }
	hasExpiredSurvivors := func() bool {
		t.Helper()
		var name sql.NullString
		if err := db.QueryRow(`SELECT to_regclass('telemetry_expired_survivors')::text`).Scan(&name); err != nil {
			t.Fatal(err)
		}
		return name.Valid
	}
	if hasExpiredSurvivors() {
		t.Fatal("telemetry_expired_survivors exists before 0292")
	}
	if hasDroppedIdx() {
		t.Fatal("telemetry_losses has dropped_idx before 0292")
	}
	if hasCarriedKept() {
		t.Fatal("telemetry_events has carried_kept before 0292")
	}

	if err := Migrate(context.Background(), isolated.dsn); err != nil {
		t.Fatal(err)
	}
	if !hasDroppedIdx() {
		t.Fatal("0292 did not add telemetry_losses.dropped_idx")
	}
	if !hasCarriedKept() {
		t.Fatal("0292 did not add telemetry_events.carried_kept")
	}
	if !hasExpiredSurvivors() {
		t.Fatal("0292 did not create telemetry_expired_survivors")
	}
	var survivorsForced bool
	if err := db.QueryRow(`SELECT relforcerowsecurity FROM pg_class WHERE oid = 'telemetry_expired_survivors'::regclass`).Scan(&survivorsForced); err != nil {
		t.Fatal(err)
	}
	if !survivorsForced {
		t.Fatal("telemetry_expired_survivors does not force row level security")
	}
	withMigrationTenant(t, db, tenant, func(tx *sql.Tx) {
		if _, err := tx.Exec(insertLoss(1, "sampled")); err != nil {
			t.Fatalf("sampled loss after 0292: %v", err)
		}
		if _, err := tx.Exec(insertLoss(2, "truncated")); err != nil {
			t.Fatalf("truncated loss after 0292: %v", err)
		}
		requireMigrationWriteRejected(t, tx, insertLoss(3, "bogus"))
		var droppedIdx int
		if err := tx.QueryRow(`SELECT cardinality(dropped_idx) FROM telemetry_losses WHERE seq = 2`).Scan(&droppedIdx); err != nil {
			t.Fatal(err)
		}
		if droppedIdx != 0 {
			t.Fatalf("a loss that does not name dropped_idx holds %d indexes, want 0", droppedIdx)
		}
	})
	withMigrationTenant(t, db, otherTenant, func(tx *sql.Tx) {
		if _, err := tx.Exec(insertLossIn(otherTenant, 1, "sampled")); err != nil {
			t.Fatalf("other tenant's sampled loss after 0292: %v", err)
		}
	})

	if err := goose.DownTo(db, ".", 291); err != nil {
		t.Fatal(err)
	}
	var sampled, truncated int
	withMigrationTenant(t, db, tenant, func(tx *sql.Tx) {
		if err := tx.QueryRow(`SELECT count(*) FILTER (WHERE disposition='sampled'), count(*) FILTER (WHERE disposition='truncated') FROM telemetry_losses`).Scan(&sampled, &truncated); err != nil {
			t.Fatal(err)
		}
		requireMigrationWriteRejected(t, tx, insertLoss(4, "sampled"))
	})
	if sampled != 0 || truncated != 1 {
		t.Fatalf("after rollback sampled=%d truncated=%d, want 0 and 1", sampled, truncated)
	}
	var otherSampled int
	withMigrationTenant(t, db, otherTenant, func(tx *sql.Tx) {
		if err := tx.QueryRow(`SELECT count(*) FROM telemetry_losses WHERE disposition='sampled'`).Scan(&otherSampled); err != nil {
			t.Fatal(err)
		}
	})
	if otherSampled != 0 {
		t.Fatalf("after rollback the other tenant keeps %d sampled losses, want 0", otherSampled)
	}
	if hasDroppedIdx() {
		t.Fatal("rollback left telemetry_losses.dropped_idx in place")
	}
	if hasCarriedKept() {
		t.Fatal("rollback left telemetry_events.carried_kept in place")
	}
	if hasExpiredSurvivors() {
		t.Fatal("rollback left telemetry_expired_survivors in place")
	}
	var forced bool
	if err := db.QueryRow(`SELECT relforcerowsecurity FROM pg_class WHERE oid = 'telemetry_losses'::regclass`).Scan(&forced); err != nil {
		t.Fatal(err)
	}
	if !forced {
		t.Fatal("rollback left telemetry_losses without FORCE ROW LEVEL SECURITY")
	}
}
