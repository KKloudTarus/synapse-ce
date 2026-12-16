package postgres

import (
	"context"
	"database/sql"
	"strconv"
	"testing"
	"time"

	"github.com/pressly/goose/v3"

	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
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
		// The old writer accepted a longer prefix with another asset for the same sequence.
		if _, err := tx.Exec(`INSERT INTO telemetry_events
			(tenant_id,host_id,asset_id,agent_id,class,seq,idx,event,observed_at)
			SELECT $1,'mixed',CASE WHEN i < 2 THEN 'a' ELSE 'b' END,'agent','process',1,i,'{}','2026-01-01 UTC'
			FROM generate_series(0,3) i`, tenant); err != nil {
			t.Fatal(err)
		}
		// A pre-upgrade warm row has no surviving evidence of which neighbours were thinned.
		if _, err := tx.Exec(`INSERT INTO telemetry_events
			(tenant_id,host_id,asset_id,agent_id,class,seq,idx,sample_rate,event,observed_at,tier)
			VALUES ($1,'legacy-host','asset-1','agent-1','process',1,0,1,'{}','2026-01-01 UTC','warm')`, tenant); err != nil {
			t.Fatal(err)
		}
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
	if hasDroppedIdx() || hasColumn("telemetry_losses", "expired_through") {
		t.Fatal("telemetry_losses has replay columns before 0292")
	}
	if hasCarriedKept() {
		t.Fatal("telemetry_events has carried_kept before 0292")
	}

	if err := Migrate(context.Background(), isolated.dsn); err != nil {
		t.Fatal(err)
	}
	ctx := shared.WithTenant(t.Context(), tenant)
	pool, err := Connect(ctx, isolated.dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	repo := NewTelemetryRepository(pool, time.Hour, 2*time.Hour)
	if rep, err := repo.RetentionSweep(ctx, time.Date(2026, 1, 1, 1, 0, 0, 0, time.UTC)); err != nil || rep.WarmDownsampled != 0 {
		t.Fatalf("first sweep of legacy data = %+v, %v", rep, err)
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
	if !hasColumn("telemetry_expired_survivors", "asset_id") {
		t.Fatal("expiry guards must retain the asset after all events expire")
	}
	withMigrationTenant(t, db, tenant, func(tx *sql.Tx) {
		requireMigrationWriteRejected(t, tx, `INSERT INTO telemetry_expired_survivors
			(tenant_id,host_id,class,seq,recorded_at) VALUES ($1,'host','process',1,now())`, tenant)
		if _, err := tx.Exec(`INSERT INTO telemetry_expired_survivors
			(tenant_id,host_id,asset_id,class,seq,recorded_at) VALUES ($1,'host','asset','process',1,now())`, tenant); err != nil {
			t.Fatal(err)
		}
	})
	var survivorsForced bool
	if err := db.QueryRow(`SELECT relforcerowsecurity FROM pg_class WHERE oid = 'telemetry_expired_survivors'::regclass`).Scan(&survivorsForced); err != nil {
		t.Fatal(err)
	}
	if !survivorsForced {
		t.Fatal("telemetry_expired_survivors does not force row level security")
	}
	withMigrationTenant(t, db, tenant, func(tx *sql.Tx) {
		var mixed int
		if err := tx.QueryRow(`SELECT count(*) FROM telemetry_events
			WHERE host_id='mixed' AND tier='hot' AND sample_rate=1 AND asset_id=CASE WHEN idx<2 THEN 'a' ELSE 'b' END`).Scan(&mixed); err != nil || mixed != 4 {
			t.Fatalf("preserved mixed rows = %d, %v", mixed, err)
		}
		var legacy, losses int
		if err := tx.QueryRow(`SELECT
			(SELECT count(*) FROM telemetry_events WHERE host_id='legacy-host' AND tier='warm' AND sample_rate=1 AND carried_kept=0),
			(SELECT count(*) FROM telemetry_losses WHERE host_id='legacy-host')`).Scan(&legacy, &losses); err != nil {
			t.Fatal(err)
		}
		if legacy != 1 || losses != 0 {
			t.Fatalf("migration changed historical sampling: unchanged warm rows=%d losses=%d", legacy, losses)
		}
		if _, err := tx.Exec(insertLoss(1, "sampled")); err != nil {
			t.Fatalf("sampled loss after 0292: %v", err)
		}
		if _, err := tx.Exec(insertLoss(2, "truncated")); err != nil {
			t.Fatalf("truncated loss after 0292: %v", err)
		}
		requireMigrationWriteRejected(t, tx, insertLoss(3, "bogus"))
		var droppedIdx, expiredThrough int
		if err := tx.QueryRow(`SELECT cardinality(dropped_idx), expired_through FROM telemetry_losses WHERE seq = 2`).Scan(&droppedIdx, &expiredThrough); err != nil {
			t.Fatal(err)
		}
		if droppedIdx != 0 || expiredThrough != -1 {
			t.Fatalf("replay defaults: dropped indexes=%d expired through=%d, want 0 and -1", droppedIdx, expiredThrough)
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
	if hasDroppedIdx() || hasColumn("telemetry_losses", "expired_through") {
		t.Fatal("rollback left replay columns in place")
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
	if err := Migrate(ctx, isolated.dsn); err != nil {
		t.Fatalf("reapply 0292: %v", err)
	}
	if !hasColumn("telemetry_expired_survivors", "asset_id") {
		t.Fatal("reapplying 0292 failed to restore the asset guard")
	}
}
