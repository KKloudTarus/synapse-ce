package postgres

import (
	"context"
	"database/sql"
	"errors"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/pressly/goose/v3"

	"github.com/KKloudTarus/synapse-ce/internal/domain/recon"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
)

// TestMigration0301EnforcesReconRunsTenantRLS: after the contract migration, recon_runs carries a
// NOT NULL tenant and forced row-level security. A run 0289 left without a tenant, because the 0144
// bridge had lost its engagement's row, takes the tenant of that engagement. The database itself then
// refuses a read or write outside the bound tenant, and the store keeps working inside it.
func TestMigration0301EnforcesReconRunsTenantRLS(t *testing.T) {
	const (
		tenantA, tenantB = "recon-rls-a", "recon-rls-b"
		engA, engB, engX = "recon-rls-eng-a", "recon-rls-eng-b", "recon-rls-eng-x"
	)
	pool, owner := ownershipMigrationDatabase(t, 292, 0, func(db *sql.DB) {
		for _, q := range []struct {
			sql  string
			args []any
		}{
			{`INSERT INTO tenants(id,name) VALUES ($1,$1),($2,$2)`, []any{tenantA, tenantB}},
			// engagements forces row-level security on its owner too, so each seed binds its tenant.
			{`WITH bound AS (SELECT set_config('app.current_tenant', $2, false))
			  INSERT INTO engagements(id,tenant_id,name) SELECT $1,$2,'a' FROM bound`, []any{engA, tenantA}},
			{`WITH bound AS (SELECT set_config('app.current_tenant', $3, false))
			  INSERT INTO engagements(id,tenant_id,name) SELECT x.id,$3,'b' FROM bound, (VALUES ($1),($2)) AS x(id)`, []any{engB, engX, tenantB}},
			{`SELECT set_config('app.current_tenant', '', false)`, nil},
			// The 0289 trigger fills the tenant of these from the engagement.
			{`INSERT INTO recon_runs(id,engagement_id,tool,target,status,started_at)
			  VALUES ('run-a',$1,'subfinder','a.example','succeeded',now()),('run-b',$2,'subfinder','b.example','running',now())`, []any{engA, engB}},
			// A run 0289 could not attribute: the bridge lost its engagement's row. The trigger refuses
			// such a write, so plant it with the trigger off, as 0289 left it.
			{`DELETE FROM scan_run_engagement_tenants WHERE engagement_id=$1`, []any{engX}},
			{`ALTER TABLE recon_runs DISABLE TRIGGER USER`, nil},
			{`INSERT INTO recon_runs(id,engagement_id,tool,target,status,started_at) VALUES ('stranded-x',$1,'subfinder','x.example','failed',now())`, []any{engX}},
			{`ALTER TABLE recon_runs ENABLE TRIGGER USER`, nil},
		} {
			if _, err := db.Exec(q.sql, q.args...); err != nil {
				t.Fatalf("seed %q: %v", q.sql, err)
			}
		}
	})

	requireMigrationRLS(t, owner, "engagements")
	var enabled, forced bool
	if err := owner.QueryRow(`SELECT relrowsecurity, relforcerowsecurity FROM pg_class WHERE relname='recon_runs'`).Scan(&enabled, &forced); err != nil || !enabled || !forced {
		t.Fatalf("recon_runs RLS enabled=%v forced=%v (%v), want both", enabled, forced, err)
	}
	var nullable string
	if err := owner.QueryRow(`SELECT is_nullable FROM information_schema.columns WHERE table_name='recon_runs' AND column_name='tenant_id'`).Scan(&nullable); err != nil || nullable != "NO" {
		t.Fatalf("recon_runs.tenant_id nullable = %q (%v), want NO", nullable, err)
	}
	var policies int
	if err := owner.QueryRow(`SELECT count(*) FROM pg_policies WHERE tablename='recon_runs' AND policyname='recon_runs_tenant_isolation'`).Scan(&policies); err != nil || policies != 1 {
		t.Fatalf("recon_runs tenant policies = %d (%v), want 1", policies, err)
	}
	var triggerEnabled string
	if err := owner.QueryRow(`SELECT tgenabled FROM pg_trigger WHERE tgname='trg_assign_recon_run_tenant'`).Scan(&triggerEnabled); err != nil || triggerEnabled != "O" {
		t.Fatalf("tenant trigger state = %q (%v), want enabled (O)", triggerEnabled, err)
	}
	var validated bool
	if err := owner.QueryRow(`SELECT convalidated FROM pg_constraint WHERE conname='fk_recon_runs_engagement_tenant'`).Scan(&validated); err != nil || !validated {
		t.Errorf("composite key validated = %v (%v), want validated", validated, err)
	}

	// Forced RLS applies to the owner as well: with no tenant bound it sees no run at all.
	var unbound int
	if err := owner.QueryRow(`SELECT count(*) FROM recon_runs`).Scan(&unbound); err != nil || unbound != 0 {
		t.Fatalf("runs visible with no tenant bound = %d (%v), want 0", unbound, err)
	}
	// A binary from before 0289 writes on the raw pool with no tenant bound; the policy refuses it.
	if _, err := owner.Exec(`INSERT INTO recon_runs(id,engagement_id,tool,target,status,started_at) VALUES ('unbound',$1,'subfinder','a.example','queued',now())`, engA); err == nil {
		t.Fatal("a write with no tenant bound was accepted")
	}

	ctx := context.Background()
	inA := shared.WithTenant(ctx, shared.ID(tenantA))
	inB := shared.WithTenant(ctx, shared.ID(tenantB))
	store := NewReconRunStore(pool)

	if got, err := store.Get(inB, "stranded-x"); err != nil || got.EngagementID != engX {
		t.Fatalf("tenant B get of the attributed run = %+v, %v", got, err)
	}
	if _, err := store.Get(inA, "stranded-x"); !errors.Is(err, shared.ErrNotFound) {
		t.Fatalf("tenant A get of tenant B's run err = %v, want not found", err)
	}
	if list, err := store.ListByEngagement(inB, engX); err != nil || len(list) != 1 {
		t.Fatalf("tenant B list of engagement X = %d runs (%v), want 1", len(list), err)
	}
	if got, err := store.Get(inA, "run-a"); err != nil || got.EngagementID != engA {
		t.Fatalf("owner get of run-a = %+v, %v", got, err)
	}

	// The restricted runtime role, with tenant A bound and no predicate of its own, reads only A's runs.
	var visible int
	if err := WithTenant(ctx, pool, tenantA, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT count(*) FROM recon_runs`).Scan(&visible)
	}); err != nil || visible != 1 {
		t.Fatalf("runs visible to tenant A without a predicate = %d (%v), want 1", visible, err)
	}
	if err := WithTenant(ctx, pool, tenantA, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `INSERT INTO recon_runs(id,engagement_id,tool,target,status,started_at,tenant_id) VALUES ('forged',$1,'t','x','queued',now(),$2)`, engB, tenantB)
		return err
	}); err == nil {
		t.Fatal("tenant A inserted a run for tenant B")
	}

	// A run id another tenant already holds is refused as a mismatch, not as a database error.
	clash := recon.Run{ID: "run-a", EngagementID: engB, Tool: "subfinder", Target: "b.example", Status: recon.StatusQueued, StartedAt: time.Now().UTC()}
	if err := store.Save(inB, clash); !errors.Is(err, shared.ErrValidation) {
		t.Fatalf("save of another tenant's run id err = %v, want validation", err)
	}

	// The trigger must resolve the repaired engagement on subsequent writes too.
	repaired := recon.Run{ID: "new-x", EngagementID: engX, Tool: "subfinder", Target: "x.example", Status: recon.StatusQueued, StartedAt: time.Now().UTC()}
	if err := store.Save(inB, repaired); err != nil {
		t.Fatalf("save on repaired engagement: %v", err)
	}
	fresh := recon.Run{ID: "new-a", EngagementID: engA, Tool: "subfinder", Target: "a.example", Status: recon.StatusQueued, StartedAt: time.Now().UTC()}
	if err := store.Save(inA, fresh); err != nil {
		t.Fatalf("runtime save: %v", err)
	}
	if list, err := store.ListByEngagement(inA, engA); err != nil || len(list) != 2 {
		t.Fatalf("tenant A list = %d runs (%v), want 2", len(list), err)
	}
}

// TestMigration0301DeletesRunsOnTheEmptyTenant covers the delete path. engagements.tenant_id
// references tenants(id), so the only engagement 0301 cannot attribute a run to is one still on the
// legacy empty tenant, which row-level security denies. Such a run is deleted; every attributable run
// is kept with its tenant.
func TestMigration0301DeletesRunsOnTheEmptyTenant(t *testing.T) {
	const (
		tenantA         = "recon-orphan-a"
		engA, engLegacy = "recon-orphan-eng-a", "recon-orphan-eng-legacy"
	)
	isolated := newIsolatedMigrationDB(t, 301, 300)
	owner := isolated.db
	for _, q := range []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO tenants(id,name) VALUES ($1,$1)`, []any{tenantA}},
		{`WITH bound AS (SELECT set_config('app.current_tenant', $2, false))
			  INSERT INTO engagements(id,tenant_id,name) SELECT $1,$2,'a' FROM bound`, []any{engA, tenantA}},
		{`SELECT set_config('app.current_tenant', '', false)`, nil},
		// Row-level security denies the empty tenant, so plant the legacy engagement with the
		// owner's policy exemption and without the later per-engagement triggers (bridge and
		// integrity rows on tables that also force RLS), as a pre-0066 install could have left it.
		{`ALTER TABLE engagements NO FORCE ROW LEVEL SECURITY`, nil},
		{`ALTER TABLE engagements DISABLE TRIGGER USER`, nil},
		{`INSERT INTO engagements(id,tenant_id,name) VALUES ($1,'','legacy')`, []any{engLegacy}},
		{`ALTER TABLE engagements ENABLE TRIGGER USER`, nil},
		{`ALTER TABLE engagements FORCE ROW LEVEL SECURITY`, nil},
		{`INSERT INTO recon_runs(id,engagement_id,tool,target,status,started_at) VALUES ('kept-a',$1,'subfinder','a.example','succeeded',now())`, []any{engA}},
		// The 0289 trigger refuses a run it cannot attribute, so plant it with the trigger off.
		{`ALTER TABLE recon_runs DISABLE TRIGGER USER`, nil},
		{`INSERT INTO recon_runs(id,engagement_id,tool,target,status,started_at) VALUES ('orphan-legacy',$1,'subfinder','legacy.example','failed',now())`, []any{engLegacy}},
		{`ALTER TABLE recon_runs ENABLE TRIGGER USER`, nil},
	} {
		if _, err := owner.Exec(q.sql, q.args...); err != nil {
			t.Fatalf("seed %q: %v", q.sql, err)
		}
	}

	// A stale bridge must stop the migration before it deletes a legacy run.
	if _, err := owner.Exec(`INSERT INTO scan_run_engagement_tenants(engagement_id,tenant_id) VALUES ($1,$2)`, engLegacy, tenantA); err != nil {
		t.Fatal(err)
	}
	err := Migrate(context.Background(), isolated.dsn)
	var pgErr *pgconn.PgError
	if !errors.As(err, &pgErr) || pgErr.Code != "P0001" {
		t.Fatalf("expected conflicting bridge to abort migration, got %v", err)
	}
	requireMigrationRLS(t, owner, "engagements")
	var unresolved bool
	if err := owner.QueryRow(`SELECT tenant_id IS NULL FROM recon_runs WHERE id='orphan-legacy'`).Scan(&unresolved); err != nil || !unresolved {
		t.Fatalf("legacy run lost or changed after rollback: unresolved=%v, err=%v", unresolved, err)
	}
	if _, err := owner.Exec(`DELETE FROM scan_run_engagement_tenants WHERE engagement_id=$1`, engLegacy); err != nil {
		t.Fatal(err)
	}
	if err := Migrate(context.Background(), isolated.dsn); err != nil {
		t.Fatal(err)
	}

	// Read the table as its owner with the forced policy lifted, so a deleted row and a kept row are
	// told apart without binding a tenant.
	if _, err := owner.Exec(`ALTER TABLE recon_runs NO FORCE ROW LEVEL SECURITY`); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = owner.Exec(`ALTER TABLE recon_runs FORCE ROW LEVEL SECURITY`) })
	rows, err := owner.Query(`SELECT id, tenant_id FROM recon_runs ORDER BY id`)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	got := map[string]string{}
	for rows.Next() {
		var id, tenant string
		if err := rows.Scan(&id, &tenant); err != nil {
			t.Fatal(err)
		}
		got[id] = tenant
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got["kept-a"] != tenantA {
		t.Fatalf("recon_runs after 0301 = %v, want only kept-a in %s", got, tenantA)
	}
	// The migration deletes only the run, never the engagement it hangs off.
	if _, err := owner.Exec(`ALTER TABLE engagements NO FORCE ROW LEVEL SECURITY`); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = owner.Exec(`ALTER TABLE engagements FORCE ROW LEVEL SECURITY`) })
	var legacy int
	if err := owner.QueryRow(`SELECT count(*) FROM engagements WHERE id=$1`, engLegacy).Scan(&legacy); err != nil {
		t.Fatal(err)
	}
	if legacy != 1 {
		t.Fatalf("legacy engagement rows after 0301 = %d, want 1", legacy)
	}
}

// A stale bridge before 0289 can leave an existing run with a non-empty but wrong tenant.
// Fail the upgrade without exposing the run or changing its recorded owner.
func TestMigration0301RejectsMismatchedOwnership(t *testing.T) {
	isolated := newIsolatedMigrationDB(t, 301, 288)
	db := isolated.db
	withMigrationTenant(t, db, "default", func(tx *sql.Tx) {
		if _, err := tx.Exec(`INSERT INTO tenants(id,name) VALUES ('other-301','other');
			INSERT INTO engagements(id,tenant_id,name) VALUES ('legacy-301','default','legacy');
			INSERT INTO recon_runs(id,engagement_id,tool,target,status,started_at)
			VALUES ('run-301','legacy-301','subfinder','example.com','failed',now());
			UPDATE scan_run_engagement_tenants SET tenant_id='other-301' WHERE engagement_id='legacy-301'`); err != nil {
			t.Fatal(err)
		}
	})
	if err := goose.UpTo(db, ".", 300); err != nil {
		t.Fatal(err)
	}
	err := Migrate(context.Background(), isolated.dsn)
	var pgErr *pgconn.PgError
	if !errors.As(err, &pgErr) || pgErr.Code != "23503" || pgErr.ConstraintName != "fk_recon_runs_engagement_tenant" {
		t.Fatalf("expected ownership foreign key violation, got %v", err)
	}
	requireMigrationRLS(t, db, "engagements")
	var tenant string
	if err := db.QueryRow(`SELECT tenant_id FROM recon_runs WHERE id='run-301'`).Scan(&tenant); err != nil || tenant != "other-301" {
		t.Fatalf("after rollback tenant=%q err=%v", tenant, err)
	}
}
