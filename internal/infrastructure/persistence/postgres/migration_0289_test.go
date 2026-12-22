package postgres

import (
	"context"
	"database/sql"
	"errors"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/recon"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
)

// TestMigration0289BindsReconRunsToTheirEngagementTenant: the expand migration gives every
// existing recon run its engagement's tenant, and from then on the database fills, checks and freezes
// that tenant whichever binary writes. A row whose owner cannot be resolved stays NULL and no tenant
// reads it through the store. Deleting an engagement still removes its recon history. It stops at 292:
// the 0294 contract release attributes or deletes that NULL row and forces row-level security.
func TestMigration0289BindsReconRunsToTheirEngagementTenant(t *testing.T) {
	const (
		tenantA, tenantB = "recon-mig-a", "recon-mig-b"
		engA, engB, engX = "recon-mig-eng-a", "recon-mig-eng-b", "recon-mig-eng-x"
	)
	pool, owner := ownershipMigrationDatabase(t, 287, 292, func(db *sql.DB) {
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
			// Rows as a binary before 0289 wrote them: no tenant column exists yet.
			{`INSERT INTO recon_runs(id,engagement_id,tool,target,status,started_at)
			  VALUES ('old-a',$1,'subfinder','a.example','running',now()),('old-x',$2,'subfinder','x.example','succeeded',now())`, []any{engA, engX}},
			// The owner of old-x can no longer be resolved: its bridge row is gone.
			{`DELETE FROM scan_run_engagement_tenants WHERE engagement_id=$1`, []any{engX}},
		} {
			if _, err := db.Exec(q.sql, q.args...); err != nil {
				t.Fatalf("seed %q: %v", q.sql, err)
			}
		}
	})

	tenantOf := func(id string) (sql.NullString, error) {
		var tenant sql.NullString
		err := owner.QueryRow(`SELECT tenant_id FROM recon_runs WHERE id=$1`, id).Scan(&tenant)
		return tenant, err
	}
	if got, err := tenantOf("old-a"); err != nil || got.String != tenantA {
		t.Fatalf("backfilled tenant of old-a = %+v (%v), want %s", got, err, tenantA)
	}
	if got, err := tenantOf("old-x"); err != nil || got.Valid {
		t.Fatalf("unresolvable old-x tenant = %+v (%v), want NULL", got, err)
	}

	var validated bool
	if err := owner.QueryRow(`SELECT convalidated FROM pg_constraint WHERE conname='fk_recon_runs_engagement_tenant'`).Scan(&validated); err != nil || validated {
		t.Fatalf("composite key validated = %v (%v), want present and NOT VALID", validated, err)
	}

	// The old-binary insert path names no tenant; the trigger fills it from the engagement.
	if _, err := owner.Exec(`INSERT INTO recon_runs(id,engagement_id,tool,target,status,started_at) VALUES ('legacy-b',$1,'subfinder','b.example','queued',now())`, engB); err != nil {
		t.Fatalf("legacy insert: %v", err)
	}
	if got, err := tenantOf("legacy-b"); err != nil || got.String != tenantB {
		t.Fatalf("trigger-filled tenant of legacy-b = %+v (%v), want %s", got, err, tenantB)
	}

	refused := []struct {
		name string
		sql  string
		args []any
	}{
		{"a tenant that is not the engagement's", `INSERT INTO recon_runs(id,engagement_id,tool,target,status,started_at,tenant_id) VALUES ('forged',$1,'t','x','queued',now(),$2)`, []any{engA, tenantB}},
		{"moving a run to another tenant", `UPDATE recon_runs SET tenant_id=$1 WHERE id='old-a'`, []any{tenantB}},
		{"moving a run to another tenant's engagement", `UPDATE recon_runs SET engagement_id=$1 WHERE id='old-a'`, []any{engB}},
		{"an engagement with no resolvable owner", `INSERT INTO recon_runs(id,engagement_id,tool,target,status,started_at) VALUES ('unowned',$1,'t','x','queued',now())`, []any{engX}},
	}
	for _, tc := range refused {
		if _, err := owner.Exec(tc.sql, tc.args...); err == nil {
			t.Errorf("%s was accepted", tc.name)
		}
	}
	if got, err := tenantOf("old-a"); err != nil || got.String != tenantA {
		t.Fatalf("old-a tenant after refused writes = %+v (%v), want %s", got, err, tenantA)
	}

	// The restricted runtime role reads and writes through the store inside its own tenant only.
	store := NewReconRunStore(pool)
	ctx := context.Background()
	inA := shared.WithTenant(ctx, shared.ID(tenantA))
	inB := shared.WithTenant(ctx, shared.ID(tenantB))
	if got, err := store.Get(inA, "old-a"); err != nil || got.EngagementID != engA {
		t.Fatalf("owner get of backfilled run = %+v, %v", got, err)
	}
	if _, err := store.Get(inB, "old-a"); !errors.Is(err, shared.ErrNotFound) {
		t.Fatalf("tenant B get of tenant A's run err = %v, want not found", err)
	}
	if _, err := store.Get(inB, "old-x"); !errors.Is(err, shared.ErrNotFound) {
		t.Fatalf("get of the unresolvable run err = %v, want not found", err)
	}
	fresh := recon.Run{ID: "new-a", EngagementID: engA, Tool: "subfinder", Target: "a.example", Status: recon.StatusQueued, StartedAt: time.Now().UTC()}
	if err := store.Save(inA, fresh); err != nil {
		t.Fatalf("runtime save: %v", err)
	}
	if got, err := tenantOf("new-a"); err != nil || got.String != tenantA {
		t.Fatalf("stored tenant of new-a = %+v (%v), want %s", got, err, tenantA)
	}
	if list, err := store.ListByEngagement(inA, engA); err != nil || len(list) != 2 {
		t.Fatalf("owner list = %d runs (%v), want 2", len(list), err)
	}

	// Deleting the engagement still cascades into its recon history.
	tx, err := owner.Begin()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(`SELECT set_config('app.current_tenant', $1, true)`, tenantA); err != nil {
		t.Fatal(err)
	}
	if res, err := tx.Exec(`DELETE FROM engagements WHERE id=$1`, engA); err != nil {
		t.Fatalf("delete engagement: %v", err)
	} else if n, _ := res.RowsAffected(); n != 1 {
		t.Fatalf("deleted %d engagements, want 1", n)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	var left int
	if err := owner.QueryRow(`SELECT count(*) FROM recon_runs WHERE engagement_id=$1`, engA).Scan(&left); err != nil || left != 0 {
		t.Fatalf("recon runs left after engagement delete = %d (%v), want 0", left, err)
	}
}
