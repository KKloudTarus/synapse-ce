package postgres

import (
	"context"
	"errors"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
)

// TestEngagementInTenantAnswersOnlyForTheTenantsVisibleEngagements (#1825): detection ingest admits a batch
// only into a visible engagement of the agent's tenant. The check answers false, with no error, for another
// tenant's engagement, an id that exists nowhere, and the tenant's own hidden Project and host contexts.
// TestHostileHarnessDetectionIngestPostgres runs the same check under a role that cannot bypass RLS.
func TestEngagementInTenantAnswersOnlyForTheTenantsVisibleEngagements(t *testing.T) {
	fixture := newDetectionProvenancePostgresFixture(t) // migrates; seeds tenant and otherTenant engagements
	ctx := context.Background()
	id := randHex(t)
	project, projectContext, hostContext := "eit-project-"+id, "eit-project-eng-"+id, "eit-host-eng-"+id
	if err := WithTenant(ctx, fixture.pool, fixture.tenant.String(), func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `INSERT INTO projects(id,tenant_id,name,key,source_binding) VALUES($1,$2,$1,$1,'{}')`, project, fixture.tenant.String()); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO engagements(id,tenant_id,name,project_id) VALUES($1,$2,$1,$3)`, projectContext, fixture.tenant.String(), project); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO fleet_assets(id,tenant_id,kind,"key",name) VALUES($1,$2,'host',$1,$1)`, hostContext, fixture.tenant.String()); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `INSERT INTO engagements(id,tenant_id,name,host_asset_id) VALUES($1,$2,$1,$1)`, hostContext, fixture.tenant.String())
		return err
	}); err != nil {
		t.Fatalf("seed hidden contexts: %v", err)
	}
	t.Cleanup(func() {
		_ = WithTenant(context.Background(), fixture.pool, fixture.tenant.String(), func(tx pgx.Tx) error {
			_, _ = tx.Exec(context.Background(), `DELETE FROM engagements WHERE id = ANY($1)`, []string{projectContext, hostContext})
			_, _ = tx.Exec(context.Background(), `DELETE FROM projects WHERE id=$1`, project)
			_, _ = tx.Exec(context.Background(), `DELETE FROM fleet_assets WHERE id=$1`, hostContext)
			return nil
		})
	})

	repo := NewEngagementRepository(fixture.pool)
	for name, tc := range map[string]struct {
		engagement shared.ID
		want       bool
	}{
		"own visible engagement": {fixture.engagement, true},
		"another tenant's":       {fixture.otherEngage, false},
		"nowhere":                {shared.ID("eit-nowhere-" + id), false},
		"own Project context":    {shared.ID(projectContext), false},
		"own fleet host context": {shared.ID(hostContext), false},
	} {
		t.Run(name, func(t *testing.T) {
			got, err := repo.EngagementInTenant(ctx, fixture.tenant, tc.engagement)
			if err != nil || got != tc.want {
				t.Fatalf("EngagementInTenant(%s) = %v, %v; want %v", tc.engagement, got, err, tc.want)
			}
			internal, err := repo.InternalContextInTenant(ctx, fixture.tenant, tc.engagement)
			switch tc.engagement {
			case shared.ID(projectContext), shared.ID(hostContext):
				if err != nil || !internal {
					t.Fatalf("owned internal context: internal=%t err=%v", internal, err)
				}
			case fixture.engagement:
				if err != nil || internal {
					t.Fatalf("owned engagement: internal=%t err=%v", internal, err)
				}
			default:
				if !errors.Is(err, shared.ErrNotFound) {
					t.Fatalf("foreign or missing engagement: got %v, want not found", err)
				}
			}
		})
	}
}
