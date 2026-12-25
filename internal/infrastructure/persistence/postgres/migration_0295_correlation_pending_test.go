package postgres

import (
	"context"
	"database/sql"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/correlation"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
)

func TestCorrelationPendingMigrationBackfillsExistingDetections(t *testing.T) {
	pool, _ := ownershipMigrationDatabase(t, 294, 0, func(db *sql.DB) {
		for _, tenant := range []string{"pending-a", "pending-b"} {
			tx, err := db.Begin()
			if err != nil {
				t.Fatal(err)
			}
			statements := []struct {
				query string
				args  []any
			}{
				{`INSERT INTO tenants(id,name) VALUES($1,$1)`, []any{tenant}},
				{`SELECT set_config('app.current_tenant',$1,true)`, []any{tenant}},
				{`INSERT INTO engagements(id,tenant_id,name) VALUES($1,$2,$1)`, []any{tenant + "-eng", tenant}},
				{`INSERT INTO evidence(id,tenant_id,engagement_id,kind,sha256,previous_hash,storage_ref,content,created_by,hash_scheme)
                  VALUES($1,$2,$3,'detection','deadbeef','','','{}','agent:1',1)`, []any{tenant + "-evidence", tenant, tenant + "-eng"}},
				{`INSERT INTO detections(tenant_id,id,engagement_id,asset_id,agent_id,rule_id,rule_version,class,severity,host_id,observed_at,evidence_id,batch_seq,detection,recorded_at)
                  VALUES($1,'late',$2,'asset','agent','rule',1,'process','low','host',now(),$3,1,'{}',now()-interval '2 days')`, []any{tenant, tenant + "-eng", tenant + "-evidence"}},
			}
			for _, s := range statements {
				if _, err := tx.Exec(s.query, s.args...); err != nil {
					_ = tx.Rollback()
					t.Fatalf("seed %s: %v", tenant, err)
				}
			}
			if err := tx.Commit(); err != nil {
				t.Fatal(err)
			}
		}
	})
	repo := NewCorrelationStateRepository(pool)
	for _, tenant := range []shared.ID{"pending-a", "pending-b"} {
		ctx := shared.WithTenant(context.Background(), tenant)
		got, err := repo.HasLateCorrelationDetection(ctx, shared.ID(tenant.String()+"-eng"), correlation.SourcePosition{RecordedAt: time.Now().UTC(), ID: "end"}, time.Now().UTC())
		if err != nil || !got {
			t.Fatalf("backfilled detection for %s = %v, %v", tenant, got, err)
		}
	}
}
