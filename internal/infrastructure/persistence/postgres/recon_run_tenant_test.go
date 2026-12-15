package postgres

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/KKloudTarus/synapse-ce/internal/domain/engagement"
	"github.com/KKloudTarus/synapse-ce/internal/domain/recon"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
)

// TestReconRunStoreBindsEveryRecordToItsTenant (#2007): the recon run store reads and writes only inside
// the caller's tenant. An owner reads and lists its own runs; another tenant, or a context with no tenant,
// gets no record and changes nothing. A missing run is reported as absent, separately from a foreign one.
func TestReconRunStoreBindsEveryRecordToItsTenant(t *testing.T) {
	pool := notificationTestPool(t)
	at := time.Date(2026, 12, 15, 9, 0, 0, 0, time.UTC)
	const tenantA, tenantB = shared.ID("recon-owner-a"), shared.ID("recon-owner-b")
	inA := shared.WithTenant(context.Background(), tenantA)
	inB := shared.WithTenant(context.Background(), tenantB)
	unbound := context.Background()
	engagements := NewEngagementRepository(pool)
	engagementFor := func(ctx context.Context, tenant shared.ID, id string) shared.ID {
		t.Helper()
		if _, err := pool.Exec(ctx, `INSERT INTO tenants(id,name) VALUES($1,$1) ON CONFLICT DO NOTHING`, tenant); err != nil {
			t.Fatal(err)
		}
		eng, err := engagement.New(shared.ID(id), "", id, "", at)
		if err != nil {
			t.Fatal(err)
		}
		eng.TenantID = tenant
		if err := engagements.Create(ctx, eng); err != nil {
			t.Fatal(err)
		}
		return eng.ID
	}
	engA := engagementFor(inA, tenantA, "recon-owner-eng-a")
	engB := engagementFor(inB, tenantB, "recon-owner-eng-b")

	store := NewReconRunStore(pool)
	owned := recon.Run{ID: "recon-owned", EngagementID: engA, Tool: "subfinder", Target: "example.test", Status: recon.StatusRunning, StartedAt: at}
	if err := store.Save(inA, owned); err != nil {
		t.Fatalf("owner save: %v", err)
	}

	var storedTenant *string
	if err := WithTenant(inA, pool, tenantA.String(), func(tx pgx.Tx) error {
		return tx.QueryRow(inA, `SELECT tenant_id FROM recon_runs WHERE id=$1`, owned.ID.String()).Scan(&storedTenant)
	}); err != nil || storedTenant == nil || *storedTenant != tenantA.String() {
		t.Fatalf("stored tenant = %v (%v), want %s", storedTenant, err, tenantA)
	}

	t.Run("owner", func(t *testing.T) {
		got, err := store.Get(inA, owned.ID)
		if err != nil || got.EngagementID != engA || got.Status != recon.StatusRunning {
			t.Fatalf("owner get = %+v, %v", got, err)
		}
		list, err := store.ListByEngagement(inA, engA)
		if err != nil || len(list) != 1 || list[0].ID != owned.ID {
			t.Fatalf("owner list = %+v, %v", list, err)
		}
	})

	t.Run("foreign", func(t *testing.T) {
		if got, err := store.Get(inB, owned.ID); !errors.Is(err, shared.ErrNotFound) {
			t.Fatalf("foreign get = %+v, %v; want not found", got, err)
		}
		if list, err := store.ListByEngagement(inB, engA); err != nil || len(list) != 0 {
			t.Fatalf("foreign list = %+v, %v; want empty", list, err)
		}
		// Tenant B names tenant A's engagement: refused before any write.
		intrusion := owned
		intrusion.Status, intrusion.Stage = recon.StatusFailed, "intrusion"
		finished := at.Add(time.Minute)
		intrusion.FinishedAt = &finished
		if err := store.Save(inB, intrusion); !errors.Is(err, shared.ErrNotFound) {
			t.Fatalf("foreign save on A's engagement: %v; want not found", err)
		}
		// Tenant B reuses A's run id on its own engagement: the stored run must not move or change.
		hijack := owned
		hijack.EngagementID, hijack.Stage = engB, "hijack"
		if err := store.Save(inB, hijack); err == nil {
			t.Fatal("foreign save reusing A's run id succeeded")
		}
		got, err := store.Get(inA, owned.ID)
		if err != nil || got.EngagementID != engA || got.Stage != "" || got.Status != recon.StatusRunning {
			t.Fatalf("A's run changed after foreign writes: %+v, %v", got, err)
		}
	})

	t.Run("unbound", func(t *testing.T) {
		if got, err := store.Get(unbound, owned.ID); err == nil {
			t.Fatalf("unbound get returned %+v", got)
		}
		if list, err := store.ListByEngagement(unbound, engA); err == nil || len(list) != 0 {
			t.Fatalf("unbound list = %+v, %v; want an error and no record", list, err)
		}
		if err := store.Save(unbound, owned); err == nil {
			t.Fatal("unbound save succeeded")
		}
	})

	t.Run("absent", func(t *testing.T) {
		if _, err := store.Get(inA, "recon-missing"); !errors.Is(err, shared.ErrNotFound) {
			t.Fatalf("absent get: %v; want not found", err)
		}
		if list, err := store.ListByEngagement(inA, "recon-missing-eng"); err != nil || len(list) != 0 {
			t.Fatalf("absent list = %+v, %v; want empty", list, err)
		}
	})
}
