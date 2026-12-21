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
	notificationuc "github.com/KKloudTarus/synapse-ce/internal/usecase/notification"
)

// TestReconRunStoreBindsEveryRecordToItsTenant: the recon run store reads and writes only inside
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

// TestReconRunStoreRefusesConcurrentFirstWriteFromAnotherEngagement: two first writes use one fresh
// run id and two engagements of the same tenant. The first insert stays uncommitted until the second
// Save waits on the unique key. After the first commits, the second Save must fail, leave the stored
// run unchanged and append no notification. A replay of the owner's terminal run stays a no-op.
func TestReconRunStoreRefusesConcurrentFirstWriteFromAnotherEngagement(t *testing.T) {
	pool := notificationTestPool(t)
	at := time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC)
	const tenant = shared.ID("recon-race-tenant")
	ctx := shared.WithTenant(context.Background(), tenant)
	if _, err := pool.Exec(ctx, `INSERT INTO tenants(id,name) VALUES($1,$1) ON CONFLICT DO NOTHING`, tenant); err != nil {
		t.Fatal(err)
	}
	engagements := NewEngagementRepository(pool)
	engagementFor := func(id string) shared.ID {
		t.Helper()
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
	engA := engagementFor("recon-race-history-a")
	engB := engagementFor("recon-race-history-b")
	// Activate notifications before either writer starts. Without the activation record the outbox
	// writes nothing, so neither the zero count after the refused write nor the one after the owner's
	// terminal save would prove anything.
	eventRepo := NewNotificationRepository(pool)
	eventRepo.SetEventProjector(notificationuc.NewEventBuilders())
	if _, err := NewNotificationSource(pool, eventRepo, time.Minute).Poll(ctx, at, 100); err != nil {
		t.Fatal(err)
	}
	store := NewReconRunStore(pool)
	const runID = shared.ID("recon-race-run")

	// Writer A: an uncommitted first insert for history-a, holding the unique key.
	first, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = first.Rollback(context.Background()) }()
	if _, err := first.Exec(ctx, `SELECT set_config('app.current_tenant', $1, true)`, tenant.String()); err != nil {
		t.Fatal(err)
	}
	if _, err := first.Exec(ctx, `INSERT INTO recon_runs (`+reconRunCols+`, tenant_id)
		VALUES ($1,$2,'subfinder','example.test','running','stage-a','',0,'',$3,NULL,'',NULL,$4)`,
		runID.String(), engA.String(), at, tenant.String()); err != nil {
		t.Fatal(err)
	}

	// Writer B: a terminal first write for history-b with the same id.
	finished := at.Add(time.Minute)
	second := recon.Run{ID: runID, EngagementID: engB, Tool: "subfinder", Target: "example.test",
		Status: recon.StatusFailed, Stage: "stage-b", StartedAt: at, FinishedAt: &finished}
	done := make(chan error, 1)
	go func() { done <- store.Save(ctx, second) }()

	// Observe the wait from a dedicated connection outside the pool. Writer A and writer B each hold
	// a pool slot until A commits, so a pool query here would need a third slot and stall a pool
	// capped at two connections.
	observer, err := pgx.ConnectConfig(ctx, pool.Config().ConnConfig.Copy())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = observer.Close(context.Background()) }()

	waitCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	for {
		var waiting bool
		if err := observer.QueryRow(waitCtx, `SELECT EXISTS (SELECT 1 FROM pg_stat_activity
			WHERE wait_event_type='Lock' AND query LIKE '%INSERT INTO recon_runs%' AND pid <> pg_backend_pid())`).Scan(&waiting); err != nil {
			t.Fatalf("wait for the second writer: %v", err)
		}
		if waiting {
			break
		}
		select {
		case err := <-done:
			t.Fatalf("second Save returned before the first writer committed: %v", err)
		case <-waitCtx.Done():
			t.Fatal("second Save never waited on the unique key")
		case <-time.After(20 * time.Millisecond):
		}
	}
	if err := first.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if err := <-done; !errors.Is(err, shared.ErrValidation) {
		t.Fatalf("second Save = %v; want a validation refusal", err)
	}

	got, err := store.Get(ctx, runID)
	if err != nil || got.EngagementID != engA || got.Stage != "stage-a" || got.Status != recon.StatusRunning {
		t.Fatalf("stored run changed by the refused writer: %+v, %v", got, err)
	}
	countNotifications := func() int {
		t.Helper()
		var n int
		if err := WithTenant(ctx, pool, tenant.String(), func(tx pgx.Tx) error {
			return tx.QueryRow(ctx, `SELECT count(*) FROM notification_source_records WHERE tenant_id=$1 AND source_id=$2`, tenant, runID.String()).Scan(&n)
		}); err != nil {
			t.Fatal(err)
		}
		return n
	}
	if n := countNotifications(); n != 0 {
		t.Fatalf("refused write appended %d notifications", n)
	}

	// The owner finishes the run, then replays the same terminal record: one notification, no error.
	terminal := got
	terminal.Status, terminal.Stage, terminal.FinishedAt = recon.StatusSucceeded, "done", &finished
	if err := store.Save(ctx, terminal); err != nil {
		t.Fatalf("owner terminal save: %v", err)
	}
	if err := store.Save(ctx, terminal); err != nil {
		t.Fatalf("owner terminal replay: %v; want a no-op", err)
	}
	if n := countNotifications(); n != 1 {
		t.Fatalf("terminal save and replay appended %d notifications; want 1", n)
	}
	// Another engagement replaying onto the finished run is still refused.
	foreign := terminal
	foreign.EngagementID = engB
	if err := store.Save(ctx, foreign); !errors.Is(err, shared.ErrValidation) {
		t.Fatalf("foreign replay on a finished run = %v; want a validation refusal", err)
	}
}
