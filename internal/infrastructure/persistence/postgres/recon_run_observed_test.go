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

func TestReconRunStoreKeepsObservedCountAndLegacyUnknown(t *testing.T) {
	pool := notificationTestPool(t)
	tenant := shared.ID("recon-observed")
	ctx := shared.WithTenant(context.Background(), tenant)
	at := time.Date(2026, 12, 15, 9, 0, 0, 0, time.UTC)
	if _, err := pool.Exec(ctx, `INSERT INTO tenants(id,name) VALUES($1,$1)`, tenant); err != nil {
		t.Fatal(err)
	}
	eng, err := engagement.New("recon-observed-eng", "", "Recon outcome engagement", "", at)
	if err != nil {
		t.Fatal(err)
	}
	eng.TenantID = tenant
	if err := NewEngagementRepository(pool).Create(ctx, eng); err != nil {
		t.Fatal(err)
	}
	store := NewReconRunStore(pool)
	n := func(v int) *int { return &v }
	finished := at.Add(time.Minute)
	runs := []recon.Run{
		{ID: "nothing-reported", ResultCount: 0, ObservedCount: n(0), Status: recon.StatusSucceeded},
		{ID: "all-out-of-scope", ResultCount: 0, ObservedCount: n(3), Status: recon.StatusSucceeded},
		{ID: "some-in-scope", ResultCount: 2, ObservedCount: n(5), Status: recon.StatusSucceeded},
		{ID: "failed", Status: recon.StatusFailed, Stage: "run", Error: "tool unavailable"},
	}
	for i := range runs {
		runs[i].EngagementID, runs[i].Tool, runs[i].Target, runs[i].StartedAt, runs[i].FinishedAt = eng.ID, "subfinder", "example.com", at, &finished
		// Every run is first stored while running, so the terminal write goes through the upsert.
		running := runs[i]
		running.Status, running.FinishedAt, running.ObservedCount, running.ResultCount, running.Error = recon.StatusRunning, nil, nil, 0, ""
		if err := store.Save(ctx, running); err != nil {
			t.Fatalf("save running %s: %v", runs[i].ID, err)
		}
		if err := store.Save(ctx, runs[i]); err != nil {
			t.Fatalf("save %s: %v", runs[i].ID, err)
		}
	}
	// A row written by a binary that predates observed_count. recon_runs forces row-level security, so
	// the raw insert binds the tenant as every writer must.
	if err := WithTenant(ctx, pool, tenant.String(), func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `INSERT INTO recon_runs(id,engagement_id,tool,target,status,result_count,started_at,finished_at)
			VALUES ('legacy-empty',$1,'subfinder','example.com','succeeded',0,$2,$3)`, eng.ID.String(), at, finished)
		return err
	}); err != nil {
		t.Fatal(err)
	}

	reader := NewReconRunStore(pool)
	want := map[shared.ID]*int{"nothing-reported": n(0), "all-out-of-scope": n(3), "some-in-scope": n(5), "failed": nil, "legacy-empty": nil}
	listed, err := reader.ListByEngagement(ctx, eng.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(listed) != len(want) {
		t.Fatalf("listed %d runs, want %d", len(listed), len(want))
	}
	for _, run := range listed {
		got, err := reader.Get(ctx, run.ID)
		if err != nil {
			t.Fatal(err)
		}
		for _, r := range []recon.Run{run, got} {
			exp := want[r.ID]
			switch {
			case exp == nil && r.ObservedCount != nil:
				t.Errorf("%s observed=%d, want unrecorded", r.ID, *r.ObservedCount)
			case exp != nil && (r.ObservedCount == nil || *r.ObservedCount != *exp):
				t.Errorf("%s observed=%v, want %d", r.ID, r.ObservedCount, *exp)
			}
		}
	}

	bad := recon.Run{ID: "observed-below-in-scope", EngagementID: eng.ID, Tool: "subfinder", Target: "example.com",
		Status: recon.StatusSucceeded, ResultCount: 3, ObservedCount: n(1), StartedAt: at, FinishedAt: &finished}
	if err := store.Save(ctx, bad); !errors.Is(err, shared.ErrValidation) {
		t.Fatalf("inconsistent counts: err=%v, want ErrValidation", err)
	}
}
