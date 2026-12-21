package memory

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/recon"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
)

func TestReconRunRepositoryObservedCount(t *testing.T) {
	ctx := context.Background()
	repo := NewReconRunRepository()
	at := time.Date(2026, 12, 15, 9, 0, 0, 0, time.UTC)
	observed := 3
	run := recon.Run{ID: "r1", EngagementID: "e1", Tool: "subfinder", Target: "example.com",
		Status: recon.StatusSucceeded, ObservedCount: &observed, StartedAt: at, FinishedAt: &at}
	if err := repo.Save(ctx, run); err != nil {
		t.Fatal(err)
	}
	observed = 99 // the caller's later mutation must not reach the stored run
	got, err := repo.Get(ctx, "r1")
	if err != nil {
		t.Fatal(err)
	}
	if got.ObservedCount == nil || *got.ObservedCount != 3 {
		t.Fatalf("observed=%v, want 3", got.ObservedCount)
	}
	*got.ObservedCount = 42 // a reader's mutation must not reach the stored run either
	listed, err := repo.ListByEngagement(ctx, "e1")
	if err != nil || len(listed) != 1 || listed[0].ObservedCount == nil || *listed[0].ObservedCount != 3 {
		t.Fatalf("listed=%+v err=%v, want observed 3", listed, err)
	}

	legacy := recon.Run{ID: "r2", EngagementID: "e1", Status: recon.StatusSucceeded, StartedAt: at, FinishedAt: &at}
	if err := repo.Save(ctx, legacy); err != nil {
		t.Fatal(err)
	}
	if got, _ := repo.Get(ctx, "r2"); got.ObservedCount != nil {
		t.Fatalf("legacy run observed=%d, want unrecorded", *got.ObservedCount)
	}

	low := 1
	bad := recon.Run{ID: "r3", EngagementID: "e1", Status: recon.StatusSucceeded, ResultCount: 2, ObservedCount: &low, StartedAt: at, FinishedAt: &at}
	if err := repo.Save(ctx, bad); !errors.Is(err, shared.ErrValidation) {
		t.Fatalf("inconsistent counts: err=%v, want ErrValidation", err)
	}
}
