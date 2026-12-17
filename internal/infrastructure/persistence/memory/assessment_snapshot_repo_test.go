package memory

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/assessmentcycle"
	"github.com/KKloudTarus/synapse-ce/internal/domain/assessmentsnapshot"
	"github.com/KKloudTarus/synapse-ce/internal/domain/scanrun"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
)

func TestAssessmentSnapshotReadsOnlySeeOwnPendingWrites(t *testing.T) {
	ctx := context.Background()
	repo := NewAssessmentSnapshotRepository()
	snapshot := func(tenant, id shared.ID) *assessmentsnapshot.Snapshot {
		t.Helper()
		item, err := assessmentsnapshot.NewFinalized(tenant, id, "cycle", "assessment",
			assessmentsnapshot.Boundary{Kind: assessmentcycle.BoundaryStandalone}, id.String(), "operator", time.Unix(100, 0),
			[]assessmentsnapshot.SelectedRun{{ID: id.String(), ManifestHash: strings.Repeat("a", 64), Provenance: scanrun.ProvenanceLegacy, TerminalStatus: scanrun.StatusUnknown}})
		if err != nil {
			t.Fatal(err)
		}
		return item
	}
	for _, tenant := range []shared.ID{"tenant", "other"} {
		if _, _, err := repo.CreateFinalizedCAS(ctx, snapshot(tenant, "first"), 0); err != nil {
			t.Fatal(err)
		}
	}
	check := func(reader context.Context, tenant, want shared.ID, count int) {
		t.Helper()
		current, pointer, err := repo.GetDefault(reader, tenant, "assessment")
		if err != nil || pointer.SnapshotID != want || current.ID != want || current.Lifecycle != assessmentsnapshot.LifecycleFinalized {
			t.Fatalf("tenant %s default=%+v err=%v, want %s", tenant, pointer, err, want)
		}
		history, err := repo.ListByAssessment(reader, tenant, "assessment")
		if err != nil || len(history) != count {
			t.Fatalf("tenant %s history=%d err=%v, want %d", tenant, len(history), err, count)
		}
		for _, lookup := range []func() (*assessmentsnapshot.Snapshot, error){
			func() (*assessmentsnapshot.Snapshot, error) { return repo.Get(reader, tenant, "second") },
			func() (*assessmentsnapshot.Snapshot, error) {
				return repo.GetByRequestKey(reader, tenant, "assessment", "second")
			},
		} {
			item, err := lookup()
			if count == 1 && !errors.Is(err, shared.ErrNotFound) || count == 2 && (err != nil || item.ID != want) {
				t.Fatalf("tenant %s second snapshot=%+v err=%v", tenant, item, err)
			}
		}
	}
	abort := errors.New("rollback")
	for _, outcome := range []error{abort, nil} {
		err := NewTenantTransactionRunner().Run(ctx, "tenant", func(txCtx context.Context) error {
			if _, _, err := repo.CreateFinalizedCAS(txCtx, snapshot("tenant", "second"), 1); err != nil {
				return err
			}
			check(txCtx, "tenant", "second", 2)
			check(ctx, "tenant", "first", 1)
			if outcome != nil {
				check(ctx, "other", "first", 1)
				if _, _, err := repo.CreateFinalizedCAS(ctx, snapshot("other", "second"), 1); err != nil {
					t.Fatalf("independent tenant write: %v", err)
				}
			}
			check(ctx, "other", "second", 2)
			if _, _, err := repo.CreateFinalizedCAS(ctx, snapshot("tenant", "second"), 1); !errors.Is(err, shared.ErrConflict) {
				t.Fatalf("foreign write saw pending request: %v", err)
			}
			return outcome
		})
		if !errors.Is(err, outcome) {
			t.Fatal(err)
		}
		if outcome != nil {
			check(ctx, "tenant", "first", 1)
		} else {
			check(ctx, "tenant", "second", 2)
		}
		check(ctx, "other", "second", 2)
	}
}
