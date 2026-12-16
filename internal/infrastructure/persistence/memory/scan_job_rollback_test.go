package memory

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

// TestScanJobWritesRollBackWithTheirTransaction pins the scan-job store to the
// transaction it writes in, as the PostgreSQL rows are. A terminal Save that succeeds
// and is followed by a failure before commit must leave the running record, so a
// completion's read-back cannot mistake an uncommitted write for an acknowledgement.
func TestScanJobWritesRollBackWithTheirTransaction(t *testing.T) {
	ctx := shared.WithTenant(context.Background(), "tenant")
	store := NewScanJobStore()
	tx := NewTenantTransactionRunner()
	started := time.Unix(100, 0).UTC()
	running := ports.ScanJob{ID: "job", EngagementID: "assessment", Kind: ports.TargetGit, Target: "repo", Status: ports.ScanRunning, Stage: "sbom", StartedAt: started}
	if err := store.CreateRunning(ctx, running); err != nil {
		t.Fatal(err)
	}
	errAfterWrite := errors.New("transaction failed after the write")
	finished := started.Add(time.Minute)
	terminal := running
	terminal.Status, terminal.Stage, terminal.Progress, terminal.FinishedAt, terminal.Error = ports.ScanFailed, "done", 100, &finished, "boom"

	t.Run("terminal save then failure", func(t *testing.T) {
		err := tx.Run(ctx, "tenant", func(txCtx context.Context) error {
			if err := store.Save(txCtx, terminal); err != nil {
				return err
			}
			if got, err := store.GetJob(txCtx, running.ID); err != nil || got.Status != ports.ScanFailed {
				t.Fatalf("write inside the transaction = %+v, %v; want it visible before commit", got, err)
			}
			return errAfterWrite
		})
		if !errors.Is(err, errAfterWrite) {
			t.Fatalf("transaction error = %v, want %v", err, errAfterWrite)
		}
		got, err := store.GetJob(ctx, running.ID)
		if err != nil {
			t.Fatal(err)
		}
		if got.Status != ports.ScanRunning || got.Stage != "sbom" || got.FinishedAt != nil || got.Error != "" {
			t.Fatalf("job after the rolled-back terminal save = %+v, want the running record", got)
		}
	})

	t.Run("new jobs and the latest pointer", func(t *testing.T) {
		err := tx.Run(ctx, "tenant", func(txCtx context.Context) error {
			created := ports.ScanJob{ID: "job-created", EngagementID: "other-assessment", Kind: ports.TargetGit, Target: "repo", Status: ports.ScanRunning, StartedAt: started}
			if err := store.CreateRunning(txCtx, created); err != nil {
				return err
			}
			saved := ports.ScanJob{ID: "job-saved", EngagementID: "assessment", Kind: ports.TargetGit, Target: "repo", Status: ports.ScanRunning, StartedAt: started}
			if err := store.Save(txCtx, saved); err != nil {
				return err
			}
			return errAfterWrite
		})
		if !errors.Is(err, errAfterWrite) {
			t.Fatalf("transaction error = %v, want %v", err, errAfterWrite)
		}
		for _, id := range []string{"job-created", "job-saved"} {
			if _, err := store.GetJob(ctx, id); !errors.Is(err, shared.ErrNotFound) {
				t.Fatalf("job %s after rollback: err = %v, want not found", id, err)
			}
		}
		if _, err := store.LatestForEngagement(ctx, "other-assessment"); !errors.Is(err, shared.ErrNotFound) {
			t.Fatalf("latest for a rolled-back engagement: err = %v, want not found", err)
		}
		latest, err := store.LatestForEngagement(ctx, "assessment")
		if err != nil || latest.ID != running.ID {
			t.Fatalf("latest after rollback = %+v, %v; want %s", latest, err, running.ID)
		}
	})

	t.Run("committed terminal save", func(t *testing.T) {
		if err := tx.Run(ctx, "tenant", func(txCtx context.Context) error { return store.Save(txCtx, terminal) }); err != nil {
			t.Fatal(err)
		}
		got, err := store.GetJob(ctx, running.ID)
		if err != nil {
			t.Fatal(err)
		}
		if got.Status != ports.ScanFailed || got.FinishedAt == nil || !got.FinishedAt.Equal(finished) {
			t.Fatalf("job after the committed terminal save = %+v, want failed at %s", got, finished)
		}
	})
}
