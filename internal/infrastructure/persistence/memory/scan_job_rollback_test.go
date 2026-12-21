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

// TestScanJobRunningSlotStaysReservedUntilCommit holds the engagement's running
// slot while a running job's move to a terminal state is uncommitted, as the
// locked PostgreSQL row does. Another context cannot admit a second running job in
// that window, so a rollback never leaves two running jobs for one engagement.
func TestScanJobRunningSlotStaysReservedUntilCommit(t *testing.T) {
	ctx := shared.WithTenant(context.Background(), "tenant")
	started := time.Unix(100, 0).UTC()
	finished := started.Add(time.Minute)
	errAfterWrite := errors.New("transaction failed after the write")
	jobA := ports.ScanJob{ID: "job-a", EngagementID: "assessment", Kind: ports.TargetGit, Target: "repo", Status: ports.ScanRunning, Stage: "sbom", StartedAt: started}
	jobB := ports.ScanJob{ID: "job-b", EngagementID: "assessment", Kind: ports.TargetGit, Target: "repo", Status: ports.ScanRunning, StartedAt: started.Add(time.Second)}
	terminalA := jobA
	terminalA.Status, terminalA.Stage, terminalA.Progress, terminalA.FinishedAt = ports.ScanSucceeded, "done", 100, &finished

	tests := []struct {
		name string
		// sameTx admits B inside A's transaction instead of from an independent context.
		sameTx bool
		fail   bool
		// wantInside is the admission error for B while A's transaction is open.
		wantInside error
		wantA      ports.ScanStatus
		// wantB is the error GetJob returns for B after the transaction ends.
		wantB error
		// wantAfter is the admission error for B once the transaction has ended.
		wantAfter error
	}{
		{name: "independent admission before rollback", fail: true, wantInside: shared.ErrConflict, wantA: ports.ScanRunning, wantB: shared.ErrNotFound, wantAfter: shared.ErrConflict},
		{name: "independent admission before commit", wantInside: shared.ErrConflict, wantA: ports.ScanSucceeded, wantB: shared.ErrNotFound, wantAfter: nil},
		{name: "same transaction admission rolls back with it", sameTx: true, fail: true, wantInside: nil, wantA: ports.ScanRunning, wantB: shared.ErrNotFound, wantAfter: shared.ErrConflict},
		{name: "same transaction admission commits with it", sameTx: true, wantInside: nil, wantA: ports.ScanSucceeded, wantB: nil, wantAfter: shared.ErrConflict},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			store := NewScanJobStore()
			tx := NewTenantTransactionRunner()
			if err := store.CreateRunning(ctx, jobA); err != nil {
				t.Fatal(err)
			}
			err := tx.Run(ctx, "tenant", func(txCtx context.Context) error {
				if err := store.Save(txCtx, terminalA); err != nil {
					return err
				}
				admitCtx := ctx
				if tc.sameTx {
					admitCtx = txCtx
				}
				if err := store.CreateRunning(admitCtx, jobB); !errors.Is(err, tc.wantInside) {
					t.Fatalf("admission inside the open transaction: err = %v, want %v", err, tc.wantInside)
				}
				if tc.fail {
					return errAfterWrite
				}
				return nil
			})
			if tc.fail && !errors.Is(err, errAfterWrite) {
				t.Fatalf("transaction error = %v, want %v", err, errAfterWrite)
			}
			if !tc.fail && err != nil {
				t.Fatal(err)
			}
			gotA, err := store.GetJob(ctx, jobA.ID)
			if err != nil || gotA.Status != tc.wantA {
				t.Fatalf("job A after the transaction = %+v, %v; want status %s", gotA, err, tc.wantA)
			}
			gotB, err := store.GetJob(ctx, jobB.ID)
			if !errors.Is(err, tc.wantB) {
				t.Fatalf("job B after the transaction = %+v, err %v; want %v", gotB, err, tc.wantB)
			}
			if tc.wantB == nil && gotB.Status != ports.ScanRunning {
				t.Fatalf("job B after the transaction = %+v, want running", gotB)
			}
			running := 0
			for _, id := range []string{jobA.ID, jobB.ID} {
				if job, err := store.GetJob(ctx, id); err == nil && job.Status == ports.ScanRunning {
					running++
				}
			}
			if running > 1 {
				t.Fatalf("running jobs for one engagement = %d, want at most 1", running)
			}
			if tc.wantB != nil {
				if err := store.CreateRunning(ctx, jobB); !errors.Is(err, tc.wantAfter) {
					t.Fatalf("admission after the transaction: err = %v, want %v", err, tc.wantAfter)
				}
			}
			if len(store.pending) != 0 || len(store.locks) != 0 {
				t.Fatalf("pending writes %v and locks %v after the transaction, want none", store.pending, store.locks)
			}
		})
	}
}

// TestScanJobUncommittedWriteStaysPrivate keeps a transaction's scan-job write
// out of every other context until commit, as an uncommitted PostgreSQL row is.
// An independent reader sees the committed record while the transaction is open,
// an independent write to the locked job is rejected, and a write that returned
// success survives the other transaction's rollback.
func TestScanJobUncommittedWriteStaysPrivate(t *testing.T) {
	ctx := shared.WithTenant(context.Background(), "tenant")
	started := time.Unix(100, 0).UTC()
	finished := started.Add(time.Minute)
	errAfterWrite := errors.New("transaction failed after the write")
	jobA := ports.ScanJob{ID: "job-a", EngagementID: "assessment", Kind: ports.TargetGit, Target: "repo", Status: ports.ScanRunning, Stage: "sbom", StartedAt: started}
	terminalA := jobA
	terminalA.Status, terminalA.Stage, terminalA.Progress, terminalA.FinishedAt = ports.ScanSucceeded, "done", 100, &finished
	progressA := jobA
	progressA.Stage, progressA.Progress = "vulnerabilities", 40
	other := ports.ScanJob{ID: "job-other", EngagementID: "other-assessment", Kind: ports.TargetGit, Target: "repo", Status: ports.ScanRunning, Stage: "sbom", StartedAt: started}
	progressOther := other
	progressOther.Stage, progressOther.Progress = "vulnerabilities", 40

	tests := []struct {
		name  string
		fail  bool
		wantA ports.ScanJob
	}{
		{name: "rollback", fail: true, wantA: jobA},
		{name: "commit", wantA: terminalA},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			store := NewScanJobStore()
			tx := NewTenantTransactionRunner()
			for _, job := range []ports.ScanJob{jobA, other} {
				if err := store.CreateRunning(ctx, job); err != nil {
					t.Fatal(err)
				}
			}
			err := tx.Run(ctx, "tenant", func(txCtx context.Context) error {
				if err := store.Save(txCtx, terminalA); err != nil {
					return err
				}
				if got, err := store.GetJob(txCtx, jobA.ID); err != nil || got.Status != ports.ScanSucceeded {
					t.Fatalf("own read inside the transaction = %+v, %v; want succeeded", got, err)
				}
				if got, err := store.GetJob(ctx, jobA.ID); err != nil || got.Status != ports.ScanRunning || got.Stage != "sbom" {
					t.Fatalf("independent read before commit = %+v, %v; want the committed running record", got, err)
				}
				if got, err := store.LatestForEngagement(ctx, "assessment"); err != nil || got.ID != jobA.ID || got.Status != ports.ScanRunning {
					t.Fatalf("independent latest before commit = %+v, %v; want the committed running record", got, err)
				}
				if stale, err := store.ListStaleRunning(ctx, finished, 0); err != nil || len(stale) != 2 {
					t.Fatalf("independent stale list before commit = %+v, %v; want both running records", stale, err)
				}
				if err := store.Save(ctx, progressA); !errors.Is(err, shared.ErrConflict) {
					t.Fatalf("independent save of the locked job: err = %v, want %v", err, shared.ErrConflict)
				}
				if err := store.Save(ctx, progressOther); err != nil {
					t.Fatalf("independent save of an unlocked job: %v", err)
				}
				if tc.fail {
					return errAfterWrite
				}
				return nil
			})
			if tc.fail && !errors.Is(err, errAfterWrite) {
				t.Fatalf("transaction error = %v, want %v", err, errAfterWrite)
			}
			if !tc.fail && err != nil {
				t.Fatal(err)
			}
			gotA, err := store.GetJob(ctx, jobA.ID)
			if err != nil || gotA.Status != tc.wantA.Status || gotA.Stage != tc.wantA.Stage {
				t.Fatalf("job A after the transaction = %+v, %v; want status %s at stage %s", gotA, err, tc.wantA.Status, tc.wantA.Stage)
			}
			gotOther, err := store.GetJob(ctx, other.ID)
			if err != nil || gotOther.Stage != progressOther.Stage || gotOther.Progress != progressOther.Progress {
				t.Fatalf("acknowledged independent update after the transaction = %+v, %v; want stage %s", gotOther, err, progressOther.Stage)
			}
			if len(store.pending) != 0 || len(store.locks) != 0 {
				t.Fatalf("pending writes %v and locks %v after the transaction, want none", store.pending, store.locks)
			}
			// Once the transaction has ended the job is no longer locked. On the
			// rollback path A is still running, and a progress write must succeed and stay.
			if tc.fail {
				if err := store.Save(ctx, progressA); err != nil {
					t.Fatalf("independent save after rollback: %v", err)
				}
				if got, err := store.GetJob(ctx, jobA.ID); err != nil || got.Stage != progressA.Stage {
					t.Fatalf("job A after the acknowledged save = %+v, %v; want stage %s", got, err, progressA.Stage)
				}
			}
		})
	}
}

// TestScanJobLatestFollowsStartedAtAcrossCommitOrder keeps the latest-job
// pointer ordered by start time, as the PostgreSQL latest queries order by
// started_at descending. A transaction admits A at 100. Before it commits, an
// independent ci-import admission B is committed on the same engagement. After
// A commits, the single and batched latest reads must name whichever job started
// last, and agree with the project-analysis read.
func TestScanJobLatestFollowsStartedAtAcrossCommitOrder(t *testing.T) {
	ctx := shared.WithTenant(context.Background(), "tenant")
	const engagement = shared.ID("assessment")
	jobA := ports.ScanJob{ID: "job-a", EngagementID: engagement.String(), Kind: ports.TargetGit, Target: "repo", Status: ports.ScanRunning, Stage: "sbom", StartedAt: time.Unix(100, 0).UTC()}

	tests := []struct {
		name    string
		startB  int64
		wantTx  string
		wantEnd string
	}{
		{name: "independent admission started later", startB: 200, wantTx: "job-b", wantEnd: "job-b"},
		{name: "independent admission started earlier", startB: 50, wantTx: "job-a", wantEnd: "job-a"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			store := NewScanJobStore()
			tx := NewTenantTransactionRunner()
			jobB := ports.ScanJob{ID: "job-b", EngagementID: engagement.String(), Kind: "ci-import", Target: "sbom.json", Status: ports.ScanRunning, Stage: "import", StartedAt: time.Unix(tc.startB, 0).UTC()}
			err := tx.Run(ctx, "tenant", func(txCtx context.Context) error {
				if err := store.CreateRunning(txCtx, jobA); err != nil {
					return err
				}
				if err := store.CreateRunning(ctx, jobB); err != nil {
					t.Fatalf("independent ci-import admission: %v", err)
				}
				if got, err := store.LatestForEngagement(ctx, engagement); err != nil || got.ID != jobB.ID {
					t.Fatalf("independent latest before commit = %+v, %v; want %s", got, err, jobB.ID)
				}
				if got, err := store.LatestForEngagement(txCtx, engagement); err != nil || got.ID != tc.wantTx {
					t.Fatalf("transaction's latest before commit = %+v, %v; want %s", got, err, tc.wantTx)
				}
				return nil
			})
			if err != nil {
				t.Fatal(err)
			}
			single, err := store.LatestForEngagement(ctx, engagement)
			if err != nil || single.ID != tc.wantEnd {
				t.Fatalf("LatestForEngagement after commit = %+v, %v; want %s", single, err, tc.wantEnd)
			}
			batch, err := store.LatestForEngagements(ctx, []shared.ID{engagement})
			if err != nil || batch[engagement].ID != tc.wantEnd {
				t.Fatalf("LatestForEngagements after commit = %+v, %v; want %s", batch, err, tc.wantEnd)
			}
			analysis, err := store.LatestProjectAnalysisForEngagement(ctx, engagement)
			if err != nil || analysis.ID != tc.wantEnd {
				t.Fatalf("LatestProjectAnalysisForEngagement after commit = %+v, %v; want %s", analysis, err, tc.wantEnd)
			}
			batchAnalysis, err := store.LatestProjectAnalysisForEngagements(ctx, []shared.ID{engagement})
			if err != nil || batchAnalysis[engagement].ID != tc.wantEnd {
				t.Fatalf("LatestProjectAnalysisForEngagements after commit = %+v, %v; want %s", batchAnalysis, err, tc.wantEnd)
			}
		})
	}
}

// TestScanJobLatestIgnoresAnOlderAdmissionOutsideATransaction applies the same
// start-time order to admissions made outside any transaction. An admission that
// started before the current latest does not take the pointer, and one with the
// same start time still does.
func TestScanJobLatestIgnoresAnOlderAdmissionOutsideATransaction(t *testing.T) {
	ctx := shared.WithTenant(context.Background(), "tenant")
	const engagement = shared.ID("assessment")
	store := NewScanJobStore()
	admit := func(id string, started int64) {
		t.Helper()
		job := ports.ScanJob{ID: id, EngagementID: engagement.String(), Kind: "ci-import", Target: "sbom.json", Status: ports.ScanRunning, Stage: "import", StartedAt: time.Unix(started, 0).UTC()}
		if err := store.CreateRunning(ctx, job); err != nil {
			t.Fatal(err)
		}
	}
	steps := []struct {
		id      string
		started int64
		want    string
	}{
		{id: "job-b", started: 200, want: "job-b"},
		{id: "job-c", started: 100, want: "job-b"},
		{id: "job-d", started: 200, want: "job-d"},
	}
	for _, step := range steps {
		admit(step.id, step.started)
		if got, err := store.LatestForEngagement(ctx, engagement); err != nil || got.ID != step.want {
			t.Fatalf("latest after admitting %s at %d = %+v, %v; want %s", step.id, step.started, got, err, step.want)
		}
		batch, err := store.LatestForEngagements(ctx, []shared.ID{engagement})
		if err != nil || batch[engagement].ID != step.want {
			t.Fatalf("batched latest after admitting %s = %+v, %v; want %s", step.id, batch, err, step.want)
		}
	}
}
