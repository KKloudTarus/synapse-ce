package sca

import (
	"context"
	"errors"
	"testing"
	"testing/synctest"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/scanrun"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/persistence/memory"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

// sweepRaceJobStore lets a stale-scan sweep enumerate a running job and then changes
// what the sweep finds under the lock: completeAfterList finishes the job right after
// it is listed, and readErr makes every GetJob fail.
type sweepRaceJobStore struct {
	*fakeJobStore
	completeAfterList bool
	readErr           error
}

func (s *sweepRaceJobStore) ListStaleRunning(ctx context.Context, olderThan time.Time, limit int) ([]ports.StaleScanJob, error) {
	stale, err := s.fakeJobStore.ListStaleRunning(ctx, olderThan, limit)
	if err != nil || !s.completeAfterList {
		return stale, err
	}
	for _, candidate := range stale {
		done := candidate.Job
		finished := done.StartedAt.Add(time.Minute)
		done.Status, done.Stage, done.Progress, done.FinishedAt = ports.ScanSucceeded, "done", 100, &finished
		if err := s.Save(ctx, done); err != nil {
			return nil, err
		}
	}
	return stale, nil
}

func (s *sweepRaceJobStore) GetJob(ctx context.Context, id string) (ports.ScanJob, error) {
	if s.readErr != nil {
		return ports.ScanJob{}, s.readErr
	}
	return s.fakeJobStore.GetJob(ctx, id)
}

// TestSweepStaleScansFinalizesOnlyAFreshRunningRecord pins the sweeper to the record it
// reads under the run lock. A completion that commits between enumeration and the lock
// must survive even when the fresh read fails, and an unreadable candidate is reported
// and skipped, never finalized from the enumerated copy.
func TestSweepStaleScansFinalizesOnlyAFreshRunningRecord(t *testing.T) {
	errRead := errors.New("scan job store temporarily unavailable")
	for _, tc := range []struct {
		name       string
		complete   bool
		readErr    error
		wantStatus ports.ScanStatus
		wantErr    bool
	}{
		{name: "completed after listing, fresh read succeeds", complete: true, wantStatus: ports.ScanSucceeded},
		{name: "completed after listing, fresh read fails", complete: true, readErr: errRead, wantStatus: ports.ScanSucceeded, wantErr: true},
		{name: "still running, fresh read fails", readErr: errRead, wantStatus: ports.ScanRunning, wantErr: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			inner := newFakeJobStore()
			stale := ports.ScanJob{ID: "job-stale", EngagementID: "e1", Status: ports.ScanRunning, Stage: "sbom", StartedAt: time.Unix(1000, 0).UTC()}
			if err := inner.Save(ctx, stale); err != nil {
				t.Fatal(err)
			}
			jobs := &sweepRaceJobStore{fakeJobStore: inner, completeAfterList: tc.complete, readErr: tc.readErr}
			svc := newAsyncSvc(&fakeEngRepo{eng: engagementWithScope(t, "myrepo")}, fakeClock{t: time.Unix(10000, 0).UTC()}, &fakeAcquirer{dir: "/tmp/ws"}, &fakeAudit{}, &fakeDetector{}, jobs, fakeIDs{})
			svc.SetRunLock(memory.NewRunLock())

			n, err := svc.SweepStaleScans(ctx, 5*time.Minute)
			if n != 0 {
				t.Fatalf("reclaimed = %d, want 0", n)
			}
			if tc.wantErr {
				if !errors.Is(err, errRead) {
					t.Fatalf("sweep error = %v, want the unreadable candidate reported", err)
				}
			} else if err != nil {
				t.Fatalf("sweep error = %v, want nil", err)
			}
			got, err := inner.GetJob(ctx, stale.ID)
			if err != nil {
				t.Fatal(err)
			}
			if got.Status != tc.wantStatus || got.Stage == "swept" {
				t.Fatalf("job after the sweep = %s at stage %q, want %s and never swept", got.Status, got.Stage, tc.wantStatus)
			}
		})
	}
}

type stalledSweepRun struct {
	*tamperingRuns
	header   bool
	sealedAt time.Time
	cancel   context.CancelFunc
}

func (s stalledSweepRun) GetScanRun(ctx context.Context, _ shared.ID, _ string) (scanrun.ScanRun, error) {
	if s.header {
		time.Sleep(100 * time.Millisecond) // Virtual time spent before the header fallback.
		return scanrun.ScanRun{}, errTransientJobRead
	}
	if s.cancel != nil {
		s.cancel()
	}
	<-ctx.Done()
	return scanrun.ScanRun{}, ctx.Err()
}

func (s stalledSweepRun) NativeScanRunSealedAt(ctx context.Context, _ shared.ID, _ string) (time.Time, error) {
	if !s.sealedAt.IsZero() {
		return s.sealedAt, ctx.Err()
	}
	<-ctx.Done()
	return time.Time{}, ctx.Err()
}

type stalledDeliveryStatus struct {
	*memory.JobQueue
}

func (q stalledDeliveryStatus) JobStatus(ctx context.Context, _ string) (ports.JobStatus, error) {
	<-ctx.Done()
	return ports.JobStatus{}, ctx.Err()
}

func TestSweepStaleScansBoundsUnsealedDeliveryRead(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newImportedLicenseFixture(t)
		f.svc.timeout = 10 * time.Minute
		f.svc.SetProjectAnalysisCompletionTimeout(10 * time.Minute)
		f.svc.SetRunLock(memory.NewRunLock())
		job := f.start(t)
		f.svc.SetAtomicCompletion(f.tx, stalledDeliveryStatus{f.queue})
		f.svc.clock = fakeClock{t: job.StartedAt.Add(16 * time.Minute)}
		start := time.Now()
		if n, err := f.svc.SweepStaleScans(t.Context(), 15*time.Minute); n != 0 || !errors.Is(err, context.DeadlineExceeded) || time.Since(start) != time.Second {
			t.Fatalf("blocked status sweep reclaimed %d after %v, err=%v", n, time.Since(start), err)
		}
		f.svc.clock = fakeClock{t: job.StartedAt.Add(21 * time.Minute)}
		start = time.Now()
		if n, err := f.svc.SweepStaleScans(t.Context(), 15*time.Minute); n != 1 || err != nil || time.Since(start) != 0 {
			t.Fatalf("expired status sweep reclaimed %d after %v, err=%v", n, time.Since(start), err)
		}
	})
}

func TestSweepStaleScansSkipsFullImportProvenance(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newImportedLicenseFixture(t)
		job, err := f.svc.StartScanWithOptions(f.ctx, "operator", f.eng.ID, ports.AcquireRequest{}, ScanOptions{Mode: ScanModeFull})
		if err != nil {
			t.Fatal(err)
		}
		f.svc.SetRunLock(memory.NewRunLock())
		f.svc.clock = fakeClock{t: job.StartedAt.Add(16 * time.Minute)}
		f.svc.SetScanRunProvenance(stalledSweepRun{tamperingRuns: f.runs}, f.tx)
		start := time.Now()
		if n, err := f.svc.SweepStaleScans(t.Context(), 15*time.Minute); n != 1 || err != nil || time.Since(start) != 0 {
			t.Fatalf("full import sweep reclaimed %d after %v, err=%v", n, time.Since(start), err)
		}
		got, err := f.jobs.GetJob(f.ctx, job.ID)
		if err != nil || got.Status != ports.ScanFailed || got.Error != strandedScanReasonDefault {
			t.Fatalf("full import = %s (%q), err=%v", got.Status, got.Error, err)
		}
	})
}

func TestSweepStaleScansBoundsProvenanceReads(t *testing.T) {
	for _, stage := range []string{"run", "header", "expired seal", "recent seal", "parent cancellation"} {
		t.Run(stage, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				f := newImportedLicenseFixture(t)
				first := f.start(t)
				next := ports.ScanJob{ID: "later", EngagementID: first.EngagementID, Kind: "ci-import", Target: "ci", Status: ports.ScanRunning, StartedAt: first.StartedAt.Add(time.Second)}
				if err := f.jobs.CreateRunning(f.ctx, next); err != nil {
					t.Fatal(err)
				}
				lock := memory.NewRunLock()
				f.svc.SetRunLock(lock)
				f.svc.clock = fakeClock{t: first.StartedAt.Add(time.Hour)}
				ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
				defer cancel()
				store := stalledSweepRun{tamperingRuns: f.runs, header: stage == "header"}
				wantCount, wantErr := 1, context.DeadlineExceeded
				wantFirst, wantNext := ports.ScanRunning, ports.ScanFailed
				switch stage {
				case "expired seal":
					store.sealedAt = first.StartedAt
					wantCount, wantErr, wantFirst = 2, nil, ports.ScanFailed
				case "recent seal":
					store.sealedAt = f.svc.clock.Now()
				case "parent cancellation":
					store.cancel = cancel
					wantCount, wantErr, wantNext = 0, context.Canceled, ports.ScanRunning
				}
				f.svc.SetScanRunProvenance(store, f.tx)
				start := time.Now()
				n, err := f.svc.SweepStaleScans(ctx, 5*time.Minute)
				if n != wantCount || !errors.Is(err, wantErr) || time.Since(start) > time.Second {
					t.Fatalf("sweep reclaimed %d after %v, err=%v", n, time.Since(start), err)
				}
				for id, want := range map[string]ports.ScanStatus{first.ID: wantFirst, next.ID: wantNext} {
					job, err := f.jobs.GetJob(f.ctx, id)
					if err != nil || job.Status != want {
						t.Fatalf("job %s = %s, want %s, err=%v", id, job.Status, want, err)
					}
				}
				release, ok, err := lock.TryLock(f.ctx, first.ID)
				if err != nil || !ok {
					t.Fatalf("stalled job lease still held: %v", err)
				}
				release()
			})
		})
	}
}
