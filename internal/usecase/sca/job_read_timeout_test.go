package sca

import (
	"context"
	"errors"
	"testing"
	"testing/synctest"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/engagement"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/persistence/memory"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

type blockedScanJobReads struct {
	ports.ScanJobStore
	failFirst bool
	reads     int
}

func (s *blockedScanJobReads) GetJob(ctx context.Context, _ string) (ports.ScanJob, error) {
	s.reads++
	if s.failFirst && s.reads == 1 {
		return ports.ScanJob{}, errTransientJobRead
	}
	<-ctx.Done()
	return ports.ScanJob{}, ctx.Err()
}

type blockedLicenseClaim struct{ ports.LeasedJobCompleter }

func (blockedLicenseClaim) VerifyClaim(ctx context.Context, _ string, _ int64) error {
	<-ctx.Done()
	return ctx.Err()
}

func TestScanDeliveryBoundsRequiredReads(t *testing.T) {
	for _, stage := range []string{"contended", "job", "claim", "expired retry", "parent deadline"} {
		t.Run(stage, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				f := newImportedLicenseFixture(t)
				job := f.start(t)
				queued, err := f.queue.Claim(f.ctx, time.Minute, ScanJobKind)
				if err != nil || queued == nil {
					t.Fatalf("claim = %v, err=%v", queued, err)
				}
				f.svc.SetProjectAnalysisCompletionTimeout(250 * time.Millisecond)
				lock := memory.NewRunLock()
				f.svc.SetRunLock(lock)
				f.svc.clock = fakeClock{t: job.StartedAt.Add(time.Hour)}
				if stage == "claim" {
					f.svc.SetAtomicCompletion(f.tx, blockedLicenseClaim{f.queue})
				} else {
					f.svc.jobs = &blockedScanJobReads{ScanJobStore: f.jobs}
				}
				if stage == "contended" {
					f.svc.SetRunLock(&busyRunLock{inner: lock, busy: 1})
				}
				if stage == "expired retry" {
					if err := f.queue.Retry(f.ctx, queued.ID, queued.Fence, 0); err != nil {
						t.Fatal(err)
					}
					queued, err = f.queue.Claim(f.ctx, time.Minute, ScanJobKind)
					if err != nil || queued == nil || queued.Fence <= 1 {
						t.Fatalf("redelivery = %v, err=%v", queued, err)
					}
				}
				parent, want := time.Minute, 250*time.Millisecond
				if stage == "parent deadline" {
					parent, want = 50*time.Millisecond, 50*time.Millisecond
				}
				ctx, cancel := context.WithTimeout(f.ctx, parent)
				defer cancel()
				ctx, claim := ports.WithQueueClaim(ctx, queued.ID, queued.Fence)
				baseline := f.scanEvidenceLinks()
				start := time.Now()
				err = f.svc.RunScanJob(ctx, queued.Payload)
				if !errors.Is(err, context.DeadlineExceeded) || errors.Is(err, ports.ErrRetryable) != (stage != "expired retry") || time.Since(start) != want {
					t.Fatalf("delivery returned after %v with %v", time.Since(start), err)
				}
				if claim.Completed() || f.scanEvidenceLinks() != baseline {
					t.Fatal("a stalled read completed the claim or appended evidence")
				}
				if got, err := f.jobs.GetJob(f.ctx, job.ID); err != nil || got.Status != ports.ScanRunning {
					t.Fatalf("unverified job = %s, err=%v", got.Status, err)
				}
				release, ok, err := lock.TryLock(f.ctx, job.ID)
				if err != nil || !ok {
					t.Fatalf("delivery kept the lease: %v", err)
				}
				release()
			})
		})
	}
}

func TestInlineLicenseBoundsEachStatusRead(t *testing.T) {
	for _, stage := range []string{"first read", "retry"} {
		t.Run(stage, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				f := newImportedLicenseFixture(t)
				job := f.start(t)
				store := &blockedScanJobReads{ScanJobStore: f.jobs, failFirst: stage == "retry"}
				f.svc.jobs = store
				f.svc.SetProjectAnalysisCompletionTimeout(250 * time.Millisecond)
				ctx, cancel := context.WithTimeout(f.ctx, time.Minute)
				defer cancel()
				start := time.Now()
				err := f.svc.runScanJob(ctx, "operator", f.eng.ID, job.StartedAt, ports.AcquireRequest{}, ScanOptions{Mode: ScanModeLicenses}, job)
				if !errors.Is(err, context.DeadlineExceeded) || ctx.Err() != nil || store.reads != 4 || time.Since(start) > 1350*time.Millisecond {
					t.Fatalf("inline job made %d reads in %v, err=%v", store.reads, time.Since(start), err)
				}
				if got, err := f.jobs.GetJob(f.ctx, job.ID); err != nil || got.Status != ports.ScanRunning || got.Error != "" {
					t.Fatalf("unverified inline job = %s (%s), err=%v", got.Status, got.Error, err)
				}
			})
		})
	}
}

type liveTerminalJobStore struct{ ports.ScanJobStore }

func (s liveTerminalJobStore) Save(ctx context.Context, job ports.ScanJob) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return s.ScanJobStore.Save(ctx, job)
}

func TestDeadLetteredScanBoundsRecoveryReads(t *testing.T) {
	for _, stage := range []string{"job", "guidance", "short parent", "parent cancellation"} {
		t.Run(stage, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				f := newImportedLicenseFixture(t)
				job := f.start(t)
				queued, err := f.queue.Claim(f.ctx, time.Minute, ScanJobKind)
				if err != nil || queued == nil {
					t.Fatalf("claim = %v, err=%v", queued, err)
				}
				if err := f.queue.Deadletter(f.ctx, queued.ID, queued.Fence); err != nil {
					t.Fatal(err)
				}
				f.svc.SetRunLock(memory.NewRunLock())
				parent := time.Minute
				if stage == "short parent" {
					parent = 400 * time.Millisecond
				}
				ctx, cancel := context.WithTimeout(f.ctx, parent)
				defer cancel()
				provenance := stalledSweepRun{tamperingRuns: f.runs}
				wantStatus, wantReason, wantTime := ports.ScanFailed, "delivery failed", time.Second
				var wantErr error
				switch stage {
				case "job":
					f.svc.SetProjectAnalysisCompletionTimeout(250 * time.Millisecond)
					f.svc.jobs = &blockedScanJobReads{ScanJobStore: f.jobs}
					wantStatus, wantReason, wantTime, wantErr = ports.ScanRunning, "", 250*time.Millisecond, context.DeadlineExceeded
				case "guidance", "short parent":
					f.svc.jobs = liveTerminalJobStore{f.jobs}
					if stage == "short parent" {
						wantTime = 300 * time.Millisecond
					}
				case "parent cancellation":
					provenance.cancel = cancel
					wantStatus, wantReason, wantTime, wantErr = ports.ScanRunning, "", 0, context.Canceled
				}
				f.svc.SetScanRunProvenance(provenance, f.tx)
				start := time.Now()
				err = f.svc.FailStrandedScanJob(ctx, queued.Payload, errors.New("delivery failed"))
				if !errors.Is(err, wantErr) || time.Since(start) != wantTime || (stage != "parent cancellation" && ctx.Err() != nil) {
					t.Errorf("dead-letter hook returned after %v, err=%v, parent=%v", time.Since(start), err, ctx.Err())
				}
				if got, err := f.jobs.GetJob(f.ctx, job.ID); err != nil || got.Status != wantStatus || got.Error != wantReason {
					t.Fatalf("dead-lettered job = %s (%s), err=%v", got.Status, got.Error, err)
				}
			})
		})
	}
}

type delayedSweepOwner struct {
	ports.EngagementRepository
	delay time.Duration
}

func (s delayedSweepOwner) GetByID(ctx context.Context, id shared.ID) (*engagement.Engagement, error) {
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-time.After(s.delay):
		return s.EngagementRepository.GetByID(ctx, id)
	}
}

func TestSweepStaleScansBoundsCandidateReads(t *testing.T) {
	for _, stage := range []string{"fresh job", "owner", "history after slow owner"} {
		t.Run(stage, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				f := newImportedLicenseFixture(t)
				job := f.start(t)
				f.svc.SetRunLock(memory.NewRunLock())
				f.svc.clock = fakeClock{t: job.StartedAt.Add(time.Hour)}
				switch stage {
				case "fresh job":
					f.svc.jobs = &blockedScanJobReads{ScanJobStore: f.jobs}
				case "owner":
					f.svc.engagements = delayedSweepOwner{f.engagements, time.Minute}
				case "history after slow owner":
					f.svc.engagements = delayedSweepOwner{f.engagements, 500 * time.Millisecond}
					f.svc.SetScanRunProvenance(stalledSweepRun{tamperingRuns: f.runs}, f.tx)
				}
				ctx, cancel := context.WithTimeout(f.ctx, time.Minute)
				defer cancel()
				start := time.Now()
				if n, err := f.svc.SweepStaleScans(ctx, 15*time.Minute); n != 0 || !errors.Is(err, context.DeadlineExceeded) || time.Since(start) != time.Second {
					t.Fatalf("sweep reclaimed %d after %v, err=%v", n, time.Since(start), err)
				}
			})
		})
	}
}
