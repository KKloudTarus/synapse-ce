package sca

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/aftercommit"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

// fakeLeasedQueue acknowledges a claim inside a fake transaction; a rolled-back transaction undoes it.
type fakeLeasedQueue struct {
	fenceOnly int
	err       error
	pending   int
	done      int
	attempts  int
}

func (q *fakeLeasedQueue) VerifyClaim(context.Context, string, int64) error { return q.err }

func (q *fakeLeasedQueue) Complete(ctx context.Context, id string, fence int64) error {
	q.fenceOnly++
	return q.CompleteLeased(ctx, id, fence)
}

func (q *fakeLeasedQueue) CompleteLeased(context.Context, string, int64) error {
	q.attempts++
	if q.err != nil {
		return q.err
	}
	q.pending++
	return nil
}

// fakeTx commits the queue acknowledgement only when fn succeeds, and snapshots the job store so a
// rollback restores it.
type fakeTx struct {
	queue *fakeLeasedQueue
	jobs  *fakeJobStore
	runs  int
}

func (r *fakeTx) Run(ctx context.Context, _ shared.ID, fn func(context.Context) error) error {
	r.runs++
	r.jobs.mu.Lock()
	snapshot := map[string]ports.ScanJob{}
	for k, v := range r.jobs.jobs {
		snapshot[k] = v
	}
	r.jobs.mu.Unlock()
	if err := fn(ctx); err != nil {
		r.queue.pending = 0
		r.jobs.mu.Lock()
		r.jobs.jobs = snapshot
		r.jobs.mu.Unlock()
		return err
	}
	r.queue.done += r.queue.pending
	r.queue.pending = 0
	return nil
}

type deferringRecorder struct {
	err             error
	waitForDeadline bool
	called          int
	deferred        int
	compensated     int
}

func (r *deferringRecorder) RecordProjectAnalysis(ctx context.Context, _ shared.ID, _ string, _ time.Time, _ *ScanResult) error {
	r.called++
	aftercommit.OnRollback(ctx, func(context.Context) { r.compensated++ })
	aftercommit.Do(ctx, func(context.Context) { r.deferred++ })
	if r.waitForDeadline {
		<-ctx.Done()
		return ctx.Err()
	}
	return r.err
}

func atomicFixture(t *testing.T, recorder *deferringRecorder, queueErr error) (*Service, *fakeJobStore, *fakeLeasedQueue, *fakeTx) {
	t.Helper()
	repo := &fakeEngRepo{eng: engagementWithScope(t, "myrepo")}
	jobs := newFakeJobStore()
	svc := newAsyncSvc(repo, fakeClock{t: time.Unix(0, 0).UTC()}, &fakeAcquirer{dir: "/tmp/ws"}, &fakeAudit{}, &fakeDetector{}, jobs, fakeIDs{})
	if recorder != nil {
		svc.SetProjectAnalysisRecorder(recorder)
	}
	queue := &fakeLeasedQueue{err: queueErr}
	tx := &fakeTx{queue: queue, jobs: jobs}
	svc.SetAtomicCompletion(tx, queue)
	return svc, jobs, queue, tx
}

func runAtomic(t *testing.T, svc *Service, jobs *fakeJobStore, project bool) (ports.ScanJob, ports.QueueClaim) {
	t.Helper()
	final, claim, err := runAtomicErr(t, svc, jobs, project)
	if err != nil {
		t.Fatalf("runScanJob: %v", err)
	}
	return final, claim
}

func runAtomicErr(t *testing.T, svc *Service, jobs *fakeJobStore, project bool) (ports.ScanJob, ports.QueueClaim, error) {
	t.Helper()
	job := ports.ScanJob{ID: "job-1", EngagementID: "e1", Target: "myrepo", Kind: ports.TargetLocal, Status: ports.ScanRunning, StartedAt: time.Unix(0, 0).UTC()}
	if err := jobs.Save(context.Background(), job); err != nil {
		t.Fatal(err)
	}
	ctx, claim := ports.WithQueueClaim(shared.WithTenant(context.Background(), shared.DefaultTenant), "queue-1", 7)
	runErr := svc.runScanJob(ctx, "operator", "e1", time.Unix(0, 0).UTC(), ports.AcquireRequest{Kind: "local", Value: "myrepo"}, ScanOptions{Mode: ScanModeFull, ProjectAnalysis: project}, job)
	final, err := jobs.LatestForEngagement(context.Background(), "e1")
	if err != nil {
		t.Fatal(err)
	}
	return final, claim, runErr
}

// TestAtomicCompletionCommitsAnalysisJobAndAck (#1559 section 2): a successful Project scan acknowledges
// the queue, publishes the analysis and records the terminal job in one transaction, runs the recorder's
// deferred side effects after it, and tells the worker it completed the job.
func TestAtomicCompletionCommitsAnalysisJobAndAck(t *testing.T) {
	recorder := &deferringRecorder{}
	svc, jobs, queue, tx := atomicFixture(t, recorder, nil)
	final, claim := runAtomic(t, svc, jobs, true)
	if final.Status != ports.ScanSucceeded || queue.done != 1 || tx.runs != 1 || !claim.Completed() {
		t.Fatalf("status=%s done=%d runs=%d completed=%t", final.Status, queue.done, tx.runs, claim.Completed())
	}
	if recorder.called != 1 || recorder.deferred != 1 || recorder.compensated != 0 {
		t.Fatalf("recorder called %d, deferred side effects ran %d, compensations %d", recorder.called, recorder.deferred, recorder.compensated)
	}
}

// TestAtomicCompletionFailsTheScanWhenPublicationFails: a failed publication rolls back with its deferred
// side effects discarded, and a second transaction commits the scan as failed with the same ack.
func TestAtomicCompletionFailsTheScanWhenPublicationFails(t *testing.T) {
	recorder := &deferringRecorder{err: errors.New("snapshot unavailable")}
	svc, jobs, queue, tx := atomicFixture(t, recorder, nil)
	final, claim := runAtomic(t, svc, jobs, true)
	if final.Status != ports.ScanFailed || !strings.Contains(final.Error, "snapshot unavailable") || queue.done != 1 || tx.runs != 2 || queue.fenceOnly != 1 || !claim.Completed() {
		t.Fatalf("status=%s err=%q done=%d runs=%d completed=%t", final.Status, final.Error, queue.done, tx.runs, claim.Completed())
	}
	if recorder.deferred != 0 || recorder.compensated != 1 {
		t.Fatalf("a rolled-back publication ran %d deferred side effects and %d compensations", recorder.deferred, recorder.compensated)
	}
}

// TestAtomicCompletionWritesNothingForALostClaim: a claim reclaimed by another worker commits nothing; the
// job stays running for its new owner and the worker is not told the job completed.
func TestAtomicCompletionWritesNothingForALostClaim(t *testing.T) {
	recorder := &deferringRecorder{}
	svc, jobs, queue, _ := atomicFixture(t, recorder, fmt.Errorf("job queue-1 fence 7: %w", ports.ErrStaleLease))
	final, claim, err := runAtomicErr(t, svc, jobs, true)
	if !errors.Is(err, ports.ErrStaleLease) {
		t.Fatalf("a lost claim must reach the worker as ErrStaleLease so it does not acknowledge the job: %v", err)
	}
	if final.Status != ports.ScanRunning || queue.done != 0 || claim.Completed() || recorder.called != 0 {
		t.Fatalf("status=%s done=%d completed=%t recorder=%d", final.Status, queue.done, claim.Completed(), recorder.called)
	}
}

// TestAtomicCompletionOfAnOrdinaryScan: a scan that is not a Project analysis still commits its terminal
// record and the ack together, without calling the recorder.
func TestAtomicCompletionOfAnOrdinaryScan(t *testing.T) {
	recorder := &deferringRecorder{}
	svc, jobs, queue, _ := atomicFixture(t, recorder, nil)
	final, claim := runAtomic(t, svc, jobs, false)
	if final.Status != ports.ScanSucceeded || queue.done != 1 || !claim.Completed() || recorder.called != 0 {
		t.Fatalf("status=%s done=%d completed=%t recorder=%d", final.Status, queue.done, claim.Completed(), recorder.called)
	}
}

func TestAtomicCompletionReadsBackAnUncertainOutcome(t *testing.T) {
	for _, tc := range []struct {
		name      string
		readFails bool
	}{
		{name: "read-back running"},
		{name: "read-back unavailable", readFails: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newImportedLicenseFixture(t)
			job := f.start(t)
			f.svc.jobs = &failingTerminalSave{ScanJobStore: f.jobs, saves: 1, readFails: tc.readFails}
			final := f.deliver(t, job.ID, delivery{})
			stats, err := f.queue.Stats(f.ctx, ScanJobKind)
			if err != nil || final.Status != ports.ScanRunning || final.FinishedAt != nil || stats.Queued != 1 || stats.Done != 0 {
				t.Fatalf("unconfirmed job = %s, queue %+v, err=%v", final.Status, stats, err)
			}
		})
	}
}

func TestAtomicCompletionWithoutReplayStaysStranded(t *testing.T) {
	f := newImportedLicenseFixture(t)
	job := f.start(t)
	queued, err := f.queue.Claim(f.ctx, time.Minute, ScanJobKind)
	if err != nil || queued == nil {
		t.Fatalf("claim = %v, err=%v", queued, err)
	}
	ctx, claim := ports.WithQueueClaim(f.ctx, queued.ID, queued.Fence)
	store := &failingTerminalSave{ScanJobStore: f.jobs, saves: 1}
	f.svc.jobs = store
	job.Kind = "legacy"
	done, err := f.svc.completeAtomically(ctx, f.eng.ID, job, f.svc.clock.Now(), nil, nil, ScanOptions{}, claim)
	if !store.refusedAll() || done || err != nil || claim.Completed() {
		t.Fatalf("unsupported replay done=%v, acknowledged=%v, err=%v", done, claim.Completed(), err)
	}
}

func TestImportedLicenseCompletionStopsRefundingPersistentWriteFailures(t *testing.T) {
	for _, tc := range []struct {
		name      string
		delay     time.Duration
		readFails bool
	}{
		{name: "read-back running"},
		{name: "read-back unavailable", readFails: true},
		{name: "delayed first claim", delay: time.Minute},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newImportedLicenseFixture(t)
			f.maxAttempts = 1
			job := f.start(t)
			f.svc.clock = fakeClock{t: job.StartedAt.Add(tc.delay)}
			store := &failingTerminalSave{ScanJobStore: f.jobs, saves: 2, readFails: tc.readFails}
			f.svc.jobs = store

			f.deliver(t, job.ID, delivery{})
			stats, err := f.queue.Stats(f.ctx, ScanJobKind)
			if err != nil || stats.Queued != 1 || stats.Failed != 0 {
				t.Fatalf("first unconfirmed write: queue %+v, err=%v", stats, err)
			}

			f.svc.clock = fakeClock{t: job.StartedAt.Add(time.Minute)}
			f.deliver(t, job.ID, delivery{})
			stats, err = f.queue.Stats(f.ctx, ScanJobKind)
			if err != nil || !store.refusedAll() || stats.Failed != 1 || stats.Queued != 0 || stats.Done != 0 {
				t.Fatalf("persistent write failure: queue %+v, err=%v", stats, err)
			}
		})
	}
}

func TestImportedLicenseCompletionValidationConsumesAttempt(t *testing.T) {
	f := newImportedLicenseFixture(t)
	job := f.start(t)
	f.maxAttempts = 1
	f.svc.jobs = &failingTerminalSave{ScanJobStore: f.jobs, saves: 1, failure: shared.ErrValidation}
	f.deliver(t, job.ID, delivery{})
	stats, err := f.queue.Stats(f.ctx, ScanJobKind)
	if err != nil || stats.Failed != 1 || stats.Queued != 0 {
		t.Fatalf("invalid terminal write must exhaust its attempt, queue %+v, err=%v", stats, err)
	}
}

// TestAtomicCompletionFailsClosedWithoutConfiguration: a claimed scan in a process without atomic
// completion is refused rather than completed through separate, unfenced writes.
func TestAtomicCompletionFailsClosedWithoutConfiguration(t *testing.T) {
	repo := &fakeEngRepo{eng: engagementWithScope(t, "myrepo")}
	jobs := newFakeJobStore()
	acquirer := &fakeAcquirer{dir: "/tmp/ws"}
	svc := newAsyncSvc(repo, fakeClock{t: time.Unix(0, 0).UTC()}, acquirer, &fakeAudit{}, &fakeDetector{}, jobs, fakeIDs{})
	final, claim, err := runAtomicErr(t, svc, jobs, false)
	if !errors.Is(err, errAtomicCompletionUnavailable) || final.Status != ports.ScanRunning || claim.Completed() {
		t.Fatalf("err=%v status=%s completed=%t", err, final.Status, claim.Completed())
	}
	if acquirer.called {
		t.Fatal("the refusal must come before the pipeline runs")
	}
}

// TestAtomicCompletionGivesTheFailedCommitItsOwnDeadline: a publication that ran out its deadline still
// lets the scan be committed as failed with that reason.
func TestAtomicCompletionGivesTheFailedCommitItsOwnDeadline(t *testing.T) {
	recorder := &deferringRecorder{waitForDeadline: true}
	svc, jobs, queue, tx := atomicFixture(t, recorder, nil)
	svc.SetProjectAnalysisCompletionTimeout(20 * time.Millisecond)
	final, claim := runAtomic(t, svc, jobs, true)
	if final.Status != ports.ScanFailed || !strings.Contains(final.Error, context.DeadlineExceeded.Error()) || queue.done != 1 || tx.runs != 2 || !claim.Completed() {
		t.Fatalf("status=%s err=%q done=%d runs=%d completed=%t", final.Status, final.Error, queue.done, tx.runs, claim.Completed())
	}
}

// commitThenFailTx commits fn's writes, then reports a failure, as a COMMIT whose acknowledgement was lost.
type commitThenFailTx struct{ fakeTx }

func (r *commitThenFailTx) Run(ctx context.Context, tenant shared.ID, fn func(context.Context) error) error {
	if err := r.fakeTx.Run(ctx, tenant, fn); err != nil {
		return err
	}
	return errors.New("commit acknowledgement lost")
}

// TestAtomicCompletionReadsBackACommittedOutcome: when the transaction reports failure after it committed,
// the read-back finds the terminal record and the worker is told the job is complete.
func TestAtomicCompletionReadsBackACommittedOutcome(t *testing.T) {
	repo := &fakeEngRepo{eng: engagementWithScope(t, "myrepo")}
	jobs := newFakeJobStore()
	svc := newAsyncSvc(repo, fakeClock{t: time.Unix(0, 0).UTC()}, &fakeAcquirer{dir: "/tmp/ws"}, &fakeAudit{}, &fakeDetector{}, jobs, fakeIDs{})
	queue := &fakeLeasedQueue{}
	svc.SetAtomicCompletion(&commitThenFailTx{fakeTx{queue: queue, jobs: jobs}}, queue)
	final, claim := runAtomic(t, svc, jobs, false)
	if final.Status != ports.ScanSucceeded || queue.done != 1 || !claim.Completed() {
		t.Fatalf("status=%s done=%d completed=%t", final.Status, queue.done, claim.Completed())
	}
}
