package worker

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

func noDeadline() (time.Time, bool) { return time.Time{}, false }

type heartbeatCall struct {
	at     time.Time
	extend time.Duration
}

// drainQueue hands out one job, records every queue transition, and counts claims made after the
// stop-claim context ended.
type drainQueue struct {
	mu              sync.Mutex
	handedOut       bool
	claims          int
	claimsAfterStop int
	beats           []heartbeatCall
	stale           atomic.Bool
	completes       atomic.Int64
	fails           atomic.Int64
	retries         atomic.Int64
	retryDelays     []time.Duration
	deadletters     atomic.Int64
	attempts        int
}

func (q *drainQueue) Enqueue(context.Context, string, []byte) (string, error) { return "", nil }
func (q *drainQueue) Claim(ctx context.Context, _ time.Duration, _ ...string) (*ports.QueuedJob, error) {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.claims++
	if ctx.Err() != nil {
		q.claimsAfterStop++
	}
	if q.handedOut {
		return nil, nil
	}
	q.handedOut = true
	return &ports.QueuedJob{ID: "job-1", Kind: "scan", TenantID: "tenant-test", Fence: 3, Attempts: q.attempts}, nil
}
func (q *drainQueue) Heartbeat(_ context.Context, _ string, _ int64, extend time.Duration) error {
	q.mu.Lock()
	q.beats = append(q.beats, heartbeatCall{at: time.Now(), extend: extend})
	q.mu.Unlock()
	if q.stale.Load() {
		return ports.ErrStaleLease
	}
	return nil
}
func (q *drainQueue) Complete(context.Context, string, int64) error {
	q.completes.Add(1)
	return nil
}
func (q *drainQueue) Fail(context.Context, string, int64, time.Duration) error {
	q.fails.Add(1)
	return nil
}
func (q *drainQueue) Retry(_ context.Context, _ string, _ int64, delay time.Duration) error {
	q.mu.Lock()
	q.retryDelays = append(q.retryDelays, delay)
	q.mu.Unlock()
	q.retries.Add(1)
	return nil
}
func (q *drainQueue) Deadletter(context.Context, string, int64) error {
	q.deadletters.Add(1)
	return nil
}
func (q *drainQueue) Depth(context.Context, ...string) (int, error) { return 0, nil }
func (q *drainQueue) Stats(context.Context, ...string) (ports.JobStats, error) {
	return ports.JobStats{}, nil
}

func (q *drainQueue) heartbeatsSince(t time.Time) []heartbeatCall {
	q.mu.Lock()
	defer q.mu.Unlock()
	var out []heartbeatCall
	for _, b := range q.beats {
		if !b.at.Before(t) {
			out = append(out, b)
		}
	}
	return out
}

func (q *drainQueue) claimCounts() (int, int) {
	q.mu.Lock()
	defer q.mu.Unlock()
	return q.claims, q.claimsAfterStop
}

func drainConfig(drain, cleanup time.Duration) Config {
	return Config{Visibility: time.Second, Poll: 5 * time.Millisecond, Heartbeat: 10 * time.Millisecond,
		Backoff: 10 * time.Millisecond, MaxAttempts: 3, DrainTimeout: drain, CleanupTimeout: cleanup}
}

// startWorker runs w until stop is cancelled and returns a channel carrying Run's result.
func startWorker(w *Worker, stop context.Context) <-chan error {
	done := make(chan error, 1)
	go func() { done <- w.Run(stop) }()
	return done
}

func waitFor(t *testing.T, ch <-chan struct{}, what string) {
	t.Helper()
	select {
	case <-ch:
	case <-time.After(2 * time.Second):
		t.Fatalf("timed out waiting for %s", what)
	}
}

// TestWorkerDrainKeepsInFlightJobUntilItFinishes: stopping claims leaves the run's context alive and
// its heartbeat running, and a job that ends within D completes normally.
func TestWorkerDrainKeepsInFlightJobUntilItFinishes(t *testing.T) {
	q := &drainQueue{}
	started, finish := make(chan struct{}), make(chan struct{})
	runErr := make(chan error, 1)
	w := New(q, map[string]Handler{"scan": HandlerFunc(func(ctx context.Context, _ ports.QueuedJob) error {
		close(started)
		select {
		case <-finish:
			runErr <- ctx.Err()
			return nil
		case <-ctx.Done():
			runErr <- ctx.Err()
			return ctx.Err()
		}
	})}, drainConfig(5*time.Second, time.Second), nil)

	stop, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := startWorker(w, stop)
	waitFor(t, started, "the handler to start")
	cancel()
	stoppedAt := time.Now()
	time.Sleep(100 * time.Millisecond)
	close(finish)

	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("Run() = %v, want context.Canceled", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Run did not return after the drained job finished")
	}
	if err := <-runErr; err != nil {
		t.Fatalf("run context was cancelled by the stop-claim context: %v", err)
	}
	if beats := q.heartbeatsSince(stoppedAt); len(beats) == 0 {
		t.Fatal("heartbeat stopped when claims stopped; the draining run's lease must stay renewed")
	}
	if claims, after := q.claimCounts(); after != 0 || claims != 1 {
		t.Fatalf("claims=%d claimsAfterStop=%d, want one claim and none after the drain started", claims, after)
	}
	if q.completes.Load() != 1 || q.retries.Load() != 0 || q.fails.Load() != 0 || q.deadletters.Load() != 0 {
		t.Fatalf("complete=%d retry=%d fail=%d deadletter=%d, want one completion",
			q.completes.Load(), q.retries.Load(), q.fails.Load(), q.deadletters.Load())
	}
}

// TestWorkerDrainDeadlineCancelsRun: when D passes the run is cancelled, the worker returns within C,
// and the job goes back to the queue through its fence. A handler that swallows the cancellation and
// reports success is not completed, and the last delivery attempt is not dead-lettered.
func TestWorkerDrainDeadlineCancelsRun(t *testing.T) {
	const drain, cleanup = 80 * time.Millisecond, 500 * time.Millisecond
	for _, tc := range []struct {
		name   string
		drain  time.Duration
		result func(ctx context.Context) error
	}{
		{"handler returns its cancellation", drain, func(ctx context.Context) error { return ctx.Err() }},
		{"handler swallows the cancellation and reports success", drain, func(context.Context) error { return nil }},
		{"handler fails after cancellation", drain, func(context.Context) error { return errors.New("tool killed") }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			q := &drainQueue{attempts: 3}
			started := make(chan struct{})
			var cancelledAt atomic.Int64
			cause := make(chan error, 1)
			w := New(q, map[string]Handler{"scan": HandlerFunc(func(ctx context.Context, _ ports.QueuedJob) error {
				close(started)
				<-ctx.Done()
				cancelledAt.Store(time.Now().UnixNano())
				cause <- context.Cause(ctx)
				return tc.result(ctx)
			})}, drainConfig(tc.drain, cleanup), nil)

			stop, cancel := context.WithCancel(context.Background())
			defer cancel()
			done := startWorker(w, stop)
			waitFor(t, started, "the handler to start")
			// Read before the stop: a delay after it must not make the drain look shorter than D.
			stoppedAt := time.Now()
			cancel()

			select {
			case <-done:
			case <-time.After(2 * time.Second):
				t.Fatal("Run did not return after the drain deadline")
			}
			elapsed := time.Unix(0, cancelledAt.Load()).Sub(stoppedAt)
			if elapsed < tc.drain || elapsed > tc.drain+cleanup {
				t.Fatalf("run cancelled %v after claims stopped, want within [%v, %v]", elapsed, tc.drain, tc.drain+cleanup)
			}
			if q.retries.Load() != 1 || q.completes.Load() != 0 || q.fails.Load() != 0 || q.deadletters.Load() != 0 {
				t.Fatalf("retry=%d complete=%d fail=%d deadletter=%d, want one fenced release",
					q.retries.Load(), q.completes.Load(), q.fails.Load(), q.deadletters.Load())
			}
			if got := <-cause; !errors.Is(got, ports.ErrDrainExpired) {
				t.Fatalf("run cancellation cause = %v, want ports.ErrDrainExpired", got)
			}
			if q.retryDelays[0] != 0 {
				t.Fatalf("drain release backoff = %v, want 0 so a live worker picks the job up at once", q.retryDelays[0])
			}
		})
	}
}

// TestWorkerCleanupTimeoutStopsWaiting: a run that ignores its cancellation past C makes Run return
// ErrCleanupTimeout without publishing any queue transition, now or when the handler finally returns.
// No heartbeat is sent after the process deadline.
func TestWorkerCleanupTimeoutStopsWaiting(t *testing.T) {
	const drain, cleanup = 60 * time.Millisecond, 120 * time.Millisecond
	q := &drainQueue{}
	started, release, returned := make(chan struct{}), make(chan struct{}), make(chan struct{})
	w := New(q, map[string]Handler{"scan": HandlerFunc(func(context.Context, ports.QueuedJob) error {
		close(started)
		defer close(returned)
		<-release // ignores ctx: models a tool that survives cancellation
		return nil
	})}, drainConfig(drain, cleanup), nil)

	stop, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := startWorker(w, stop)
	waitFor(t, started, "the handler to start")
	cancel()
	stoppedAt := time.Now()

	select {
	case err := <-done:
		if !errors.Is(err, ErrCleanupTimeout) {
			t.Fatalf("Run() = %v, want ErrCleanupTimeout", err)
		}
		if took := time.Since(stoppedAt); took > drain+cleanup+300*time.Millisecond {
			t.Fatalf("Run returned %v after claims stopped, want about D+C=%v", took, drain+cleanup)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Run waited past the cleanup timeout")
	}
	close(release)
	waitFor(t, returned, "the handler to return")
	time.Sleep(20 * time.Millisecond)
	// With no StopTimeout the process deadline is the stop plus D + C; the cancelled run's heartbeat
	// stopped at D, so none lands after it.
	if late := q.heartbeatsSince(stoppedAt.Add(drain + cleanup)); len(late) != 0 {
		t.Fatalf("%d heartbeats after the process deadline", len(late))
	}
	if q.completes.Load() != 0 || q.retries.Load() != 0 || q.fails.Load() != 0 || q.deadletters.Load() != 0 {
		t.Fatalf("complete=%d retry=%d fail=%d deadletter=%d, want no transition from an abandoned run",
			q.completes.Load(), q.retries.Load(), q.fails.Load(), q.deadletters.Load())
	}
}

// TestWorkerLeaseLossDuringDrainStopsRun: losing the lease while draining cancels the run at once,
// well before D, and publishes nothing.
func TestWorkerLeaseLossDuringDrainStopsRun(t *testing.T) {
	const drain = 10 * time.Second
	q := &drainQueue{}
	started := make(chan struct{})
	cancelled := make(chan time.Time, 1)
	cause := make(chan error, 1)
	w := New(q, map[string]Handler{"scan": HandlerFunc(func(ctx context.Context, _ ports.QueuedJob) error {
		close(started)
		<-ctx.Done()
		cancelled <- time.Now()
		cause <- context.Cause(ctx)
		return ctx.Err()
	})}, drainConfig(drain, time.Second), nil)

	stop, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := startWorker(w, stop)
	waitFor(t, started, "the handler to start")
	cancel()
	lostAt := time.Now()
	q.stale.Store(true)

	select {
	case at := <-cancelled:
		if took := at.Sub(lostAt); took > 500*time.Millisecond {
			t.Fatalf("run cancelled %v after lease loss, want within a heartbeat", took)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("lease loss during drain did not cancel the run")
	}
	if got := <-cause; !errors.Is(got, ports.ErrStaleLease) {
		t.Fatalf("run cancellation cause = %v, want ports.ErrStaleLease", got)
	}
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("Run did not return after lease loss")
	}
	if q.completes.Load() != 0 || q.retries.Load() != 0 || q.fails.Load() != 0 || q.deadletters.Load() != 0 {
		t.Fatalf("complete=%d retry=%d fail=%d deadletter=%d, want no transition after lease loss",
			q.completes.Load(), q.retries.Load(), q.fails.Load(), q.deadletters.Load())
	}
}

// TestWorkerHeartbeatEndsTheLeaseAtTheProcessDeadline: once claims stop, every extension ends exactly
// at the process's shutdown deadline, longer or shorter than Visibility, no heartbeat is sent at or
// after it, and the heartbeat ends on its own. The clock is synthetic, so scheduling delay cannot
// move a tick or a lease end.
func TestWorkerHeartbeatEndsTheLeaseAtTheProcessDeadline(t *testing.T) {
	for _, tc := range []struct {
		name       string
		visibility time.Duration
	}{
		{"visibility longer than the deadline", time.Second},
		{"visibility shorter than the deadline", 20 * time.Millisecond},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				q := &drainQueue{}
				w := New(q, nil, Config{Visibility: tc.visibility, Heartbeat: 5 * time.Millisecond}, nil)
				ctx, cancel := context.WithCancel(context.Background())
				defer cancel()
				_, claim := ports.WithQueueClaim(ctx, "job-1", 1)
				deadline := time.Now().Add(60 * time.Millisecond)
				// The worker reads the deadline when it sizes an extension. Measuring from that moment
				// keeps the queue call's own latency out of the lease end.
				var sizedAt []time.Time
				processDeadline := func() (time.Time, bool) {
					sizedAt = append(sizedAt, time.Now())
					return deadline, true
				}
				var abandoned atomic.Bool
				done := make(chan struct{})
				go func() {
					w.heartbeat(ctx, claim, func() { abandoned.Store(true) }, processDeadline, nil, "test")
					close(done)
				}()
				select {
				case <-done:
				case <-time.After(time.Second):
					t.Fatal("heartbeat kept running past the process deadline")
				}
				beats := q.heartbeatsSince(time.Time{})
				if len(beats) == 0 {
					t.Fatal("heartbeat must renew the lease before the deadline")
				}
				// Each heartbeat follows its own deadline reading, so the two lists pair up in order.
				if len(beats) > len(sizedAt) {
					t.Fatalf("%d heartbeats for %d deadline readings, want each one sized to the deadline", len(beats), len(sizedAt))
				}
				for i, b := range beats {
					if !sizedAt[i].Before(deadline) {
						t.Fatalf("heartbeat sized %v after the process deadline, want none at or after it", sizedAt[i].Sub(deadline))
					}
					if leaseEnd := sizedAt[i].Add(b.extend); !leaseEnd.Equal(deadline) {
						t.Fatalf("heartbeat %d ends the lease %v from the process deadline, want exactly at it", i, leaseEnd.Sub(deadline))
					}
				}
				if abandoned.Load() {
					t.Fatal("reaching the process deadline is not a lease loss")
				}
			})
		})
	}
}

// TestWorkerLeaseCoversARunThatOutlivesCleanup: after ErrCleanupTimeout the run keeps executing until
// the process exits, so the claim must stay held until the process's shutdown deadline, even when
// Visibility is shorter. The drain start renews the lease at once to that deadline.
func TestWorkerLeaseCoversARunThatOutlivesCleanup(t *testing.T) {
	const drain, cleanup, stopTimeout = 50 * time.Millisecond, 100 * time.Millisecond, 400 * time.Millisecond
	q := &drainQueue{}
	started, release := make(chan struct{}), make(chan struct{})
	defer close(release)
	w := New(q, map[string]Handler{"scan": HandlerFunc(func(context.Context, ports.QueuedJob) error {
		close(started)
		<-release // ignores ctx
		return nil
	})}, Config{Visibility: 200 * time.Millisecond, Poll: 5 * time.Millisecond, Heartbeat: time.Hour,
		DrainTimeout: drain, CleanupTimeout: cleanup, StopTimeout: stopTimeout}, nil)

	stop, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := startWorker(w, stop)
	waitFor(t, started, "the handler to start")
	stoppedAt := time.Now()
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, ErrCleanupTimeout) {
			t.Fatalf("Run() = %v, want ErrCleanupTimeout", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Run did not return")
	}
	beats := q.heartbeatsSince(stoppedAt)
	if len(beats) == 0 {
		t.Fatal("the drain start must renew the lease to the process deadline")
	}
	last := beats[len(beats)-1]
	leaseEnd := last.at.Add(last.extend)
	if leaseEnd.Before(stoppedAt.Add(stopTimeout)) {
		t.Fatalf("last lease ends %v after the stop, before the %v process deadline", leaseEnd.Sub(stoppedAt), stopTimeout)
	}
	if leaseEnd.After(last.at.Add(stopTimeout)) {
		t.Fatalf("last lease ends %v after the stop, past the process deadline", leaseEnd.Sub(stoppedAt))
	}
	time.Sleep(stopTimeout)
	if late := q.heartbeatsSince(stoppedAt.Add(stopTimeout)); len(late) != 0 {
		t.Fatalf("%d heartbeats after the process deadline", len(late))
	}
}

type blockingRetryQueue struct {
	drainQueue
	retryErr chan error
}

func (q *blockingRetryQueue) Retry(ctx context.Context, _ string, _ int64, _ time.Duration) error {
	<-ctx.Done()
	q.retryErr <- ctx.Err()
	return ctx.Err()
}

// TestWorkerDrainReleaseStaysWithinCleanupBound: a hung queue cannot hold the release, and so the
// worker's exit, past D + C.
func TestWorkerDrainReleaseStaysWithinCleanupBound(t *testing.T) {
	const drain, cleanup = 40 * time.Millisecond, 150 * time.Millisecond
	q := &blockingRetryQueue{retryErr: make(chan error, 1)}
	started := make(chan struct{})
	w := New(q, map[string]Handler{"scan": HandlerFunc(func(ctx context.Context, _ ports.QueuedJob) error {
		close(started)
		<-ctx.Done()
		return ctx.Err()
	})}, drainConfig(drain, cleanup), nil)

	stop, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := startWorker(w, stop)
	waitFor(t, started, "the handler to start")
	cancel()
	stoppedAt := time.Now()
	select {
	case <-done:
		if took := time.Since(stoppedAt); took > drain+cleanup+100*time.Millisecond {
			t.Fatalf("Run returned %v after claims stopped, want within D+C=%v", took, drain+cleanup)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("a hung release held the worker past D + C")
	}
	if err := <-q.retryErr; err == nil {
		t.Fatal("release ended without the D + C bound cancelling it")
	}
}

type blockingCompleteQueue struct {
	drainQueue
	completeErr chan error
}

func (q *blockingCompleteQueue) Complete(ctx context.Context, _ string, _ int64) error {
	<-ctx.Done()
	q.completeErr <- ctx.Err()
	return ctx.Err()
}

// TestWorkerDrainBoundsTransitionsAfterTheRun: a job that finishes inside D completes through a
// transition bounded by drainStart + D + C, so a hung Complete cannot hold the worker past it.
func TestWorkerDrainBoundsTransitionsAfterTheRun(t *testing.T) {
	const drain, cleanup = 100 * time.Millisecond, 100 * time.Millisecond
	q := &blockingCompleteQueue{completeErr: make(chan error, 1)}
	started := make(chan struct{})
	w := New(q, map[string]Handler{"scan": HandlerFunc(func(context.Context, ports.QueuedJob) error {
		close(started)
		time.Sleep(20 * time.Millisecond)
		return nil
	})}, drainConfig(drain, cleanup), nil)

	stop, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := startWorker(w, stop)
	waitFor(t, started, "the handler to start")
	cancel()
	stoppedAt := time.Now()
	select {
	case <-done:
		if took := time.Since(stoppedAt); took > drain+cleanup+150*time.Millisecond {
			t.Fatalf("Run returned %v after claims stopped, want within D+C=%v", took, drain+cleanup)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("a hung Complete held the worker past D + C")
	}
	if err := <-q.completeErr; err == nil {
		t.Fatal("Complete ended without the D + C bound cancelling it")
	}
}

// TestWorkerZeroDrainKeepsTheOldAccounting: with D == 0 and C == 0 (the API's in-process workers)
// shutdown cancels the run plainly, as before the drain contract. A handler that reports the cut-off
// as ErrRetryable is retried without spending an attempt; any other error fails the attempt and
// dead-letters on the last one. The cancellation cause is not ErrDrainExpired.
func TestWorkerZeroDrainKeepsTheOldAccounting(t *testing.T) {
	for _, tc := range []struct {
		name                        string
		attempts                    int
		result                      func(ctx context.Context) error
		retries, fails, deadletters int64
	}{
		{"cancellation fails the attempt", 1, func(ctx context.Context) error { return ctx.Err() }, 0, 1, 0},
		{"cancellation on the last attempt dead-letters", 3, func(ctx context.Context) error { return ctx.Err() }, 0, 0, 1},
		{"retryable cut-off is retried", 1, func(context.Context) error {
			return fmt.Errorf("interrupted: %w", ports.ErrRetryable)
		}, 1, 0, 0},
		{"retryable cut-off on the last attempt is retried", 3, func(context.Context) error {
			return fmt.Errorf("interrupted: %w", ports.ErrRetryable)
		}, 1, 0, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			q := &drainQueue{attempts: tc.attempts}
			started := make(chan struct{})
			cause := make(chan error, 1)
			w := New(q, map[string]Handler{"scan": HandlerFunc(func(ctx context.Context, _ ports.QueuedJob) error {
				close(started)
				<-ctx.Done()
				cause <- context.Cause(ctx)
				return tc.result(ctx)
			})}, drainConfig(0, 0), nil)
			stop, cancel := context.WithCancel(context.Background())
			defer cancel()
			done := startWorker(w, stop)
			waitFor(t, started, "the handler to start")
			cancel()
			select {
			case <-done:
			case <-time.After(2 * time.Second):
				t.Fatal("Run did not return")
			}
			if q.retries.Load() != tc.retries || q.completes.Load() != 0 || q.fails.Load() != tc.fails || q.deadletters.Load() != tc.deadletters {
				t.Fatalf("retry=%d complete=%d fail=%d deadletter=%d, want retry=%d fail=%d deadletter=%d",
					q.retries.Load(), q.completes.Load(), q.fails.Load(), q.deadletters.Load(), tc.retries, tc.fails, tc.deadletters)
			}
			if tc.retries == 1 && q.retryDelays[0] != drainConfig(0, 0).Backoff {
				t.Fatalf("retry backoff = %v, want the configured backoff as before", q.retryDelays[0])
			}
			if got := <-cause; errors.Is(got, ports.ErrDrainExpired) || !errors.Is(got, context.Canceled) {
				t.Fatalf("cancellation cause = %v, want a plain context.Canceled", got)
			}
		})
	}
}

// TestWorkerDrainTieKeepsTheHandlerResult: a handler that returned as the drain deadline fired keeps
// its result; the run is not cancelled and released. select picks among ready cases at random, so
// the race is repeated.
func TestWorkerDrainTieKeepsTheHandlerResult(t *testing.T) {
	w := New(&drainQueue{}, nil, drainConfig(0, time.Second), nil)
	stop, cancel := context.WithCancel(context.Background())
	cancel()
	for i := range 300 {
		run, cancelRun := context.WithCancel(context.Background())
		result := make(chan error, 1)
		result <- nil
		out := w.await(stop, run, cancelRun, func(time.Time) {}, ports.QueuedJob{ID: "job-1"}, result, nil)
		cancelRun()
		if !out.returned || out.drainExpired || out.err != nil {
			t.Fatalf("iteration %d: outcome %+v, want the handler's nil result kept", i, out)
		}
	}
}

// TestWorkerLeaseLossWithoutStopReportsCleanupTimeout: a run that ignores the cancellation from a lost
// lease past C makes Run return ErrCleanupTimeout while claims were never stopped, so the caller
// can stop the whole process.
func TestWorkerLeaseLossWithoutStopReportsCleanupTimeout(t *testing.T) {
	q := &drainQueue{}
	q.stale.Store(true)
	release := make(chan struct{})
	defer close(release)
	w := New(q, map[string]Handler{"scan": HandlerFunc(func(context.Context, ports.QueuedJob) error {
		<-release
		return nil
	})}, drainConfig(time.Minute, 100*time.Millisecond), nil)
	stop, cancel := context.WithCancel(context.Background())
	defer cancel()
	select {
	case err := <-startWorker(w, stop):
		if !errors.Is(err, ErrCleanupTimeout) {
			t.Fatalf("Run() = %v, want ErrCleanupTimeout", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Run kept waiting on a run that ignored its lease loss")
	}
	if stop.Err() != nil {
		t.Fatal("the stop context must still be live: the caller decides to stop the process")
	}
	if q.completes.Load() != 0 || q.retries.Load() != 0 || q.fails.Load() != 0 || q.deadletters.Load() != 0 {
		t.Fatalf("complete=%d retry=%d fail=%d deadletter=%d, want no transition",
			q.completes.Load(), q.retries.Load(), q.fails.Load(), q.deadletters.Load())
	}
}
