package main

import (
	"context"
	"errors"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/usecase/worker"
)

// processStop is the worker's process-wide stop (#1559 section 5). Its context is the stop-claim
// context every claim loop, singleton, and maintenance task runs under. The stop begins on SIGTERM or
// when a claim loop reports a run that outlived the cleanup timeout; either way every loop drains
// under the same D and C. The absolute deadline is taken when the stop begins, and every shutdown
// step after the loops gets what is left of it. A watchdog armed when the stop begins exits the
// process at the deadline, so a teardown step that blocks cannot hold it past the stop timeout, and
// a stop caused by Fail, which no supervisor kills, still ends.
type processStop struct {
	ctx    context.Context
	cancel context.CancelCauseFunc
	budget time.Duration
	log    *slog.Logger
	exit   func(code int)

	begin    sync.Once
	mu       sync.Mutex
	deadline time.Time
	failed   atomic.Bool
}

// newProcessStop derives the stop context from parent, which ends on SIGTERM. budget is the time from
// the start of the stop to the shutdown deadline. exit ends the process; main passes os.Exit.
func newProcessStop(parent context.Context, budget time.Duration, log *slog.Logger, exit func(code int)) *processStop {
	ctx, cancel := context.WithCancelCause(parent)
	s := &processStop{ctx: ctx, cancel: cancel, budget: budget, log: log, exit: exit}
	context.AfterFunc(ctx, s.start)
	return s
}

func (s *processStop) start() {
	s.begin.Do(func() {
		s.mu.Lock()
		s.deadline = time.Now().Add(s.budget)
		s.mu.Unlock()
		// topology: exempt=shutdown watchdog; exits the process at the deadline, owns no work
		time.AfterFunc(s.budget, func() {
			// Shutdown did not finish in time, whatever began it: exit non-zero.
			s.log.Error("shutdown did not finish before its deadline; exiting", "budget", s.budget, "failed", s.Failed())
			s.exit(1)
		})
	})
}

// Context is the stop-claim context.
func (s *processStop) Context() context.Context { return s.ctx }

// Fail stops the process because of cause, and makes it exit non-zero once shutdown completes.
func (s *processStop) Fail(cause error) {
	s.failed.Store(true)
	s.start()
	s.cancel(cause)
}

// Failed reports whether the stop was caused by a failure rather than a signal.
func (s *processStop) Failed() bool { return s.failed.Load() }

// Deadline is the absolute shutdown deadline. Asking for it before the stop began starts the stop
// clock now, since the caller is already shutting down.
func (s *processStop) Deadline() time.Time {
	s.start()
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.deadline
}

// runClaimLoops runs n claim loops under the stop context and waits for them. A loop that returns
// worker.ErrCleanupTimeout has a run still executing, so it stops the whole process: the other loops
// drain under the same contract instead of being killed mid-run. Once the stop begins the wait is
// bounded by the shutdown deadline; it reports false when the loops outlive it.
func runClaimLoops(stop *processStop, n int, run func(ctx context.Context, loop int) error, log *slog.Logger) bool {
	ctx := stop.Context()
	var loops sync.WaitGroup
	for index := range n {
		loops.Add(1)
		// topology: exempt=queue claim loop; consumers are inventoried by kind
		go func(loop int) {
			defer loops.Done()
			err := run(ctx, loop)
			if errors.Is(err, worker.ErrCleanupTimeout) {
				log.Error("worker run did not stop within the cleanup timeout; stopping the process", "loop", loop+1)
				stop.Fail(err)
				return
			}
			if err != nil && ctx.Err() == nil {
				log.Error("worker claim loop exited with error", "loop", loop+1, "err", err)
			}
		}(index)
	}
	done := make(chan struct{})
	// topology: exempt=joins the claim loops for a bounded wait; owns no work
	go func() {
		loops.Wait()
		close(done)
	}()
	select {
	case <-done:
		return true
	case <-ctx.Done():
	}
	return waitUntil(done, stop.Deadline())
}

// waitUntil waits for done until deadline and reports whether done closed in time. A done that is
// already closed counts even when the deadline has passed.
func waitUntil(done <-chan struct{}, deadline time.Time) bool {
	select {
	case <-done:
		return true
	default:
	}
	timer := time.NewTimer(time.Until(deadline))
	defer timer.Stop()
	select {
	case <-done:
		return true
	case <-timer.C:
		return false
	}
}
