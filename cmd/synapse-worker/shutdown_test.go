package main

import (
	"context"
	"errors"
	"log/slog"
	"sync/atomic"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/usecase/worker"
)

// TestCleanupTimeoutStopsEveryLoopGracefully: a loop whose run outlived C stops the whole process
// through the shared stop context. The other loops observe the stop and drain; nothing exits from
// inside a loop, and the process is marked to exit non-zero after shutdown.
func TestCleanupTimeoutStopsEveryLoopGracefully(t *testing.T) {
	stop := newTestStop(context.Background(), time.Second)
	var drained atomic.Int64
	began := time.Now()
	ok := runClaimLoops(stop, 3, func(ctx context.Context, loop int) error {
		if loop == 0 {
			return worker.ErrCleanupTimeout
		}
		<-ctx.Done()
		drained.Add(1)
		return ctx.Err()
	}, slog.Default())
	if !ok {
		t.Fatal("loops that drain promptly must finish before the shutdown deadline")
	}
	if drained.Load() != 2 {
		t.Fatalf("%d sibling loops observed the stop, want 2", drained.Load())
	}
	if !stop.Failed() {
		t.Fatal("a cleanup timeout must make the process exit non-zero")
	}
	if cause := context.Cause(stop.Context()); !errors.Is(cause, worker.ErrCleanupTimeout) {
		t.Fatalf("stop cause = %v, want worker.ErrCleanupTimeout", cause)
	}
	if d := stop.Deadline(); d.Before(began.Add(time.Second)) || d.After(time.Now().Add(time.Second)) {
		t.Fatalf("shutdown deadline %v is not one budget after the stop began", d)
	}
}

// TestSignalStopIsNotAFailure: SIGTERM (the parent context ending) starts the deadline clock and
// drains the loops without marking the process failed.
func TestSignalStopIsNotAFailure(t *testing.T) {
	parent, signal := context.WithCancel(context.Background())
	stop := newTestStop(parent, time.Second)
	go signal()
	ok := runClaimLoops(stop, 2, func(ctx context.Context, _ int) error {
		<-ctx.Done()
		return ctx.Err()
	}, slog.Default())
	if !ok || stop.Failed() {
		t.Fatalf("runClaimLoops() = %t, failed = %t; want a clean stop", ok, stop.Failed())
	}
}

// TestClaimLoopsAreBoundedByTheShutdownDeadline: a loop that never returns cannot hold the process
// past the absolute deadline taken when the stop began.
func TestClaimLoopsAreBoundedByTheShutdownDeadline(t *testing.T) {
	const budget = 100 * time.Millisecond
	stop := newTestStop(context.Background(), budget)
	hang := make(chan struct{})
	defer close(hang)
	began := time.Now()
	ok := runClaimLoops(stop, 2, func(ctx context.Context, loop int) error {
		if loop == 0 {
			return worker.ErrCleanupTimeout
		}
		<-hang // ignores the stop
		return nil
	}, slog.Default())
	if ok {
		t.Fatal("a loop that outlives the shutdown deadline must be reported")
	}
	if took := time.Since(began); took > budget+500*time.Millisecond {
		t.Fatalf("runClaimLoops waited %v, want about the %v budget", took, budget)
	}
}

// newTestStop builds a processStop whose watchdog records its exit instead of ending the test binary.
func newTestStop(parent context.Context, budget time.Duration) *processStop {
	stop, _ := newRecordedStop(parent, budget)
	return stop
}

func newRecordedStop(parent context.Context, budget time.Duration) (*processStop, <-chan int) {
	exits := make(chan int, 1)
	return newProcessStop(parent, budget, slog.Default(), func(code int) {
		select {
		case exits <- code:
		default:
		}
	}), exits
}

// TestShutdownWatchdogExitsAtTheDeadline: the watchdog is armed only when the stop begins, and exits
// the process with status 1 at the shutdown deadline, for a signal stop and a Fail stop alike.
func TestShutdownWatchdogExitsAtTheDeadline(t *testing.T) {
	const budget = 80 * time.Millisecond
	for _, tc := range []struct {
		name  string
		begin func(stop *processStop, signal context.CancelFunc)
	}{
		{"signal", func(_ *processStop, signal context.CancelFunc) { signal() }},
		{"failure", func(stop *processStop, _ context.CancelFunc) { stop.Fail(worker.ErrCleanupTimeout) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			parent, signal := context.WithCancel(context.Background())
			defer signal()
			stop, exits := newRecordedStop(parent, budget)
			select {
			case code := <-exits:
				t.Fatalf("watchdog exited with %d before any stop", code)
			case <-time.After(2 * budget):
			}
			began := time.Now()
			tc.begin(stop, signal)
			select {
			case code := <-exits:
				if code != 1 {
					t.Fatalf("watchdog exit code = %d, want 1", code)
				}
				if took := time.Since(began); took < budget-10*time.Millisecond || took > budget+500*time.Millisecond {
					t.Fatalf("watchdog fired %v after the stop, want about %v", took, budget)
				}
			case <-time.After(2 * time.Second):
				t.Fatal("watchdog did not fire at the shutdown deadline")
			}
		})
	}
}

// TestWaitUntilPrefersADoneChannelPastTheDeadline: a closed done counts even when the deadline has
// already passed; select alone would report a timeout about half the time.
func TestWaitUntilPrefersADoneChannelPastTheDeadline(t *testing.T) {
	done := make(chan struct{})
	close(done)
	past := time.Now().Add(-time.Second)
	for i := range 100 {
		if !waitUntil(done, past) {
			t.Fatalf("iteration %d: waitUntil reported a timeout for a closed channel", i)
		}
	}
}
