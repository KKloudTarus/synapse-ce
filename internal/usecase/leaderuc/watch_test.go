package leaderuc

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type scriptedReader struct {
	mu    sync.Mutex
	held  []bool
	calls int
}

func (r *scriptedReader) LeaseHeld(context.Context, string, time.Time) (bool, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	i := r.calls
	r.calls++
	if i >= len(r.held) {
		return false, errors.New("store down")
	}
	return r.held[i], nil
}

type realTime struct{}

func (realTime) Now() time.Time { return time.Now() }

// TestWatchLeaseReportsChangesAndRemindsWhileUnheld: the first reading is reported, then only changes,
// and an unheld lease is reported again every remind interval; a read error counts as unheld.
func TestWatchLeaseReportsChangesAndRemindsWhileUnheld(t *testing.T) {
	reader := &scriptedReader{held: []bool{true, true, false, false, true}}
	var (
		mu      sync.Mutex
		reports []bool
	)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		WatchLease(ctx, reader, realTime{}, "res", time.Millisecond, 2*time.Millisecond, time.Hour, func(held bool) {
			mu.Lock()
			reports = append(reports, held)
			mu.Unlock()
		})
		close(done)
	}()
	waitFor(t, "the reader to be exhausted", func() bool {
		reader.mu.Lock()
		defer reader.mu.Unlock()
		return reader.calls > 6
	})
	cancel()
	<-done
	mu.Lock()
	defer mu.Unlock()
	// true, then false, then true, then false (the store errors after the script).
	if len(reports) != 4 || !reports[0] || reports[1] || !reports[2] || reports[3] {
		t.Fatalf("reports = %v", reports)
	}
}

func TestWatchLeaseRemindsWhileUnheld(t *testing.T) {
	reader := &scriptedReader{}
	var reports atomic.Int32
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		WatchLease(ctx, reader, realTime{}, "res", time.Millisecond, 2*time.Millisecond, 10*time.Millisecond, func(bool) { reports.Add(1) })
		close(done)
	}()
	waitFor(t, "reminders", func() bool { return reports.Load() >= 3 })
	cancel()
	<-done
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(time.Millisecond)
	}
}

type mapReader struct {
	mu   sync.Mutex
	held map[string]bool
}

func (r *mapReader) LeaseHeld(_ context.Context, resource string, _ time.Time) (bool, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.held[resource], nil
}
