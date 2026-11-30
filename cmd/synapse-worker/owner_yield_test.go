package main

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/persistence/memory"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/leaderuc"
)

func eventually(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(2 * time.Millisecond)
	}
}

func newYieldGate(t *testing.T, store *memory.LeaderStore, yields *atomic.Int32) *leaderuc.LeaseGate {
	t.Helper()
	gate, err := leaderuc.NewLeaseGate(store, realClock{}, []string{"other-owner"}, 10*time.Millisecond, func([]string) {}, func([]string) { yields.Add(1) })
	if err != nil {
		t.Fatal(err)
	}
	return gate
}

// TestAWorkerLeaderYieldsWhenTheOtherOwnerTakesItsLease: a worker whose gate opened and whose group runs
// stops the group when the other owner's lease is taken, resigns its own lease only after the group
// stopped, does not campaign while the other owner holds its lease, and runs the group again once it is
// gone. The yield is reported once.
func TestAWorkerLeaderYieldsWhenTheOtherOwnerTakesItsLease(t *testing.T) {
	store := &resignRecorder{LeaderStore: memory.NewLeaderStore()}
	elector, err := leaderuc.NewElector(store, nopAudit{}, realClock{}, "own-lease", "a", 3*time.Second, 200*time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	var starts, running atomic.Int32
	var taskStopped atomic.Int64
	slow := leaderuc.Task{Name: "slow", Run: func(ctx context.Context) {
		starts.Add(1)
		running.Store(1)
		<-ctx.Done()
		time.Sleep(100 * time.Millisecond)
		taskStopped.Store(time.Now().UnixNano())
		running.Store(0)
	}}
	supervisor, err := leaderuc.NewSupervisor(elector, []leaderuc.Task{slow}, 2*time.Second, 10*time.Millisecond, func(err error) { t.Errorf("stuck: %v", err) }, quietLog())
	if err != nil {
		t.Fatal(err)
	}
	var yields atomic.Int32
	gate := newYieldGate(t, store.LeaderStore, &yields)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	stopped := superviseSingletons(ctx, elector, supervisor, 100*time.Millisecond, gate)
	eventually(t, "the group to start", func() bool { return running.Load() == 1 })

	if _, _, err := store.Acquire(context.Background(), "other-owner", "other-pod", time.Hour, time.Now()); err != nil {
		t.Fatal(err)
	}
	eventually(t, "the group to stop", func() bool { return running.Load() == 0 && taskStopped.Load() != 0 })
	eventually(t, "the own lease to be resigned", func() bool {
		held, _ := store.LeaseHeld(context.Background(), "own-lease", time.Now())
		return !held
	})
	store.mu.Lock()
	resigned := store.resigned
	store.mu.Unlock()
	if resigned.IsZero() || resigned.UnixNano() < taskStopped.Load() {
		t.Fatalf("resigned at %v, the task stopped at %v: the lease was given up while the group was still stopping", resigned, time.Unix(0, taskStopped.Load()))
	}
	time.Sleep(100 * time.Millisecond)
	if held, _ := store.LeaseHeld(context.Background(), "own-lease", time.Now()); held || starts.Load() != 1 {
		t.Fatalf("own lease held=%v, group starts=%d while the other owner held its lease", held, starts.Load())
	}
	if yields.Load() != 1 {
		t.Fatalf("the yield was reported %d times, want once", yields.Load())
	}

	if err := store.Resign(context.Background(), "other-owner", "other-pod", time.Now()); err != nil {
		t.Fatal(err)
	}
	eventually(t, "the group to run again", func() bool { return running.Load() == 1 && starts.Load() == 2 })
	cancel()
	select {
	case <-stopped:
	case <-time.After(5 * time.Second):
		t.Fatal("the supervised singletons did not stop on shutdown")
	}
}

// TestUnelectedSingletonsYieldToTheOtherOwner: without election every replica runs the tasks while the
// gate is open, cancels them when the other owner takes its lease, and starts them again once it is gone.
func TestUnelectedSingletonsYieldToTheOtherOwner(t *testing.T) {
	store := memory.NewLeaderStore()
	var yields atomic.Int32
	gate := newYieldGate(t, store, &yields)
	var starts, running atomic.Int32
	task := func(ctx context.Context) {
		starts.Add(1)
		running.Store(1)
		<-ctx.Done()
		running.Store(0)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		runAsOwner(ctx, gate, func(owned context.Context) {
			runUnelectedSingletons(owned, ctx, []func(context.Context){task})
		})
	}()
	eventually(t, "the tasks to start", func() bool { return running.Load() == 1 })
	if _, _, err := store.Acquire(context.Background(), "other-owner", "other-pod", time.Hour, time.Now()); err != nil {
		t.Fatal(err)
	}
	eventually(t, "the tasks to stop", func() bool { return running.Load() == 0 })
	if err := store.Resign(context.Background(), "other-owner", "other-pod", time.Now()); err != nil {
		t.Fatal(err)
	}
	eventually(t, "the tasks to run again", func() bool { return running.Load() == 1 && starts.Load() == 2 })
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the unelected singletons did not return on shutdown")
	}
	if yields.Load() != 1 {
		t.Fatalf("the yield was reported %d times, want once", yields.Load())
	}
}

// TestUnelectedSingletonsRestartOnlyAfterTheyStopped: after a yield the tasks start again only once every
// previous copy returned, and a task that outlives the stop bound reaches the stuck handler instead of
// running on beside the other owner.
func TestUnelectedSingletonsRestartOnlyAfterTheyStopped(t *testing.T) {
	store := memory.NewLeaderStore()
	var yields atomic.Int32
	gate := newYieldGate(t, store, &yields)
	var stuck atomic.Int32
	if err := gate.SetStopBound(300*time.Millisecond, func() { stuck.Add(1) }); err != nil {
		t.Fatal(err)
	}
	var running, overlapped, starts atomic.Int32
	var hang atomic.Bool
	release := make(chan struct{})
	task := func(ctx context.Context) {
		if running.Add(1) > 1 {
			overlapped.Store(1)
		}
		starts.Add(1)
		<-ctx.Done()
		if hang.Load() {
			<-release
		} else {
			time.Sleep(100 * time.Millisecond)
		}
		running.Add(-1)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() {
		defer close(done)
		runAsOwner(ctx, gate, func(owned context.Context) {
			runUnelectedSingletons(owned, ctx, []func(context.Context){task})
		})
	}()
	// flip holds the other owner's lease until the gate has seen it and yielded, then releases it. A fixed
	// hold could end before a loaded scheduler ran one gate check, and the gate would never yield.
	flip := func() {
		before := yields.Load()
		if _, _, err := store.Acquire(context.Background(), "other-owner", "other-pod", time.Hour, time.Now()); err != nil {
			t.Fatal(err)
		}
		eventually(t, "the gate to yield to the other owner", func() bool { return yields.Load() > before })
		if err := store.Resign(context.Background(), "other-owner", "other-pod", time.Now()); err != nil {
			t.Fatal(err)
		}
	}
	eventually(t, "the tasks to start", func() bool { return starts.Load() == 1 })
	flip()
	eventually(t, "the tasks to start again", func() bool { return starts.Load() == 2 })
	if overlapped.Load() != 0 {
		t.Fatal("the tasks restarted while their previous copy was still stopping")
	}
	hang.Store(true)
	flip()
	eventually(t, "the stuck handler", func() bool { return stuck.Load() == 1 })
	close(release)
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("runAsOwner did not return after the stuck handler")
	}
}
