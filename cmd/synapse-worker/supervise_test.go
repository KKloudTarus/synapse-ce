package main

import (
	"context"
	"io"
	"log/slog"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/persistence/memory"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/leaderuc"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

type nopAudit struct{}

func (nopAudit) Record(context.Context, ports.AuditEntry) error { return nil }

// resignRecorder notes when the lease was resigned.
type resignRecorder struct {
	*memory.LeaderStore
	mu       sync.Mutex
	resigned time.Time
}

func (r *resignRecorder) Resign(ctx context.Context, resource, holder string, now time.Time) error {
	r.mu.Lock()
	if r.resigned.IsZero() {
		r.resigned = time.Now()
	}
	r.mu.Unlock()
	return r.LeaderStore.Resign(ctx, resource, holder, now)
}

type settableClock struct{ ns atomic.Int64 }

func (c *settableClock) Now() time.Time { return time.Unix(0, c.ns.Load()) }

// TestShutdownResignsTheLeaseOnlyAfterTheGroupStopped: a slow singleton finishes before the lease is
// given up, so the next leader cannot start beside it.
func TestShutdownResignsTheLeaseOnlyAfterTheGroupStopped(t *testing.T) {
	store := &resignRecorder{LeaderStore: memory.NewLeaderStore()}
	elector, err := leaderuc.NewElector(store, nopAudit{}, realClock{}, "res", "a", 3*time.Second, 200*time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	var taskStopped atomic.Int64
	started := make(chan struct{})
	slow := leaderuc.Task{Name: "slow", Run: func(ctx context.Context) {
		close(started)
		<-ctx.Done()
		time.Sleep(300 * time.Millisecond)
		taskStopped.Store(time.Now().UnixNano())
	}}
	supervisor, err := leaderuc.NewSupervisor(elector, []leaderuc.Task{slow}, 2*time.Second, 20*time.Millisecond, func(err error) { t.Errorf("stuck: %v", err) }, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	stopped := superviseSingletons(ctx, elector, supervisor, 100*time.Millisecond, nil)
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("the group never started")
	}
	cancel()
	<-stopped
	store.mu.Lock()
	resigned := store.resigned
	store.mu.Unlock()
	if resigned.IsZero() || taskStopped.Load() == 0 || resigned.UnixNano() < taskStopped.Load() {
		t.Fatalf("resigned at %v, task stopped at %v: the lease was given up while the group was still stopping", resigned, time.Unix(0, taskStopped.Load()))
	}
}

// TestSupervisedLeadershipEndsAtTheSafetyMargin: the margin the worker passes is the one the elector
// applies, so leadership ends that long before the last renewal expires.
func TestSupervisedLeadershipEndsAtTheSafetyMargin(t *testing.T) {
	clock := &settableClock{}
	clock.ns.Store(time.Unix(1000, 0).UnixNano())
	elector, err := leaderuc.NewElector(memory.NewLeaderStore(), nopAudit{}, clock, "res", "a", 15*time.Second, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	supervisor, err := leaderuc.NewSupervisor(elector, nil, time.Second, 20*time.Millisecond, func(error) {}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	stopped := superviseSingletons(ctx, elector, supervisor, 8*time.Second, nil)
	deadline := time.Now().Add(5 * time.Second)
	for !elector.IsLeader() {
		if time.Now().After(deadline) {
			t.Fatal("never became leader")
		}
		time.Sleep(5 * time.Millisecond)
	}
	// The next renewal is 5s of real time away, so only the first one counts.
	clock.ns.Add(int64(7*time.Second + time.Millisecond))
	if elector.IsLeader() {
		t.Fatal("leadership reported inside the safety margin: the margin was not applied")
	}
	cancel()
	<-stopped
}

type realClock struct{}

func (realClock) Now() time.Time { return time.Now() }
