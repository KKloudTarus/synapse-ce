package main

import (
	"context"
	"io"
	"log/slog"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/persistence/memory"
	"github.com/KKloudTarus/synapse-ce/internal/platform/config"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

func quietLog() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

// waitForOtherOwners blocks until the worker's owner gate for cfg opens and reports nil, or returns ctx's
// error. A worker that gets no gate returns at once.
func waitForOtherOwners(ctx context.Context, cfg config.Config, store ports.LeaderStore, clock ports.Clock, log *slog.Logger) error {
	gate := otherOwnerGate(cfg, store, clock, log)
	if gate == nil {
		return nil
	}
	opened := false
	runAsOwner(ctx, gate, func(context.Context) { opened = true })
	if !opened {
		return ctx.Err()
	}
	return nil
}

func withDeadline(t *testing.T, d time.Duration) context.Context {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), d)
	t.Cleanup(cancel)
	return ctx
}

// TestALegacyOwnerWorkerWaitsForTheControlLeaseToEnd: the rollback direction. While a control worker still
// holds the control owner lease, a worker under the legacy owner does not campaign, whatever its profile;
// it starts once that lease is resigned. An execution worker under control does not wait.
func TestALegacyOwnerWorkerWaitsForTheControlLeaseToEnd(t *testing.T) {
	for _, profile := range []config.WorkerProfile{config.WorkerProfileAll, config.WorkerProfileIntegrations, config.WorkerProfileLifecycle, config.WorkerProfileNotifications, config.WorkerProfileControl} {
		t.Run(string(profile), func(t *testing.T) {
			store := memory.NewLeaderStore()
			clock := &leaseTestClock{}
			clock.ns.Store(time.Unix(1000, 0).UnixNano())
			control := config.Config{LeaderResource: "scheduler", LeaderTerm: 5 * time.Millisecond, SingletonOwner: config.SingletonOwnerControl, WorkerProfile: config.WorkerProfileControl}
			legacy := config.Config{LeaderResource: "scheduler", LeaderTerm: 5 * time.Millisecond, SingletonOwner: config.SingletonOwnerLegacy, WorkerProfile: profile}
			if _, _, err := store.Acquire(context.Background(), workerMaintenanceResource(control), "old-control-pod", time.Hour, clock.Now()); err != nil {
				t.Fatal(err)
			}
			done := make(chan error, 1)
			go func() { done <- waitForOtherOwners(context.Background(), legacy, store, clock, quietLog()) }()
			select {
			case err := <-done:
				t.Fatalf("returned while the control owner lease was held: %v", err)
			case <-time.After(50 * time.Millisecond):
			}
			if err := store.Resign(context.Background(), workerMaintenanceResource(control), "old-control-pod", clock.Now()); err != nil {
				t.Fatal(err)
			}
			select {
			case err := <-done:
				if err != nil {
					t.Fatal(err)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("never started after the control owner lease ended")
			}
		})
	}
	store := memory.NewLeaderStore()
	clock := &leaseTestClock{}
	execution := config.Config{LeaderResource: "scheduler", LeaderTerm: time.Millisecond, SingletonOwner: config.SingletonOwnerControl, WorkerProfile: config.WorkerProfileExecution}
	if _, _, err := store.Acquire(context.Background(), execution.ControlOwnerResource(), "control-pod", time.Hour, clock.Now()); err != nil {
		t.Fatal(err)
	}
	if _, _, err := store.Acquire(context.Background(), "scheduler", "api-pod", time.Hour, clock.Now()); err != nil {
		t.Fatal(err)
	}
	if err := waitForOtherOwners(withDeadline(t, time.Second), execution, store, clock, quietLog()); err != nil {
		t.Fatalf("an execution worker waited: %v", err)
	}
}

// TestALegacyOwnerWaitsOutADeadControlLeader: a control worker killed without resigning blocks the legacy
// owner only until its term expires on the shared clock.
func TestALegacyOwnerWaitsOutADeadControlLeader(t *testing.T) {
	store := memory.NewLeaderStore()
	clock := &leaseTestClock{}
	clock.ns.Store(time.Unix(1000, 0).UnixNano())
	legacy := config.Config{LeaderResource: "scheduler", LeaderTerm: 5 * time.Millisecond, SingletonOwner: config.SingletonOwnerLegacy, WorkerProfile: config.WorkerProfileControl}
	if _, _, err := store.Acquire(context.Background(), legacy.ControlOwnerResource(), "dead-pod", 15*time.Second, clock.Now()); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- waitForOtherOwners(context.Background(), legacy, store, clock, quietLog()) }()
	select {
	case err := <-done:
		t.Fatalf("returned inside the dead leader's term: %v", err)
	case <-time.After(30 * time.Millisecond):
	}
	clock.ns.Add(int64(16 * time.Second))
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("still waiting after the dead leader's term expired")
	}
}

// TestEveryWorkerSingletonPathWaitsForTheOtherOwner: runWorkerRuntime runs its singletons behind the other
// owner's gate both on the elector path and, without election, on every replica.
func TestEveryWorkerSingletonPathWaitsForTheOtherOwner(t *testing.T) {
	source, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatal(err)
	}
	start := strings.Index(string(source), "func runWorkerRuntime(")
	if start < 0 {
		t.Fatal("runWorkerRuntime not found")
	}
	body := string(source[start:])
	if next := strings.Index(body[1:], "\nfunc "); next >= 0 {
		body = body[:next+1]
	}
	if got := strings.Count(body, "otherOwnerGate(cfg, leaderStore, clock, log)"); got != 2 {
		t.Fatalf("runWorkerRuntime gates %d singleton paths on the other owner, want 2 (campaign and no election)", got)
	}
	if !strings.Contains(body, "superviseSingletons(ctx, elector, supervisor, cfg.LeaderSafetyMargin(), otherOwnerGate(") {
		t.Fatal("the elector path does not pass the owner gate to superviseSingletons")
	}
	if !strings.Contains(body, "go runAsOwner(ctx, gate, ") {
		t.Fatal("the path without election does not start its tasks through runAsOwner")
	}
}

// TestTheRunbookOwnerChangesAreSafeInEitherOrder replays the runbook's owner changes against one lease
// store: step 6 (legacy to control) and rollback step A (control to legacy), each with the new owner's pod
// starting while the old owner's pod still leads. In both directions the new owner campaigns only after
// the old owner resigned, and a late pod of the old owner then waits for the new one, so the two owner
// leases are never held at once.
func TestTheRunbookOwnerChangesAreSafeInEitherOrder(t *testing.T) {
	base := config.Config{LeaderResource: "scheduler", LeaderTerm: 5 * time.Millisecond, WorkerProfile: config.WorkerProfileControl}
	control, legacy := base, base
	control.SingletonOwner = config.SingletonOwnerControl
	legacy.SingletonOwner = config.SingletonOwnerLegacy
	cases := []struct {
		name     string
		old, new config.Config
	}{
		{name: "step 6, legacy to control", old: legacy, new: control},
		{name: "rollback A, control to legacy", old: control, new: legacy},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			store := memory.NewLeaderStore()
			clock := &leaseTestClock{}
			clock.ns.Store(time.Unix(1000, 0).UnixNano())
			oldLease, newLease := workerMaintenanceResource(tc.old), workerMaintenanceResource(tc.new)
			if _, _, err := store.Acquire(context.Background(), oldLease, "old-pod", time.Hour, clock.Now()); err != nil {
				t.Fatal(err)
			}
			campaigned := make(chan bool, 1)
			go func() {
				if err := waitForOtherOwners(context.Background(), tc.new, store, clock, quietLog()); err != nil {
					campaigned <- false
					return
				}
				// The new pod campaigns now; the old owner's lease must already be free.
				oldHeld, _ := store.LeaseHeld(context.Background(), oldLease, clock.Now())
				won, _, _ := store.Acquire(context.Background(), newLease, "new-pod", time.Hour, clock.Now())
				campaigned <- won && !oldHeld
			}()
			select {
			case <-campaigned:
				t.Fatal("the new owner campaigned while the old owner led")
			case <-time.After(50 * time.Millisecond):
			}
			if err := store.Resign(context.Background(), oldLease, "old-pod", clock.Now()); err != nil {
				t.Fatal(err)
			}
			select {
			case ok := <-campaigned:
				if !ok {
					t.Fatal("the new owner campaigned beside the old owner's lease")
				}
			case <-time.After(5 * time.Second):
				t.Fatal("the new owner never campaigned")
			}
			late := make(chan error, 1)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			go func() { late <- waitForOtherOwners(ctx, tc.old, store, clock, quietLog()) }()
			select {
			case err := <-late:
				t.Fatalf("a late pod of the old owner did not wait for the new owner: %v", err)
			case <-time.After(50 * time.Millisecond):
			}
		})
	}
}
