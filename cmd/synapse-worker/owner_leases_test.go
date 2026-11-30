package main

import (
	"context"
	"io"
	"log/slog"
	"sync/atomic"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/persistence/memory"
	"github.com/KKloudTarus/synapse-ce/internal/platform/config"
)

type leaseTestClock struct{ ns atomic.Int64 }

func (c *leaseTestClock) Now() time.Time { return time.Unix(0, c.ns.Load()) }

// TestTheControlWorkerHoldsTheLeaseTheAPIWatches: under the control owner the control worker campaigns
// for exactly the lease the API watches; under the legacy owner it does not, so a worker left on legacy
// cannot pass for the new owner.
func TestTheControlWorkerHoldsTheLeaseTheAPIWatches(t *testing.T) {
	for _, owner := range []config.SingletonOwner{config.SingletonOwnerLegacy, config.SingletonOwnerControl} {
		api := config.Config{LeaderResource: "scheduler", SingletonOwner: config.SingletonOwnerControl}
		worker := config.Config{LeaderResource: "scheduler", SingletonOwner: owner, WorkerProfile: config.WorkerProfileControl}
		same := workerMaintenanceResource(worker) == api.ControlMaintenanceResource()
		if same != (owner == config.SingletonOwnerControl) {
			t.Fatalf("worker owner %s: worker lease %q, API watches %q", owner, workerMaintenanceResource(worker), api.ControlMaintenanceResource())
		}
	}
}

// TestTheNewOwnerWaitsForEveryLegacyLease: the leases a control-owner worker waits on cover every other
// owner of its singletons, and not its own.
func TestTheNewOwnerWaitsForEveryLegacyLease(t *testing.T) {
	cfg := config.Config{LeaderResource: "scheduler", SingletonOwner: config.SingletonOwnerControl, WorkerProfile: config.WorkerProfileControl}
	waits := map[string]bool{}
	for _, lease := range legacyOwnerLeases(cfg) {
		waits[lease] = true
	}
	for _, profile := range []config.WorkerProfile{config.WorkerProfileAll, config.WorkerProfileIntegrations, config.WorkerProfileLifecycle, config.WorkerProfileNotifications, config.WorkerProfileControl} {
		legacy := config.Config{LeaderResource: "scheduler", SingletonOwner: config.SingletonOwnerLegacy, WorkerProfile: profile}
		if !waits[workerMaintenanceResource(legacy)] {
			t.Fatalf("does not wait for the %s profile's lease %q", profile, workerMaintenanceResource(legacy))
		}
	}
	if !waits["scheduler"] {
		t.Fatal("does not wait for the API's elector")
	}
	if waits[workerMaintenanceResource(cfg)] {
		t.Fatal("waits for its own lease and would never start")
	}
}

// TestAControlOwnerWorkerWaitsForTheLegacyLeaseToEnd: while a legacy owner still holds its lease, the new
// owner does not campaign; it starts once that lease is resigned.
func TestAControlOwnerWorkerWaitsForTheLegacyLeaseToEnd(t *testing.T) {
	store := memory.NewLeaderStore()
	clock := &leaseTestClock{}
	clock.ns.Store(time.Unix(1000, 0).UnixNano())
	cfg := config.Config{LeaderResource: "scheduler", LeaderTerm: 20 * time.Millisecond, SingletonOwner: config.SingletonOwnerControl, WorkerProfile: config.WorkerProfileControl}
	legacy := cfg
	legacy.SingletonOwner = config.SingletonOwnerLegacy
	if _, _, err := store.Acquire(context.Background(), workerMaintenanceResource(legacy), "old-pod", time.Hour, clock.Now()); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		done <- waitForOtherOwners(context.Background(), cfg, store, clock, slog.New(slog.NewTextHandler(io.Discard, nil)))
	}()
	select {
	case err := <-done:
		t.Fatalf("returned while the legacy control lease was held: %v", err)
	case <-time.After(100 * time.Millisecond):
	}
	if err := store.Resign(context.Background(), workerMaintenanceResource(legacy), "old-pod", clock.Now()); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("never started after the legacy lease ended")
	}
	// A legacy worker starts at once while no control owner lease is held.
	if err := waitForOtherOwners(context.Background(), legacy, store, clock, slog.New(slog.NewTextHandler(io.Discard, nil))); err != nil {
		t.Fatal(err)
	}
}
