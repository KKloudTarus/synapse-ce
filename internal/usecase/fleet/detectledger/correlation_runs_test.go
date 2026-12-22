package detectledger

import (
	"context"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
)

// Reruns read the newest request's context and actor. Under -race this fails while the run goroutine
// reads them outside the lock that schedule writes them under (#1825).
func TestCorrelationRunsReadTheRerunRequestUnderTheLock(t *testing.T) {
	runs := newCorrelationRuns()
	var calls atomic.Int64
	for i := 0; i < 500; i++ {
		ctx := shared.WithTenant(context.Background(), "tenant-a")
		runs.schedule(ctx, fmt.Sprintf("actor-%d", i), "tenant-a", "eng-1", func(context.Context, string) bool { calls.Add(1); return false })
	}
	runs.wait()
	if calls.Load() == 0 {
		t.Fatal("no correlation run executed")
	}
}

// Runs coalesce per engagement of a tenant. A request of tenant B for an engagement id that tenant A is
// correlating starts its own run under tenant B's context; it neither waits behind A's run nor turns into
// a rerun of A's key (#1825).
func TestCorrelationRunsKeepTenantsApart(t *testing.T) {
	runs := newCorrelationRuns()
	release := make(chan struct{})
	started := make(chan shared.ID, 4)
	var mu sync.Mutex
	ran := map[shared.ID]int{}
	run := func(ctx context.Context, _ string) bool {
		tenant, _ := shared.TenantFrom(ctx)
		mu.Lock()
		ran[tenant]++
		mu.Unlock()
		started <- tenant
		if tenant == "tenant-a" {
			<-release
		}
		return false
	}
	runs.schedule(shared.WithTenant(context.Background(), "tenant-a"), "a", "tenant-a", "eng-1", run)
	if got := <-started; got != "tenant-a" {
		t.Fatalf("first run under %s, want tenant-a", got)
	}
	runs.schedule(shared.WithTenant(context.Background(), "tenant-b"), "b", "tenant-b", "eng-1", run)
	select {
	case got := <-started:
		if got != "tenant-b" {
			t.Fatalf("second run under %s, want tenant-b", got)
		}
	case <-time.After(5 * time.Second):
		close(release)
		runs.wait()
		t.Fatal("tenant B's run waited behind tenant A's run of the same engagement id")
	}
	close(release)
	runs.wait()
	mu.Lock()
	defer mu.Unlock()
	if ran["tenant-a"] != 1 || ran["tenant-b"] != 1 {
		t.Fatalf("runs = %v, want one per tenant", ran)
	}
}

// Requests that arrive while a run is in flight coalesce into one rerun, and the rerun carries the newest
// request's actor.
func TestCorrelationRunsRerunWithTheNewestRequest(t *testing.T) {
	runs := newCorrelationRuns()
	release := make(chan struct{})
	started := make(chan string, 4)
	var mu sync.Mutex
	var actors []string
	run := func(_ context.Context, actor string) bool {
		mu.Lock()
		actors = append(actors, actor)
		mu.Unlock()
		started <- actor
		if actor == "a" {
			<-release
		}
		return false
	}
	ctx := shared.WithTenant(context.Background(), "tenant-a")
	runs.schedule(ctx, "a", "tenant-a", "eng-1", run)
	<-started
	runs.schedule(ctx, "b", "tenant-a", "eng-1", run)
	runs.schedule(ctx, "c", "tenant-a", "eng-1", run)
	close(release)
	runs.wait()
	mu.Lock()
	defer mu.Unlock()
	if fmt.Sprint(actors) != "[a c]" {
		t.Fatalf("runs = %v, want [a c]: one rerun, with the newest actor", actors)
	}
}
