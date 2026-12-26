package detectledger

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

// Reruns read the newest request's context and actor. Under -race this fails while the run goroutine
// reads them outside the lock that schedule writes them under (#1825).
func TestCorrelationRunsReadTheRerunRequestUnderTheLock(t *testing.T) {
	runs := newCorrelationRuns()
	var calls atomic.Int64
	for i := 0; i < 500; i++ {
		ctx := shared.WithTenant(context.Background(), "tenant-a")
		runs.schedule(ctx, fmt.Sprintf("actor-%d", i), 1, "tenant-a", "eng-1", func(context.Context, string, int) { calls.Add(1) })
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
	run := func(ctx context.Context, _ string, _ int) {
		tenant, _ := shared.TenantFrom(ctx)
		mu.Lock()
		ran[tenant]++
		mu.Unlock()
		started <- tenant
		if tenant == "tenant-a" {
			<-release
		}
	}
	runs.schedule(shared.WithTenant(context.Background(), "tenant-a"), "a", 1, "tenant-a", "eng-1", run)
	if got := <-started; got != "tenant-a" {
		t.Fatalf("first run under %s, want tenant-a", got)
	}
	runs.schedule(shared.WithTenant(context.Background(), "tenant-b"), "b", 1, "tenant-b", "eng-1", run)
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
	run := func(_ context.Context, actor string, _ int) {
		mu.Lock()
		actors = append(actors, actor)
		mu.Unlock()
		started <- actor
		if actor == "a" {
			<-release
		}
	}
	ctx := shared.WithTenant(context.Background(), "tenant-a")
	runs.schedule(ctx, "a", 1, "tenant-a", "eng-1", run)
	<-started
	runs.schedule(ctx, "b", 1, "tenant-a", "eng-1", run)
	runs.schedule(ctx, "c", 1, "tenant-a", "eng-1", run)
	close(release)
	runs.wait()
	mu.Lock()
	defer mu.Unlock()
	if fmt.Sprint(actors) != "[a c]" {
		t.Fatalf("runs = %v, want [a c]: one rerun, with the newest actor", actors)
	}
}

// startedRun receives the next started run. The timeout only ends a failing test.
func startedRun(t *testing.T, started <-chan string) string {
	t.Helper()
	select {
	case run := <-started:
		return run
	case <-time.After(5 * time.Second):
		t.Fatal("no correlation run started")
		return ""
	}
}

// heldRuns schedules runs that report "engagement actor" when they start and end when released.
type heldRuns struct {
	runs    *correlationRuns
	started chan string
	release chan struct{}
}

func newHeldRuns() *heldRuns {
	return &heldRuns{runs: newCorrelationRuns(), started: make(chan string, 32), release: make(chan struct{})}
}

func (h *heldRuns) schedule(actor string, engagementID shared.ID) {
	h.runs.schedule(context.Background(), actor, 1, "t1", engagementID, func(_ context.Context, runActor string, _ int) {
		h.started <- engagementID.String() + " " + runActor
		<-h.release
	})
}

// Resumed runs hold at most two of the slots, so the others stay free for runs that a batch asked for.
func TestResumedCorrelationRunsLeaveSlotsForBatches(t *testing.T) {
	h := newHeldRuns()
	for i := range 6 {
		h.schedule(correlationResumeActor, shared.ID(fmt.Sprintf("resumed-%d", i)))
	}
	for range 2 {
		if got := startedRun(t, h.started); !strings.HasSuffix(got, correlationResumeActor) {
			t.Fatalf("started %q, want a resumed run", got)
		}
	}
	for _, engagementID := range []shared.ID{"batch-1", "batch-2"} {
		h.schedule("agent-1", engagementID)
		if got, want := startedRun(t, h.started), engagementID.String()+" agent-1"; got != want {
			t.Fatalf("started %q, want %q: resumed runs hold more than two slots", got, want)
		}
	}
	close(h.release)
	h.runs.wait()
}

// A batch for an engagement whose resumed run still waits for its turn takes that run's place and does not
// wait behind the other resumed runs.
func TestQueuedResumeGivesWayToABatch(t *testing.T) {
	h := newHeldRuns()
	h.schedule(correlationResumeActor, "resumed-1")
	h.schedule(correlationResumeActor, "resumed-2")
	startedRun(t, h.started)
	startedRun(t, h.started)
	h.schedule(correlationResumeActor, "eng-1")
	h.schedule("agent-1", "eng-1")
	if got := startedRun(t, h.started); got != "eng-1 agent-1" {
		t.Fatalf("started %q, want the batch's run of eng-1", got)
	}
	close(h.release)
	h.runs.wait()
	if len(h.started) != 0 {
		t.Fatalf("an extra run started: %q", <-h.started)
	}
}

// The rerun that a batch asked for during a resumed run is not a resumed run, so it holds no resume turn.
func TestBatchRerunAfterAResumedRunHoldsNoResumeTurn(t *testing.T) {
	runs := newCorrelationRuns()
	started := make(chan string, 8)
	releaseResume, releaseRest := make(chan struct{}), make(chan struct{})
	run := func(engagementID string) func(context.Context, string, int) {
		return func(_ context.Context, actor string, _ int) {
			started <- engagementID + " " + actor
			if engagementID == "eng-1" && actor == correlationResumeActor {
				<-releaseResume
				return
			}
			<-releaseRest
		}
	}
	ctx := context.Background()
	runs.schedule(ctx, correlationResumeActor, 0, "t1", "eng-1", run("eng-1"))
	startedRun(t, started)
	runs.schedule(ctx, "agent-1", 1, "t1", "eng-1", run("eng-1"))
	close(releaseResume)
	if got := startedRun(t, started); got != "eng-1 agent-1" {
		t.Fatalf("started %q, want the batch rerun", got)
	}
	runs.schedule(ctx, correlationResumeActor, 0, "t1", "eng-2", run("eng-2"))
	runs.schedule(ctx, correlationResumeActor, 0, "t1", "eng-3", run("eng-3"))
	startedRun(t, started)
	startedRun(t, started)
	close(releaseRest)
	runs.wait()
}

// A resumed run that waits for a resume slot leaves when the owner of the pass stops.
func TestQueuedResumeLeavesWhenItsContextEnds(t *testing.T) {
	runs := newCorrelationRuns()
	for range maxConcurrentResumes {
		runs.resumeSlots <- struct{}{}
	}
	ctx, stop := context.WithCancel(context.Background())
	ran := false
	runs.schedule(ctx, correlationResumeActor, 0, "t1", "eng-1", func(context.Context, string, int) { ran = true })
	stop()
	done := make(chan struct{})
	go func() {
		runs.wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the queued resumed run did not leave")
	}
	if ran {
		t.Fatal("a resumed run ran without a resume slot")
	}
}

// Two batches for one resumed run ask for a single rerun, and the second finds that it already gave way.
func TestQueuedResumeGivesWayOnceToTwoBatches(t *testing.T) {
	h := newHeldRuns()
	h.schedule(correlationResumeActor, "eng-1")
	startedRun(t, h.started)
	h.schedule("agent-1", "eng-1")
	h.schedule("agent-2", "eng-1")
	close(h.release)
	h.runs.wait()
	if got := startedRun(t, h.started); got != "eng-1 agent-2" || len(h.started) != 0 {
		t.Fatalf("rerun = %q with %d more, want one rerun for agent-2", got, len(h.started))
	}
}

func awaitRunSignal(t *testing.T, signal <-chan struct{}) {
	t.Helper()
	select {
	case <-signal:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for correlation run")
	}
}

func waitForRunCount(t *testing.T, wait func()) {
	t.Helper()
	done := make(chan struct{})
	go func() {
		wait()
		close(done)
	}()
	awaitRunSignal(t, done)
}

// A run that stands for several batches reports the detections of all of them, each batch in one run.
func TestCorrelationRunCountsTheDetectionsOfEveryBatchItJoins(t *testing.T) {
	cases := []struct {
		name   string
		first  int
		during []int
		want   []string // audited sealed count per run
	}{
		{name: "one batch", first: 3, want: []string{"3"}},
		{name: "one batch during the run", first: 3, during: []int{5}, want: []string{"3", "5"}},
		{name: "three batches during the run", first: 3, during: []int{5, 1, 7}, want: []string{"3", "13"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			runs := newCorrelationRuns()
			entered, release := make(chan struct{}), make(chan struct{})
			var got []string
			run := func(_ context.Context, _ string, sealed int) {
				got = append(got, fmt.Sprint(sealed))
				if len(got) == 1 {
					close(entered)
					select {
					case <-release:
					case <-t.Context().Done():
					}
				}
			}
			runs.schedule(t.Context(), "agent-1", tc.first, "t1", "eng-1", run)
			awaitRunSignal(t, entered)
			for _, sealed := range tc.during {
				runs.schedule(t.Context(), "agent-1", sealed, "t1", "eng-1", run)
			}
			close(release)
			waitForRunCount(t, runs.wait)
			if !slices.Equal(got, tc.want) {
				t.Fatalf("runs counted %v, want %v", got, tc.want)
			}
		})
	}
}

// Batches that join a rerun after an earlier rerun started count for the next one only.
func TestCorrelationRunDoesNotCarryTheCountOfAFinishedRun(t *testing.T) {
	runs := newCorrelationRuns()
	entered, release := make(chan struct{}), make(chan struct{}, 3)
	var got []int
	run := func(_ context.Context, _ string, sealed int) {
		got = append(got, sealed)
		select {
		case entered <- struct{}{}:
		case <-t.Context().Done():
			return
		}
		select {
		case <-release:
		case <-t.Context().Done():
		}
	}
	runs.schedule(t.Context(), "agent-1", 1, "t1", "eng-1", run)
	awaitRunSignal(t, entered)
	runs.schedule(t.Context(), "agent-1", 2, "t1", "eng-1", run)
	runs.schedule(t.Context(), "agent-1", 4, "t1", "eng-1", run)
	release <- struct{}{}
	awaitRunSignal(t, entered)
	runs.schedule(t.Context(), "agent-1", 8, "t1", "eng-1", run)
	release <- struct{}{}
	awaitRunSignal(t, entered)
	release <- struct{}{}
	waitForRunCount(t, runs.wait)
	if want := []int{1, 6, 8}; !slices.Equal(got, want) {
		t.Fatalf("runs counted %v, want %v", got, want)
	}
}

// The repair pass counts every detection it completed for an engagement.
func TestReconcilePendingDetectionsCountsWhatItCompletedPerEngagement(t *testing.T) {
	f := newPendingFixture(t, map[shared.ID][]shared.ID{"eng-1": {"a", "b", "c"}})
	f.svc.pendingPage = 2 // the engagement spans two pages of one pass
	f.svc.SetCorrelator(func(context.Context, string, shared.ID) (CorrelationProgress, error) {
		return CorrelationProgress{}, errors.New("incident store down") // the audit entry carries the count
	})
	f.telemetry.set(ports.TelemetryReferencesDurable, nil)
	if _, err := f.svc.ReconcilePendingDetections(tctx()); err != nil {
		t.Fatal(err)
	}
	waitForRunCount(t, f.svc.WaitCorrelation)
	if got := f.audit.last["detection.correlate_on_ingest_failed"].Metadata["sealed"]; got != "3" {
		t.Fatalf("audited sealed = %q, want 3", got)
	}
}
