package telemetryingest

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
)

type recordedPass struct {
	tenant    shared.ID
	cancelled bool
}

// passRecorder is a tenant pass that records each run. Pass n waits for holds[n] to close, or for its
// context to end, and then returns n as its completed count.
type passRecorder struct {
	mu      sync.Mutex
	passes  []recordedPass
	holds   map[int]chan struct{}
	panicOn int
	err     error
	started chan int
}

func newPassRecorder(holds ...int) *passRecorder {
	r := &passRecorder{holds: map[int]chan struct{}{}, started: make(chan int, 256)}
	for _, n := range holds {
		r.holds[n] = make(chan struct{})
	}
	return r
}

func (r *passRecorder) ReconcilePendingDetections(ctx context.Context) (int, error) {
	tenantID, _ := shared.TenantFrom(ctx)
	r.mu.Lock()
	r.passes = append(r.passes, recordedPass{tenant: tenantID})
	n := len(r.passes)
	hold, panicOn, err := r.holds[n], r.panicOn, r.err
	r.mu.Unlock()
	r.started <- n
	if n == panicOn {
		panic("reconciler bug")
	}
	if hold != nil {
		select {
		case <-hold:
		case <-ctx.Done():
			r.mu.Lock()
			r.passes[n-1].cancelled = true
			r.mu.Unlock()
			return 0, ctx.Err()
		}
	}
	return n, err
}

func (r *passRecorder) release(n int) { close(r.holds[n]) }

func (r *passRecorder) snapshot() []recordedPass {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]recordedPass(nil), r.passes...)
}

func (r *passRecorder) waitStarted(t *testing.T, want int) {
	t.Helper()
	select {
	case n := <-r.started:
		if n != want {
			t.Fatalf("pass %d started, want pass %d", n, want)
		}
	case <-time.After(10 * time.Second):
		t.Fatalf("pass %d did not start", want)
	}
}

// scheduledWaiters is how many batches wait for the tenant's scheduled pass.
func (r *detectionReconcileRuns) scheduledWaiters(tenantID shared.ID) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	if runs := r.tenants[tenantID]; runs != nil && runs.next != nil {
		return runs.next.waiters
	}
	return 0
}

func (r *detectionReconcileRuns) idle() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.tenants) == 0
}

func eventually(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting until %s", what)
		}
		time.Sleep(time.Millisecond)
	}
}

type reconcileOutcome struct {
	completed int
	err       error
}

func reconcileAsync(r *detectionReconcileRuns, ctx context.Context) <-chan reconcileOutcome {
	out := make(chan reconcileOutcome, 1)
	go func() {
		completed, err := r.reconcile(ctx)
		out <- reconcileOutcome{completed: completed, err: err}
	}()
	return out
}

func receive(t *testing.T, ch <-chan reconcileOutcome) reconcileOutcome {
	t.Helper()
	select {
	case got := <-ch:
		return got
	case <-time.After(10 * time.Second):
		t.Fatal("reconcile did not return")
		return reconcileOutcome{}
	}
}

func tenantCtx(id shared.ID) context.Context { return shared.WithTenant(context.Background(), id) }

// A burst of batches that arrives while a pass runs costs one more pass, not one per batch, and every
// batch of the burst is served by that later pass: the running one may have read their detections before
// their telemetry was durable.
func TestDetectionReconcileRunsCoalescesABurstIntoOneMorePass(t *testing.T) {
	const burst = 64
	rec := newPassRecorder(1)
	runs := newDetectionReconcileRuns(rec)
	first := reconcileAsync(runs, tenantCtx(tenant))
	rec.waitStarted(t, 1)

	outcomes := make([]<-chan reconcileOutcome, burst)
	for i := range outcomes {
		outcomes[i] = reconcileAsync(runs, tenantCtx(tenant))
	}
	eventually(t, "the burst waits for the scheduled pass", func() bool { return runs.scheduledWaiters(tenant) == burst })
	rec.release(1)

	if got := receive(t, first); got.err != nil || got.completed != 1 {
		t.Fatalf("first batch = %+v, want the result of pass 1", got)
	}
	for i, ch := range outcomes {
		if got := receive(t, ch); got.err != nil || got.completed != 2 {
			t.Fatalf("batch %d of the burst = %+v, want the result of pass 2", i, got)
		}
	}
	if passes := rec.snapshot(); len(passes) != 2 {
		t.Fatalf("passes = %d for %d batches, want 2", len(passes), burst+1)
	}
	eventually(t, "the tenant's runner exits", runs.idle)
}

// Batches that arrive one after another each get a pass of their own: there is nothing to share.
func TestDetectionReconcileRunsRunsAPassPerSequentialBatch(t *testing.T) {
	rec := newPassRecorder()
	runs := newDetectionReconcileRuns(rec)
	for want := 1; want <= 3; want++ {
		if completed, err := runs.reconcile(tenantCtx(tenant)); err != nil || completed != want {
			t.Fatalf("batch %d = %d, %v; want pass %d", want, completed, err, want)
		}
	}
}

// Every batch that waited for a pass gets that pass's failure, so each agent learns that its detections
// are not reconciled yet and retries.
func TestDetectionReconcileRunsGivesEveryWaiterThePassFailure(t *testing.T) {
	rec := newPassRecorder(1)
	rec.err = errors.New("telemetry store unavailable")
	runs := newDetectionReconcileRuns(rec)
	first := reconcileAsync(runs, tenantCtx(tenant))
	rec.waitStarted(t, 1)
	waiters := []<-chan reconcileOutcome{reconcileAsync(runs, tenantCtx(tenant)), reconcileAsync(runs, tenantCtx(tenant)), reconcileAsync(runs, tenantCtx(tenant))}
	eventually(t, "three batches wait", func() bool { return runs.scheduledWaiters(tenant) == 3 })
	rec.release(1)

	if got := receive(t, first); !errors.Is(got.err, rec.err) {
		t.Fatalf("first batch err = %v, want the pass failure", got.err)
	}
	for i, ch := range waiters {
		if got := receive(t, ch); !errors.Is(got.err, rec.err) || got.completed != 2 {
			t.Fatalf("waiter %d = %+v, want pass 2's failure", i, got)
		}
	}
}

// Tenants never share a pass. A pass runs under the tenant of the batches that wait for it, and a tenant
// whose pass is slow does not hold up another tenant.
func TestDetectionReconcileRunsKeepsTenantsApart(t *testing.T) {
	const tenantA, tenantB = shared.ID("tenant-a"), shared.ID("tenant-b")
	rec := newPassRecorder(1)
	runs := newDetectionReconcileRuns(rec)
	slowA := reconcileAsync(runs, tenantCtx(tenantA))
	rec.waitStarted(t, 1)
	nextA := reconcileAsync(runs, tenantCtx(tenantA))
	eventually(t, "tenant A schedules a pass", func() bool { return runs.scheduledWaiters(tenantA) == 1 })

	// Tenant A's pass is still held; B's batch neither joins it nor waits for it.
	if got := receive(t, reconcileAsync(runs, tenantCtx(tenantB))); got.err != nil || got.completed != 2 {
		t.Fatalf("tenant B = %+v, want its own pass 2 while A's pass runs", got)
	}
	if got := runs.scheduledWaiters(tenantA); got != 1 {
		t.Fatalf("tenant A's scheduled pass has %d waiters, want 1: B must not join it", got)
	}
	rec.release(1)
	if got := receive(t, slowA); got.err != nil || got.completed != 1 {
		t.Fatalf("tenant A's first batch = %+v, want pass 1", got)
	}
	if got := receive(t, nextA); got.err != nil || got.completed != 3 {
		t.Fatalf("tenant A's second batch = %+v, want pass 3", got)
	}
	passes := rec.snapshot()
	want := []shared.ID{tenantA, tenantB, tenantA}
	if len(passes) != len(want) {
		t.Fatalf("passes = %+v, want %v", passes, want)
	}
	for i, pass := range passes {
		if pass.tenant != want[i] {
			t.Fatalf("pass %d ran under tenant %q, want %q", i+1, pass.tenant, want[i])
		}
	}
}

// A batch without a tenant asks for nothing: there is no tenant pass to run.
func TestDetectionReconcileRunsNeedsATenant(t *testing.T) {
	rec := newPassRecorder()
	runs := newDetectionReconcileRuns(rec)
	if _, err := runs.reconcile(context.Background()); !errors.Is(err, shared.ErrValidation) {
		t.Fatalf("err = %v, want validation", err)
	}
	if passes := rec.snapshot(); len(passes) != 0 || !runs.idle() {
		t.Fatalf("passes = %+v, idle = %t; want none", passes, runs.idle())
	}
}

// A running pass whose only batch went away is cancelled, as the pass of a cancelled request was before,
// and the tenant's next batch gets a pass of its own.
func TestDetectionReconcileRunsCancelsARunningPassNobodyWaitsFor(t *testing.T) {
	rec := newPassRecorder(1)
	runs := newDetectionReconcileRuns(rec)
	ctx, cancel := context.WithCancel(tenantCtx(tenant))
	gone := reconcileAsync(runs, ctx)
	rec.waitStarted(t, 1)
	cancel()
	if got := receive(t, gone); !errors.Is(got.err, context.Canceled) {
		t.Fatalf("cancelled batch = %+v, want its cancellation", got)
	}
	eventually(t, "the abandoned pass ends", runs.idle)
	if passes := rec.snapshot(); len(passes) != 1 || !passes[0].cancelled {
		t.Fatalf("passes = %+v, want pass 1 cancelled", passes)
	}
	if completed, err := runs.reconcile(tenantCtx(tenant)); err != nil || completed != 2 {
		t.Fatalf("next batch = %d, %v; want pass 2", completed, err)
	}
}

// A scheduled pass whose only batch went away never starts.
func TestDetectionReconcileRunsDropsAScheduledPassNobodyWaitsFor(t *testing.T) {
	rec := newPassRecorder(1)
	runs := newDetectionReconcileRuns(rec)
	first := reconcileAsync(runs, tenantCtx(tenant))
	rec.waitStarted(t, 1)
	ctx, cancel := context.WithCancel(tenantCtx(tenant))
	gone := reconcileAsync(runs, ctx)
	eventually(t, "the batch waits for the scheduled pass", func() bool { return runs.scheduledWaiters(tenant) == 1 })
	cancel()
	if got := receive(t, gone); !errors.Is(got.err, context.Canceled) {
		t.Fatalf("cancelled batch = %+v, want its cancellation", got)
	}
	rec.release(1)
	if got := receive(t, first); got.err != nil || got.completed != 1 {
		t.Fatalf("first batch = %+v, want pass 1", got)
	}
	eventually(t, "the runner exits", runs.idle)
	if passes := rec.snapshot(); len(passes) != 1 {
		t.Fatalf("passes = %+v, want the abandoned pass never started", passes)
	}
}

// One batch going away does not cancel the pass for the batches still waiting for it.
func TestDetectionReconcileRunsKeepsAPassOthersWaitFor(t *testing.T) {
	rec := newPassRecorder(1, 2)
	runs := newDetectionReconcileRuns(rec)
	first := reconcileAsync(runs, tenantCtx(tenant))
	rec.waitStarted(t, 1)
	ctx, cancel := context.WithCancel(tenantCtx(tenant))
	defer cancel()
	// The batch that goes away schedules the pass, so the pass must not inherit its cancellation.
	gone := reconcileAsync(runs, ctx)
	eventually(t, "the first batch schedules the pass", func() bool { return runs.scheduledWaiters(tenant) == 1 })
	stays := reconcileAsync(runs, tenantCtx(tenant))
	eventually(t, "two batches wait", func() bool { return runs.scheduledWaiters(tenant) == 2 })
	rec.release(1)
	receive(t, first)
	rec.waitStarted(t, 2)
	cancel()
	if got := receive(t, gone); !errors.Is(got.err, context.Canceled) {
		t.Fatalf("cancelled batch = %+v, want its cancellation", got)
	}
	rec.release(2)
	if got := receive(t, stays); got.err != nil || got.completed != 2 {
		t.Fatalf("remaining batch = %+v, want pass 2 to finish", got)
	}
	if passes := rec.snapshot(); len(passes) != 2 || passes[1].cancelled {
		t.Fatalf("passes = %+v, want pass 2 not cancelled", passes)
	}
}

// A pass that panics fails its batches instead of ending the process, and the tenant's next batch runs.
func TestDetectionReconcileRunsTurnsAPanicIntoAnError(t *testing.T) {
	rec := newPassRecorder()
	rec.panicOn = 1
	runs := newDetectionReconcileRuns(rec)
	_, err := runs.reconcile(tenantCtx(tenant))
	if err == nil || !strings.Contains(err.Error(), "panicked: reconciler bug") || !strings.Contains(err.Error(), "ReconcilePendingDetections") {
		t.Fatalf("err = %v, want the panic and its stack as an error", err)
	}
	for _, class := range []error{shared.ErrValidation, shared.ErrForbidden, shared.ErrConflict, shared.ErrNotFound, shared.ErrSaturated} {
		if errors.Is(err, class) {
			t.Fatalf("the panic error wraps %v; it must reach the HTTP layer as an internal error", class)
		}
	}
	if completed, err := runs.reconcile(tenantCtx(tenant)); err != nil || completed != 2 {
		t.Fatalf("next batch = %d, %v; want pass 2", completed, err)
	}
}

// #1822 end to end: telemetry batches committed while a reconciliation pass runs share the next pass. All
// of them are accepted and every one of them waited for a pass that started after its commit.
func TestIngestCoalescesDetectionReconciliationAcrossConcurrentBatches(t *testing.T) {
	const batches = 8 // the stream's optimistic retry budget allows 8 concurrent writers
	h := newHarness(t)
	rec := newPassRecorder(1)
	h.svc.SetDetectionReconciler(rec)

	first := make(chan error, 1)
	go func() {
		_, err := h.svc.Ingest(h.ctx, "agent-1", h.signedBatch(1, 1, 0, "e1"))
		first <- err
	}()
	rec.waitStarted(t, 1)

	var wg sync.WaitGroup
	errs := make([]error, batches-1)
	for i := range errs {
		seq := uint64(i + 2)
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, errs[i] = h.svc.Ingest(h.ctx, "agent-1", h.signedBatch(1, seq, seq-1, shared.ID(fmt.Sprintf("e%d", seq))))
		}()
	}
	eventually(t, "every later batch waits for the scheduled pass", func() bool {
		return h.svc.detections.scheduledWaiters(tenant) == batches-1
	})
	rec.release(1)
	if err := <-first; err != nil {
		t.Fatalf("first batch: %v", err)
	}
	wg.Wait()
	for i, err := range errs {
		if err != nil {
			t.Fatalf("batch %d: %v", i+2, err)
		}
	}
	if passes := rec.snapshot(); len(passes) != 2 {
		t.Fatalf("reconciliation passes = %d for %d batches, want 2", len(passes), batches)
	}
	if state, err := h.transport.StreamState(h.ctx, "agent-1", h.stream, 1); err != nil || state.Contiguous != batches {
		t.Fatalf("stream state = %+v, %v; want ACK %d", state, err, batches)
	}
}
