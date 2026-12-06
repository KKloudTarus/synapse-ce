package telemetryingest

import (
	"context"
	"fmt"
	"runtime/debug"
	"sync"

	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

// detectionReconcileRuns coalesces the pending-detection reconciliation that every durable telemetry batch
// asks for (#1822). A pass covers the whole tenant, so the batches of one tenant can share one: at most one
// pass runs per tenant, and the batches that arrive while it runs all wait for the single pass scheduled
// after it. A burst of batches costs two passes at most, not one per batch.
//
// A batch never joins a pass that has already started. That pass may have read the batch's detections
// before their telemetry became durable, so only a pass that starts after the batch's commit is sure to
// see them. Every waiter gets the result of the pass it joined, as it got the result of its own pass
// before, so a failure still reaches the agent and its retry asks for a new pass.
//
// A batch that commits while a pass runs waits for the rest of that pass and for the next one, so it can
// wait up to two passes where it used to wait for one; the database runs one pass for the whole burst.
//
// A pass runs on its own goroutine, detached from the cancellation of the request that scheduled it, so
// one agent going away does not cancel the pass for the others. It is cancelled when every batch waiting
// for it has gone, and a scheduled pass that nobody waits for any more never starts. There is at most one
// goroutine per tenant with a batch in flight. The reconciler must return when its context ends: until a
// pass returns, the next one cannot start, and every batch of the tenant waits.
type detectionReconcileRuns struct {
	reconciler ports.PendingDetectionReconciler
	mu         sync.Mutex
	tenants    map[shared.ID]*tenantReconcileRuns // present while the tenant's goroutine runs
}

type tenantReconcileRuns struct {
	next *reconcilePass // the pass that starts when the running one ends; nil when none is scheduled
}

type reconcilePass struct {
	ctx     context.Context
	cancel  context.CancelFunc
	done    chan struct{} // closed when the pass has ended; completed and err are set before
	waiters int
	started bool

	completed int
	err       error
}

func newDetectionReconcileRuns(reconciler ports.PendingDetectionReconciler) *detectionReconcileRuns {
	return &detectionReconcileRuns{reconciler: reconciler, tenants: map[shared.ID]*tenantReconcileRuns{}}
}

// reconcile waits for a reconciliation pass of the tenant bound to ctx that starts after this call, and
// returns that pass's result, or the cancellation of ctx if it ends first.
func (r *detectionReconcileRuns) reconcile(ctx context.Context) (int, error) {
	tenantID, ok := shared.TenantFrom(ctx)
	if !ok || tenantID.IsZero() {
		return 0, fmt.Errorf("%w: detection reconciliation requires a tenant in context", shared.ErrValidation)
	}
	r.mu.Lock()
	runs, running := r.tenants[tenantID]
	if !running {
		runs = &tenantReconcileRuns{}
		r.tenants[tenantID] = runs
	}
	pass := runs.next
	if pass == nil {
		passCtx, cancel := context.WithCancel(context.WithoutCancel(ctx))
		pass = &reconcilePass{ctx: passCtx, cancel: cancel, done: make(chan struct{})}
		runs.next = pass
	}
	pass.waiters++
	r.mu.Unlock()
	if !running {
		go r.drain(tenantID, runs)
	}

	select {
	case <-pass.done:
		return pass.completed, pass.err
	case <-ctx.Done():
		r.leave(runs, pass)
		return 0, ctx.Err()
	}
}

// leave withdraws one waiter. The last one to leave cancels the pass, and unschedules it when it has not
// started.
func (r *detectionReconcileRuns) leave(runs *tenantReconcileRuns, pass *reconcilePass) {
	r.mu.Lock()
	defer r.mu.Unlock()
	pass.waiters--
	if pass.waiters > 0 {
		return
	}
	if !pass.started && runs.next == pass {
		runs.next = nil
	}
	pass.cancel()
}

// drain runs the tenant's scheduled passes one after another until none is left.
func (r *detectionReconcileRuns) drain(tenantID shared.ID, runs *tenantReconcileRuns) {
	for {
		r.mu.Lock()
		pass := runs.next
		if pass == nil {
			delete(r.tenants, tenantID)
			r.mu.Unlock()
			return
		}
		runs.next, pass.started = nil, true
		r.mu.Unlock()

		pass.completed, pass.err = r.run(pass.ctx)
		pass.cancel()
		close(pass.done)
	}
}

// run turns a panic into the pass's error. The pass used to run on the request goroutine, where the HTTP
// server recovered a panic and logged its stack; on this goroutine it would end the process. The error
// carries the stack and wraps no error class, so the HTTP layer logs it and answers "internal error".
func (r *detectionReconcileRuns) run(ctx context.Context) (completed int, err error) {
	defer func() {
		if p := recover(); p != nil {
			completed, err = 0, fmt.Errorf("pending detection reconciliation panicked: %v\n%s", p, debug.Stack())
		}
	}()
	return r.reconciler.ReconcilePendingDetections(ctx)
}
