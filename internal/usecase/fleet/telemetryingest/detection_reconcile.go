package telemetryingest

import (
	"context"
	"log/slog"
	"slices"
	"sync"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

// Leave database capacity for ingest. A tenant that cannot take an eager slot still has durable
// pending detection records for the periodic reconciliation runner.
const maxEagerDetectionTenants = 4
const eagerDetectionTimeout = time.Minute

type detectionReconcileRuns struct {
	lifetime   context.Context
	reconciler ports.PendingDetectionReconciler

	mu      sync.Mutex
	tenants map[shared.ID]bool // one worker per entry; true when a post-commit pass is pending
	// Recent interrupted visits can resume on another submission after their workers have exited.
	// Keep at most one saved position per eager slot. Periodic repair tracks every discovered tenant.
	saved []eagerDetectionCursor
}

type eagerDetectionCursor struct {
	tenant shared.ID
	after  ports.PendingCursor
}

func newDetectionReconcileRuns(lifetime context.Context, reconciler ports.PendingDetectionReconciler) *detectionReconcileRuns {
	return &detectionReconcileRuns{lifetime: lifetime, reconciler: reconciler, tenants: make(map[shared.ID]bool)}
}

// schedule returns as soon as it signals the worker. A commit during an active pass requests one
// follow-up because the active pass may already have read the affected detections.
func (r *detectionReconcileRuns) schedule(request context.Context) {
	tenantID, ok := shared.TenantFrom(request)
	if !ok || r.lifetime.Err() != nil {
		return
	}

	r.mu.Lock()
	defer r.mu.Unlock()
	_, running := r.tenants[tenantID]
	if !running && len(r.tenants) == maxEagerDetectionTenants {
		return
	}
	r.tenants[tenantID] = true
	if !running {
		var cursor ports.PendingCursor
		for i, saved := range r.saved {
			if saved.tenant == tenantID {
				cursor = saved.after
				r.saved = slices.Delete(r.saved, i, i+1)
				break
			}
		}
		go r.drain(tenantID, cursor)
	}
}

func (r *detectionReconcileRuns) drain(tenantID shared.ID, cursor ports.PendingCursor) {
	ctx := shared.WithTenant(r.lifetime, tenantID)
	for {
		r.mu.Lock()
		if !r.tenants[tenantID] || ctx.Err() != nil {
			if cursor != (ports.PendingCursor{}) && ctx.Err() == nil {
				if len(r.saved) == maxEagerDetectionTenants {
					r.saved = slices.Delete(r.saved, 0, 1)
				}
				r.saved = append(r.saved, eagerDetectionCursor{tenant: tenantID, after: cursor})
			}
			delete(r.tenants, tenantID)
			r.mu.Unlock()
			return
		}
		r.tenants[tenantID] = false
		r.mu.Unlock()

		cursor = r.run(ctx, cursor)
	}
}

func (r *detectionReconcileRuns) run(parent context.Context, after ports.PendingCursor) (next ports.PendingCursor) {
	ctx, cancel := context.WithTimeout(parent, eagerDetectionTimeout)
	defer cancel()
	// A reconciler may include private detection details in either an error or a panic.
	defer func() {
		if recover() != nil {
			next = after
			slog.ErrorContext(ctx, "eager detection reconciliation panicked")
		}
	}()
	_, next, err := r.reconciler.ResumePendingDetections(ctx, after)
	if err != nil && ctx.Err() == nil {
		slog.WarnContext(ctx, "eager detection reconciliation failed")
	}
	return next
}
