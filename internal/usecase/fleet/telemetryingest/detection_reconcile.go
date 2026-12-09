package telemetryingest

import (
	"context"
	"log/slog"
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
		go r.drain(tenantID)
	}
}

func (r *detectionReconcileRuns) drain(tenantID shared.ID) {
	ctx := shared.WithTenant(r.lifetime, tenantID)
	for {
		r.mu.Lock()
		if !r.tenants[tenantID] || ctx.Err() != nil {
			delete(r.tenants, tenantID)
			r.mu.Unlock()
			return
		}
		r.tenants[tenantID] = false
		r.mu.Unlock()

		r.run(ctx)
	}
}

func (r *detectionReconcileRuns) run(parent context.Context) {
	ctx, cancel := context.WithTimeout(parent, eagerDetectionTimeout)
	defer cancel()
	// A reconciler may include private detection details in either an error or a panic.
	defer func() {
		if recover() != nil {
			slog.ErrorContext(ctx, "eager detection reconciliation panicked")
		}
	}()
	if _, err := r.reconciler.ReconcilePendingDetections(ctx); err != nil && ctx.Err() == nil {
		slog.WarnContext(ctx, "eager detection reconciliation failed")
	}
}
