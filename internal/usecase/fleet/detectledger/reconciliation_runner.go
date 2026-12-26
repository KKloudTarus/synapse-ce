package detectledger

import (
	"context"
	"fmt"
	"log/slog"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

// A stalled tenant must yield the serial sweep so the remaining tenants can repair their detections.
const tenantReconciliationTimeout = time.Minute

// ReconciliationRunner repairs pending attributed detections within each tenant boundary.
type ReconciliationRunner struct {
	tenants    ports.DetectionReconciliationTenantStore
	reconciler ports.PendingDetectionReconciler
	log        *slog.Logger
	sweep      chan struct{} // one sweep owns the continuation map at a time
	cursors    map[shared.ID]ports.PendingCursor

	// Set together by SetCorrelationResume, or both nil without correlation.
	backlog func(context.Context) ([]shared.ID, error)
	resume  func(context.Context, shared.ID)
}

// SetCorrelationResume makes every pass continue the correlation that no run is advancing: backlog lists the
// ctx tenant's engagements that wait, and resume starts a run for one of them without waiting for it.
func (r *ReconciliationRunner) SetCorrelationResume(backlog func(context.Context) ([]shared.ID, error), resume func(context.Context, shared.ID)) {
	r.backlog, r.resume = backlog, resume
}

func (r *ReconciliationRunner) resumeCorrelation(ctx context.Context) {
	if r.backlog == nil {
		return
	}
	listCtx, cancel := context.WithTimeout(ctx, tenantReconciliationTimeout)
	engagements, err := r.backlog(listCtx)
	cancel()
	if err != nil {
		if ctx.Err() == nil {
			tenantID, _ := shared.TenantFrom(ctx)
			r.log.Error("correlation backlog discovery failed", "tenant", tenantID, "err", err)
		}
		return
	}
	for _, engagementID := range engagements {
		r.resume(ctx, engagementID) // not listCtx: the run outlives this visit and ends with the pass owner
	}
}

func NewReconciliationRunner(
	tenants ports.DetectionReconciliationTenantStore,
	reconciler ports.PendingDetectionReconciler,
	log *slog.Logger,
) (*ReconciliationRunner, error) {
	if tenants == nil || reconciler == nil || log == nil {
		return nil, fmt.Errorf("%w: detection reconciliation runner is missing a dependency", shared.ErrValidation)
	}
	return &ReconciliationRunner{tenants: tenants, reconciler: reconciler, log: log, sweep: make(chan struct{}, 1)}, nil
}

// RunOnce enumerates tenant scopes globally, then rebinds every repair call to its tenant.
func (r *ReconciliationRunner) RunOnce(ctx context.Context) error {
	select {
	case r.sweep <- struct{}{}:
		defer func() { <-r.sweep }()
	case <-ctx.Done():
		return ctx.Err()
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	tenantIDs, err := r.tenants.ListTenantIDs(ctx)
	if err != nil {
		return fmt.Errorf("list detection reconciliation tenants: %w", err)
	}
	// A missing tenant no longer owns a continuation. Keep unvisited tenants' progress if the
	// owner is cancelled partway through the sweep.
	cursors := make(map[shared.ID]ports.PendingCursor, min(len(r.cursors), len(tenantIDs)))
	for _, id := range tenantIDs {
		if cursor, ok := r.cursors[id]; ok {
			cursors[id] = cursor
		}
	}
	r.cursors = cursors
	for _, tenantID := range tenantIDs {
		if err := ctx.Err(); err != nil {
			return err
		}
		if tenantID.IsZero() {
			// See the note in the tenant lister: the legacy empty-id row is filtered there, and a zero
			// id cannot be reconciled under RLS, so this is a skip and not an error.
			r.log.Debug("detection reconciliation skipped a zero tenant")
			continue
		}
		r.resumeCorrelation(shared.WithTenant(ctx, tenantID))
		tenantCtx, cancel := context.WithTimeout(shared.WithTenant(ctx, tenantID), tenantReconciliationTimeout)
		completed, next, err := r.reconciler.ResumePendingDetections(tenantCtx, r.cursors[tenantID])
		cancel()
		if next == (ports.PendingCursor{}) {
			delete(r.cursors, tenantID)
		} else {
			r.cursors[tenantID] = next
		}
		if err != nil {
			// A pass that failed on some detections still completed the others.
			r.log.Error("detection reconciliation failed", "tenant", tenantID, "completed", completed, "err", err)
			continue
		}
		if completed > 0 {
			r.log.Info("pending detections reconciled", "tenant", tenantID, "count", completed)
		}
	}
	return ctx.Err()
}

// RunPeriodic keeps repair bounded by process cancellation and uses a safe default interval.
func (r *ReconciliationRunner) RunPeriodic(ctx context.Context, interval time.Duration) {
	if interval <= 0 {
		interval = time.Minute
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if err := r.RunOnce(ctx); err != nil && ctx.Err() == nil {
				r.log.Error("detection reconciliation run failed", "err", err)
			}
		}
	}
}
