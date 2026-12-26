package promotion

import (
	"context"
	"fmt"
	"log/slog"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

// findingRecoverer records findings that confirmed judgments of one engagement are missing.
type findingRecoverer interface {
	Recover(ctx context.Context, engagementID shared.ID) error
}

// ReconciliationRunner invokes a reconciler for every discovered tenant-bound engagement.
type ReconciliationRunner struct {
	scopes     ports.PromotionReconciliationScopeReader
	evaluator  ports.PromotionEvaluator
	reconciler ports.PromotionReconciler
	governance ports.GovernanceReconciler
	findings   findingRecoverer
	log        *slog.Logger
}

func NewReconciliationRunner(scopes ports.PromotionReconciliationScopeReader, evaluator ports.PromotionEvaluator, reconciler ports.PromotionReconciler, log *slog.Logger) (*ReconciliationRunner, error) {
	if scopes == nil || evaluator == nil || reconciler == nil || log == nil {
		return nil, fmt.Errorf("%w: promotion reconciliation runner is missing a dependency", shared.ErrValidation)
	}
	return &ReconciliationRunner{scopes: scopes, evaluator: evaluator, reconciler: reconciler, log: log}, nil
}

// SetGovernanceReconciler adds server-only durable governance recovery without
// granting the evaluator or any read path mutation authority.
func (r *ReconciliationRunner) SetGovernanceReconciler(governance ports.GovernanceReconciler) {
	r.governance = governance
}

// SetFindingRecovery adds the recovery of findings that confirmed judgments are missing.
func (r *ReconciliationRunner) SetFindingRecovery(findings findingRecoverer) { r.findings = findings }

// RunOnce reconciles every scope. Per-scope failures are logged and do not block
// other tenants; scope discovery and cancellation failures are returned.
func (r *ReconciliationRunner) RunOnce(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	scopes, err := r.scopes.ListPromotionReconciliationScopes(ctx)
	if err != nil {
		return fmt.Errorf("list promotion reconciliation scopes: %w", err)
	}
	for _, scope := range scopes {
		if err := ctx.Err(); err != nil {
			return err
		}
		if scope.TenantID.IsZero() || scope.EngagementID.IsZero() {
			r.log.Error("promotion reconciliation scope is invalid", "tenant", scope.TenantID, "engagement", scope.EngagementID)
			continue
		}
		scopeCtx := shared.WithTenant(ctx, scope.TenantID)
		if r.governance != nil {
			ready, err := r.governance.Reconcile(scopeCtx, scope.EngagementID)
			if err != nil {
				r.log.Error("governance reconciliation failed", "tenant", scope.TenantID, "engagement", scope.EngagementID, "err", err)
			}
			if err := ctx.Err(); err != nil {
				return err
			}
			if !ready {
				continue
			}
		}
		if r.findings != nil {
			if err := r.findings.Recover(scopeCtx, scope.EngagementID); err != nil {
				r.log.Error("finding recovery failed", "tenant", scope.TenantID, "engagement", scope.EngagementID, "err", err)
			}
		}
		if _, err := r.evaluator.Evaluate(scopeCtx, scope.EngagementID); err != nil {
			r.log.Error("promotion evaluation failed", "tenant", scope.TenantID, "engagement", scope.EngagementID, "err", err)
		}
		if err := r.reconciler.Reconcile(scopeCtx, scope.EngagementID); err != nil {
			r.log.Error("promotion reconciliation failed", "tenant", scope.TenantID, "engagement", scope.EngagementID, "err", err)
		}
	}
	return nil
}

// RunPeriodic reconciles at interval until ctx is cancelled.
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
				r.log.Error("promotion reconciliation run failed", "err", err)
			}
		}
	}
}
