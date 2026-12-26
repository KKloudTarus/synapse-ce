package postgres

import (
	"context"
	"fmt"

	"github.com/KKloudTarus/synapse-ce/internal/domain/dastprobe"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
	"github.com/jackc/pgx/v5"
)

var (
	_ ports.DASTApprovalConsumer        = (*ApprovalStore)(nil)
	_ ports.DASTApprovalOwnershipReader = (*ApprovalStore)(nil)
)

// DASTApprovalOwnership reads the approval's decision state and the durable run its consumption is
// bound to. It reads only.
func (s *ApprovalStore) DASTApprovalOwnership(ctx context.Context, actionID shared.ID) (ports.DASTApprovalOwnership, error) {
	tenant, err := approvalTenant(ctx)
	if err != nil {
		return ports.DASTApprovalOwnership{}, err
	}
	if actionID.IsZero() {
		return ports.DASTApprovalOwnership{}, fmt.Errorf("%w: action required", shared.ErrValidation)
	}
	var out ports.DASTApprovalOwnership
	err = requireTenant(ctx, s.pool, tenant, func(tx pgx.Tx) error {
		var state string
		var owner *string
		err := tx.QueryRow(ctx, `SELECT decision_state, consumed_by_dast_run_id FROM agent_approvals WHERE tenant_id=$1 AND action_id=$2`, tenant.String(), actionID.String()).Scan(&state, &owner)
		if err == pgx.ErrNoRows {
			return fmt.Errorf("%w: approval", shared.ErrNotFound)
		}
		if err != nil {
			return err
		}
		out.Consumed = state == "consumed"
		if owner != nil {
			out.ConsumedBy = shared.ID(*owner)
		}
		return nil
	})
	if err != nil {
		return ports.DASTApprovalOwnership{}, fmt.Errorf("read DAST approval ownership: %w", err)
	}
	return out, nil
}

// ConsumeForDASTRun participates in the caller's custody transaction. Approval
// is locked before the run, consistently with grant issuance.
func (s *ApprovalStore) ConsumeForDASTRun(ctx context.Context, actionID, runID shared.ID) error {
	tenant, err := approvalTenant(ctx)
	if err != nil {
		return err
	}
	if _, ok, err := contextTenantTx(ctx, tenant); err != nil {
		return err
	} else if !ok {
		return fmt.Errorf("%w: DAST custody transaction required", shared.ErrValidation)
	}
	if actionID.IsZero() || runID.IsZero() {
		return fmt.Errorf("%w: action and run required", shared.ErrValidation)
	}
	return requireTenant(ctx, s.pool, tenant, func(tx pgx.Tx) error {
		var state, engagement string
		err := tx.QueryRow(ctx, `SELECT decision_state, engagement_id FROM agent_approvals WHERE tenant_id=$1 AND action_id=$2 FOR UPDATE`, tenant.String(), actionID.String()).Scan(&state, &engagement)
		if err == pgx.ErrNoRows {
			return fmt.Errorf("%w: approval", shared.ErrNotFound)
		}
		if err != nil {
			return err
		}
		if state != "approved" {
			return fmt.Errorf("%w: approval unavailable", shared.ErrConflict)
		}
		var runEngagement, runAction, status string
		err = tx.QueryRow(ctx, `SELECT engagement_id,action_id,status FROM dast_runs WHERE tenant_id=$1 AND id=$2 FOR UPDATE`, tenant.String(), runID.String()).Scan(&runEngagement, &runAction, &status)
		if err == pgx.ErrNoRows {
			return fmt.Errorf("%w: DAST run", shared.ErrNotFound)
		}
		if err != nil {
			return err
		}
		if runEngagement != engagement || runAction != actionID.String() || status != "running" {
			return fmt.Errorf("%w: DAST run does not own approval", shared.ErrForbidden)
		}
		tag, err := tx.Exec(ctx, `UPDATE agent_approvals SET decision_state='consumed', consumed_by_dast_run_id=$3 WHERE tenant_id=$1 AND action_id=$2 AND decision_state='approved' AND consumed_by_dast_run_id IS NULL`, tenant.String(), actionID.String(), runID.String())
		if err != nil {
			return err
		}
		if tag.RowsAffected() != 1 {
			return fmt.Errorf("%w: approval unavailable", shared.ErrConflict)
		}
		return nil
	})
}

var _ ports.DASTProbeApprovalReader = (*ApprovalStore)(nil)

// DASTProbeSelfApproved takes the proposer from the audit log: the first authorization of an action is its
// proposal, and older approvals do not name who made it.
func (s *ApprovalStore) DASTProbeSelfApproved(ctx context.Context, engagementID, judgmentID, runID shared.ID, verifier string) (bool, error) {
	tenant, err := approvalTenant(ctx)
	if err != nil {
		return false, err
	}
	var self bool
	err = requireTenant(ctx, s.pool, tenant, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			SELECT COALESCE(bool_and(COALESCE(first.actor = $5, false)), false)
			FROM agent_approvals a
			LEFT JOIN dast_runs r ON r.tenant_id = a.tenant_id AND r.id = $4
			LEFT JOIN LATERAL (
				SELECT l.actor FROM audit_log l
				WHERE l.tenant_id = a.tenant_id AND l.action = a.action
				  AND l.created_at BETWEEN a.proposed_at AND a.decided_at
				  AND l.metadata->>'agent_action_id' = a.action_id
				ORDER BY l.created_at, l.id LIMIT 1
			) first ON true
			WHERE a.tenant_id = $1 AND a.engagement_id = $2 AND a.action = $6
			  AND a.decided_by = $5 AND a.decision_state IN ('approved', 'consumed')
			  AND (a.action_id = r.action_id OR r.id IS NULL AND a.session_id = 'dast:' || $3::text)`,
			tenant.String(), engagementID.String(), judgmentID.String(), runID.String(), verifier, dastprobe.ActionSafeHTTPProbe).Scan(&self)
	})
	if err != nil {
		return false, fmt.Errorf("read DAST probe proposer: %w", err)
	}
	return self, nil
}
