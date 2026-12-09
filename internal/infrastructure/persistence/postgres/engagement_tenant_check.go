package postgres

import (
	"context"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"

	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

var _ ports.EngagementTenantChecker = (*EngagementRepository)(nil)

// EngagementInTenant probes the engagements primary key under the tenant's RLS scope, with the visibility
// predicate of GetByIDInTenant. It reads one row and no scope targets.
func (r *EngagementRepository) EngagementInTenant(ctx context.Context, tenantID, id shared.ID) (bool, error) {
	tenantID = shared.TenantOrDefault(tenantID)
	var visible bool
	err := WithTenant(ctx, r.pool, tenantID.String(), func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM engagements
			WHERE id=$1 AND tenant_id=$2 AND project_id IS NULL AND host_asset_id IS NULL)`,
			id.String(), tenantID.String()).Scan(&visible)
	})
	if err != nil {
		return false, fmt.Errorf("check engagement tenant: %w", err)
	}
	return visible, nil
}

var _ ports.EngagementContextReader = (*EngagementRepository)(nil)

func (r *EngagementRepository) InternalContextInTenant(ctx context.Context, tenantID, id shared.ID) (bool, error) {
	tenantID = shared.TenantOrDefault(tenantID)
	var internal bool
	err := WithTenant(ctx, r.pool, tenantID.String(), func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT project_id IS NOT NULL OR host_asset_id IS NOT NULL
			FROM engagements WHERE id=$1 AND tenant_id=$2`, id.String(), tenantID.String()).Scan(&internal)
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return false, shared.ErrNotFound
	}
	if err != nil {
		return false, fmt.Errorf("classify tenant engagement: %w", err)
	}
	return internal, nil
}
