package memory

import (
	"context"

	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

var _ ports.EngagementTenantChecker = (*EngagementRepository)(nil)

// EngagementInTenant reports whether id is a visible engagement of tenantID, as GetByIDInTenant decides.
func (r *EngagementRepository) EngagementInTenant(_ context.Context, tenantID, id shared.ID) (bool, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	e, ok := r.data[id]
	return ok && !e.Internal() && e.TenantID == shared.TenantOrDefault(tenantID), nil
}

var _ ports.EngagementContextReader = (*EngagementRepository)(nil)

func (r *EngagementRepository) InternalContextInTenant(_ context.Context, tenantID, id shared.ID) (bool, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	e, ok := r.data[id]
	if !ok || e.TenantID != shared.TenantOrDefault(tenantID) {
		return false, shared.ErrNotFound
	}
	return e.Internal(), nil
}
