package ports

import (
	"context"

	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
)

// EngagementTenantChecker answers whether an engagement is a visible engagement of a tenant: it exists in
// that tenant and is neither a Project analysis context nor a fleet host context, the same engagements
// EngagementRepository.GetByIDInTenant returns. It reads under the tenant's scope and loads nothing else,
// so an agent-plane admission check can run it on every request (#1825). An engagement of another tenant
// and an id that exists nowhere both answer false.
type EngagementTenantChecker interface {
	EngagementInTenant(ctx context.Context, tenantID, id shared.ID) (bool, error)
}

// EngagementContextReader classifies a tenant-owned engagement without loading its scope.
// Missing and foreign IDs return shared.ErrNotFound.
type EngagementContextReader interface {
	InternalContextInTenant(ctx context.Context, tenantID, id shared.ID) (bool, error)
}
