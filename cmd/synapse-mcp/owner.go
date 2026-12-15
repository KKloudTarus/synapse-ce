package main

import (
	"context"
	"errors"
	"fmt"

	"github.com/KKloudTarus/synapse-ce/internal/domain/engagement"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
)

// engagementOwnerReader is the slice of the engagement repository the MCP composition needs to
// find the tenant that owns the pinned engagement.
type engagementOwnerReader interface {
	ListTenantIDs(ctx context.Context) ([]shared.ID, error)
	GetByIDInTenant(ctx context.Context, tenantID, id shared.ID) (*engagement.Engagement, error)
}

// resolveEngagementOwner returns the tenant recorded on engagementID. The MCP server takes no
// tenant from its client, yet every tenant-scoped store reads nothing without one, so the owner is
// resolved once at startup and bound to each tool call.
//
// Each tenant is asked through the tenant-predicated read, and a row counts only when its recorded
// tenant equals the tenant asked. The answer stays correct when the connection role is not
// constrained by row-level security. An engagement no tenant owns is an error, so a mistyped id
// fails startup instead of serving empty lists.
func resolveEngagementOwner(ctx context.Context, engagements engagementOwnerReader, engagementID shared.ID) (shared.ID, error) {
	if engagements == nil || engagementID.IsZero() {
		return "", fmt.Errorf("%w: engagement owner lookup needs a repository and an engagement id", shared.ErrValidation)
	}
	tenants, err := engagements.ListTenantIDs(ctx)
	if err != nil {
		return "", fmt.Errorf("list tenants: %w", err)
	}
	for _, tenantID := range tenants {
		if tenantID.IsZero() {
			continue
		}
		e, err := engagements.GetByIDInTenant(ctx, tenantID, engagementID)
		if errors.Is(err, shared.ErrNotFound) {
			continue
		}
		if err != nil {
			return "", fmt.Errorf("read engagement %s in tenant %s: %w", engagementID, tenantID, err)
		}
		if e == nil || e.ID != engagementID || shared.TenantOrDefault(e.TenantID) != tenantID {
			continue
		}
		return tenantID, nil
	}
	return "", fmt.Errorf("%w: engagement %s is not recorded in any tenant", shared.ErrNotFound, engagementID)
}
