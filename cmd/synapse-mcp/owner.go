package main

import (
	"context"
	"errors"
	"fmt"

	"github.com/KKloudTarus/synapse-ce/internal/domain/engagement"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/persistence/postgres"
)

// engagementOwnerReader is the slice of the engagement repository the MCP composition needs to
// find the tenant that owns the pinned engagement.
type engagementOwnerReader interface {
	ListTenantIDs(ctx context.Context) ([]shared.ID, error)
	GetByIDInTenant(ctx context.Context, tenantID, id shared.ID) (*engagement.Engagement, error)
}

// engagementOwnerResolver is implemented by a repository that answers the owner lookup in a fixed
// number of transactions. The PostgreSQL repository does; the per-tenant loop below remains for
// readers that do not.
type engagementOwnerResolver interface {
	ResolveEngagementOwner(ctx context.Context, id shared.ID) (shared.ID, error)
}

// A rename on the PostgreSQL repository must not silently fall back to the per-tenant loop.
var _ engagementOwnerResolver = (*postgres.EngagementRepository)(nil)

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
	if resolver, ok := engagements.(engagementOwnerResolver); ok {
		owner, err := resolver.ResolveEngagementOwner(ctx, engagementID)
		if err != nil {
			return "", fmt.Errorf("resolve engagement %s owner: %w", engagementID, err)
		}
		if owner.IsZero() {
			return "", fmt.Errorf("%w: engagement %s is not recorded in any tenant", shared.ErrNotFound, engagementID)
		}
		return owner, nil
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
		// Compare the stored owner as recorded. An empty stored tenant is no owner, even when the
		// tenant asked is the default one.
		if e == nil || e.ID != engagementID || e.TenantID != tenantID {
			continue
		}
		return tenantID, nil
	}
	return "", fmt.Errorf("%w: engagement %s is not recorded in any tenant", shared.ErrNotFound, engagementID)
}

// minLockPoolConns is the smallest pool synapse-mcp can run on. The single-instance lock holds one
// connection for the life of the process, so the owner lookup and every tool call need another.
const minLockPoolConns = 2

// checkLockPoolSize rejects a pool too small to serve reads beside the single-instance lock. With one
// connection the owner lookup waits for the lock's connection until the startup deadline.
func checkLockPoolSize(maxConns int32) error {
	if maxConns < minLockPoolConns {
		return fmt.Errorf("%w: pool_max_conns=%d leaves no connection for reads after the single-instance lock; set pool_max_conns to at least %d in SYNAPSE_DB_DSN", shared.ErrValidation, maxConns, minLockPoolConns)
	}
	return nil
}
