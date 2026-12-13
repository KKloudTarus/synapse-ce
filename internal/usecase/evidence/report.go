package evidence

import (
	"context"
	"fmt"
	"slices"

	evdom "github.com/KKloudTarus/synapse-ce/internal/domain/evidence"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

// VerifyForReport pins exhibit selection to the verified chain, including when
// a new capture arrives between verification and rendering.
func (s *Service) VerifyForReport(ctx context.Context, engagementID shared.ID) (Report, ports.ReportEvidenceProvider, error) {
	rep, err := s.Verify(ctx, engagementID)
	if err != nil {
		return Report{}, nil, err
	}
	if !rep.Intact {
		return rep, nil, fmt.Errorf("%w: %w", shared.ErrValidation, evdom.ErrChainBroken)
	}
	for i := range rep.Items {
		if rep.Items[i].EngagementID != engagementID {
			return Report{}, nil, fmt.Errorf("%w: evidence engagement mismatch", shared.ErrValidation)
		}
	}
	if err := ctx.Err(); err != nil {
		return Report{}, nil, err
	}
	tenant, _ := shared.TenantFrom(ctx)
	artifacts := artifactMetadata(rep.Items)
	members := make(map[string]struct{}, len(artifacts))
	for _, item := range artifacts {
		members[item.SHA256] = struct{}{}
	}
	return rep, &reportArtifacts{vault: s, tenant: tenant, engagement: engagementID, artifacts: artifacts, members: members}, nil
}

type reportArtifacts struct {
	vault              *Service
	tenant, engagement shared.ID
	artifacts          []ports.EvidenceArtifact
	members            map[string]struct{}
}

func (r *reportArtifacts) checkScope(ctx context.Context, engagementID shared.ID) error {
	tenant, _ := shared.TenantFrom(ctx)
	if tenant != r.tenant || engagementID != r.engagement {
		return shared.ErrNotFound
	}
	return ctx.Err()
}

func (r *reportArtifacts) ListArtifacts(ctx context.Context, engagementID shared.ID) ([]ports.EvidenceArtifact, error) {
	if err := r.checkScope(ctx, engagementID); err != nil {
		return nil, err
	}
	return slices.Clone(r.artifacts), nil
}

func (r *reportArtifacts) ArtifactBytes(ctx context.Context, engagementID shared.ID, digest string) ([]byte, error) {
	if err := r.checkScope(ctx, engagementID); err != nil {
		return nil, err
	}
	if _, ok := r.members[digest]; !ok {
		return nil, shared.ErrNotFound
	}
	if r.vault.blobs == nil || !isSHA256Hex(digest) {
		return nil, fmt.Errorf("%w: invalid artifact reference or unavailable storage", shared.ErrValidation)
	}
	return r.vault.readArtifact(ctx, digest)
}
