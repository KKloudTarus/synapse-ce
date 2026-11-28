package main

import (
	"context"
	"errors"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/projectanalysis"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

type stuckStore struct{}

func (stuckStore) ListSourceRelocationCandidates(_ context.Context, _ shared.ID, afterID string, _ int) (ports.SourceRelocationPage, error) {
	if afterID != "" {
		return ports.SourceRelocationPage{}, nil
	}
	return ports.SourceRelocationPage{Scanned: 1, LastScanned: "a1", Candidates: []projectanalysis.Analysis{
		{ID: "a1", TenantID: "tenant", ProjectID: "project", CreatedAt: time.Now(), SourceManifest: projectanalysis.SourceManifest{Truncated: true}},
	}}, nil
}

func (stuckStore) RelocateSource(context.Context, shared.ID, shared.ID, string, ports.SourceRelocationExpectation, ports.AuditEntry) error {
	return errors.New("unexpected switch")
}

type failingCopier struct{}

func (failingCopier) CopyToObjects(context.Context, shared.ID, shared.ID, string, projectanalysis.SourceManifest, projectanalysis.SourceManifest, time.Time) error {
	return projectanalysis.ErrSourceNotRetained
}

func (failingCopier) DiscardCopy(context.Context, shared.ID, shared.ID, string) error { return nil }
