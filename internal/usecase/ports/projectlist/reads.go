// Package projectlist defines optional reads for stores that can page project data directly.
package projectlist

import (
	"context"

	"github.com/KKloudTarus/synapse-ce/internal/domain/issue"
	"github.com/KKloudTarus/synapse-ce/internal/domain/projectanalysis"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

type Summaries interface {
	LatestProjectSummaries(ctx context.Context, tenantID shared.ID, projectIDs []shared.ID) (map[shared.ID]projectanalysis.Analysis, error)
}

type BranchIssues interface {
	ListBranchIssues(ctx context.Context, tenantID, projectID shared.ID, branch string, filter issue.ListFilter, catalog ports.RuleCatalog) (issue.Page, error)
}
