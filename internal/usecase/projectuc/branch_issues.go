package projectuc

import (
	"context"
	"errors"
	"fmt"

	"github.com/KKloudTarus/synapse-ce/internal/domain/finding"
	"github.com/KKloudTarus/synapse-ce/internal/domain/issue"
	"github.com/KKloudTarus/synapse-ce/internal/domain/project"
	"github.com/KKloudTarus/synapse-ce/internal/domain/projectanalysis"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	issuesuc "github.com/KKloudTarus/synapse-ce/internal/usecase/issues"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports/projectlist"
)

// listBranchIssues lists the issues in one branch's latest analysis. The issue projection keeps a
// single row per issue for the whole Project, and a scan of any branch overwrites its position and
// last-seen analysis, so it cannot say what a branch contains. Membership, position and severity come
// from the branch's own analysis; triage comes from the projection, because it is shared by all branches.
func (s *Service) listBranchIssues(ctx context.Context, p *project.Project, branch string, filter issue.ListFilter) (issue.Page, error) {
	if s.analyses == nil {
		return issue.Page{}, shared.ErrNotFound
	}
	if store, ok := s.issues.(projectlist.BranchIssues); ok {
		return store.ListBranchIssues(ctx, p.TenantID, p.ID, branch, filter, s.ruleCatalog)
	}
	analysis, result, err := s.analyses.LatestWithResult(ctx, p.TenantID, p.ID, branch)
	if errors.Is(err, shared.ErrNotFound) {
		return issue.List(nil, filter), nil
	}
	if err != nil {
		return issue.Page{}, fmt.Errorf("get latest branch analysis: %w", err)
	}
	// Every item is last seen by this analysis, so a cursor with another time was issued for another
	// branch or for an analysis that has since been replaced. Continuing it would skip issues silently.
	if !filter.BeforeLastSeenAt.IsZero() && !filter.BeforeLastSeenAt.Equal(analysis.CreatedAt) {
		return issue.Page{}, fmt.Errorf("%w: cursor does not belong to the latest analysis of this branch", shared.ErrValidation)
	}
	items, untracked, err := s.branchIssues(ctx, p, analysis, result)
	if err != nil {
		return issue.Page{}, err
	}
	page := issue.List(items, filter)
	page.Untracked = untracked
	return page, nil
}

// branchIssues also returns how many issues of the analysis it left out because they have no stored issue.
func (s *Service) branchIssues(ctx context.Context, p *project.Project, analysis projectanalysis.Analysis, result []byte) ([]issue.Issue, int, error) {
	kept, keys, err := issuesuc.BranchFindings(analysis, result)
	if err != nil {
		return nil, 0, err
	}
	candidates, err := issuesuc.Project(ctx, kept, s.ruleCatalog)
	if err != nil {
		return nil, 0, fmt.Errorf("project branch issues: %w", err)
	}
	rows, err := s.issues.IssuesByKeys(ctx, p.TenantID, p.ID, keys)
	if err != nil {
		return nil, 0, fmt.Errorf("read branch issue triage: %w", err)
	}
	isNew, err := s.branchNewIssues(ctx, p, analysis, kept, rows)
	if err != nil {
		return nil, 0, err
	}

	out, untracked := make([]issue.Issue, 0, len(candidates)), 0
	for _, candidate := range candidates {
		row, ok := rows[candidate.Key]
		if !ok {
			// An analysis older than the issue projection has no rows. The Project-wide list does not
			// show those findings either, and without a row they cannot be opened or triaged.
			untracked++
			continue
		}
		item, err := issue.Project(p.TenantID, p.ID, analysis.ID, analysis.CreatedAt, candidate)
		if err != nil {
			return nil, 0, fmt.Errorf("project branch issue: %w", err)
		}
		// The row can carry an ID made under an earlier tenant name, and it is the ID that opens the issue.
		item.ID, item.Status, item.Version = row.ID, row.Status, row.Version
		item.LastReviewedBy, item.LastReviewedAt = row.LastReviewedBy, row.LastReviewedAt
		item.FirstSeenAnalysisID, item.FirstSeenAt = row.FirstSeenAnalysisID, row.FirstSeenAt
		item.Audit = row.Audit
		item.IsNew = isNew[candidate.Key]
		out = append(out, item)
	}
	return out, untracked, nil
}

// branchNewIssues compares the analysis with the baseline it was recorded against, which is the
// previous analysis of the branch or the target branch of a pull request. Without one, the analysis counted
// the issues its change introduced, so the list marks the same ones.
func (s *Service) branchNewIssues(ctx context.Context, p *project.Project, analysis projectanalysis.Analysis, kept []finding.Finding, rows map[string]issue.Issue) (map[string]bool, error) {
	out := map[string]bool{}
	if analysis.NewCode.PreviousID == "" {
		introduced := projectanalysis.Introduced(nil, analysis.CI, analysis.FileChanges)
		for _, item := range kept {
			out[finding.Identity(item)] = introduced(item.SourceLocation, item.DedupKey)
		}
		return out, nil
	}
	previous, err := s.analyses.Get(ctx, p.TenantID, p.ID, shared.ID(analysis.NewCode.PreviousID))
	if err == nil {
		return analysis.NewIssueKeys(&previous), nil
	}
	if !errors.Is(err, shared.ErrNotFound) {
		return nil, fmt.Errorf("get new-code baseline analysis: %w", err)
	}
	// Retention removed the baseline. An issue first recorded by this analysis is still known to be new.
	for key, row := range rows {
		out[key] = row.FirstSeenAnalysisID == analysis.ID
	}
	return out, nil
}
