package memory

import (
	"context"
	"sort"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/issue"
	"github.com/KKloudTarus/synapse-ce/internal/domain/projectanalysis"
	"github.com/KKloudTarus/synapse-ce/internal/domain/rule"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

var _ ports.ProjectIssueStore = (*ProjectAnalysisStore)(nil)
var _ ports.ProjectIssueProjectionStore = (*ProjectAnalysisStore)(nil)
var _ ports.ProjectFindingStatusStore = (*ProjectAnalysisStore)(nil)

func (s *ProjectAnalysisStore) ListIssues(ctx context.Context, tenantID, projectID shared.ID, filter issue.ListFilter) (issue.Page, error) {
	if err := ctx.Err(); err != nil {
		return issue.Page{}, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	items := make([]issue.Issue, 0)
	for _, item := range s.issues {
		if item.TenantID != tenantID || item.ProjectID != projectID {
			continue
		}
		items = append(items, cloneIssue(item))
	}
	return issue.List(items, filter), nil
}

func (s *ProjectAnalysisStore) GetIssue(ctx context.Context, tenantID, projectID, issueID shared.ID) (issue.Issue, error) {
	if err := ctx.Err(); err != nil {
		return issue.Issue{}, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, item := range s.issues {
		if item.TenantID == tenantID && item.ProjectID == projectID && item.ID == issueID {
			return cloneIssue(item), nil
		}
	}
	return issue.Issue{}, shared.ErrNotFound
}

func (s *ProjectAnalysisStore) TransitionIssue(ctx context.Context, cmd issue.TransitionCommand) (issue.Issue, issue.ReviewEvent, error) {
	if err := ctx.Err(); err != nil {
		return issue.Issue{}, issue.ReviewEvent{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.issues {
		if s.issues[i].TenantID == cmd.TenantID && s.issues[i].ProjectID == cmd.ProjectID && s.issues[i].ID == cmd.IssueID {
			updated, event, err := s.issues[i].Transition(cmd.To, cmd.Actor, cmd.Rationale, cmd.ExpectedVersion, cmd.EventID, time.Now())
			if err != nil {
				return issue.Issue{}, issue.ReviewEvent{}, err
			}
			s.issues[i] = updated
			s.issueEvents = append(s.issueEvents, event)
			return updated, event, nil
		}
	}
	return issue.Issue{}, issue.ReviewEvent{}, shared.ErrNotFound
}

func (s *ProjectAnalysisStore) IssueHistory(ctx context.Context, tenantID, projectID, issueID shared.ID) ([]issue.ReviewEvent, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	var out []issue.ReviewEvent
	for _, e := range s.issueEvents {
		if e.TenantID == tenantID && e.ProjectID == projectID && e.IssueID == issueID {
			out = append(out, e)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Version == out[j].Version {
			return out[i].ID > out[j].ID
		}
		return out[i].Version > out[j].Version
	})
	return out, nil
}

func (s *ProjectAnalysisStore) CurrentFindingStatuses(ctx context.Context, tenantID, projectID shared.ID, keys []string) (map[string]string, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	wanted := make(map[string]struct{}, len(keys))
	for _, key := range keys {
		wanted[key] = struct{}{}
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make(map[string]string, len(wanted))
	for _, item := range s.issues {
		if item.TenantID == tenantID && item.ProjectID == projectID {
			if _, ok := wanted[item.Key]; ok {
				out[item.Key] = string(item.Status)
			}
		}
	}
	for _, item := range s.hotspots {
		if item.TenantID == tenantID && item.ProjectID == projectID {
			if _, ok := wanted[item.Key]; ok {
				out[item.Key] = string(item.Status)
			}
		}
	}
	return out, nil
}

func (s *ProjectAnalysisStore) ResolvedIssueKeys(ctx context.Context, tenantID, projectID shared.ID) (map[string]bool, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := map[string]bool{}
	for _, item := range s.issues {
		if item.TenantID == tenantID && item.ProjectID == projectID && item.Status.Resolved() {
			out[item.Key] = true
		}
	}
	return out, nil
}

func (s *ProjectAnalysisStore) CountIssuesByType(ctx context.Context, tenantID shared.ID, analyses map[shared.ID]projectanalysis.Analysis) (map[shared.ID]map[rule.Type]int, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := map[shared.ID]map[rule.Type]int{}
	for _, item := range s.issues {
		analysis, ok := analyses[item.ProjectID]
		if !ok || item.TenantID != tenantID || item.LastSeenAnalysisID != analysis.ID {
			continue
		}
		if out[item.ProjectID] == nil {
			out[item.ProjectID] = map[rule.Type]int{}
		}
		out[item.ProjectID][item.Type]++
	}
	return out, nil
}

// IssuesByKeys returns the Project's issues with the given keys, by key.
func (s *ProjectAnalysisStore) IssuesByKeys(ctx context.Context, tenantID, projectID shared.ID, keys []string) (map[string]issue.Issue, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	want := make(map[string]bool, len(keys))
	for _, key := range keys {
		want[key] = true
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make(map[string]issue.Issue, len(keys))
	for _, item := range s.issues {
		if item.TenantID == tenantID && item.ProjectID == projectID && want[item.Key] {
			out[item.Key] = cloneIssue(item)
		}
	}
	return out, nil
}

func cloneIssue(in issue.Issue) issue.Issue {
	out := in
	out.SourceLocation = cloneSourceLocation(in.SourceLocation)
	return out
}
