package memory

import (
	"context"
	"maps"
	"math"
	"slices"
	"sort"
	"sync"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/finding"
	"github.com/KKloudTarus/synapse-ce/internal/domain/hotspot"
	"github.com/KKloudTarus/synapse-ce/internal/domain/issue"
	"github.com/KKloudTarus/synapse-ce/internal/domain/measure"
	"github.com/KKloudTarus/synapse-ce/internal/domain/projectanalysis"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

// ProjectAnalysisStore is an append-only in-memory Project analysis store.
type storedProjectAnalysis struct {
	analysis projectanalysis.Analysis
	result   []byte
}

type analysisHotspot struct {
	AnalysisID shared.ID
	HotspotID  shared.ID
	IsNew      bool
	Status     hotspot.Status
	Version    int
}

type ProjectAnalysisStore struct {
	mu               sync.RWMutex
	data             []storedProjectAnalysis
	hotspots         []hotspot.Hotspot
	reviewEvents     []hotspot.ReviewEvent
	analysisHotspots []analysisHotspot
	issues           []issue.Issue
	issueEvents      []issue.ReviewEvent
}

func NewProjectAnalysisStore() *ProjectAnalysisStore { return &ProjectAnalysisStore{} }

var _ ports.ProjectAnalysisStore = (*ProjectAnalysisStore)(nil)

func (s *ProjectAnalysisStore) Save(ctx context.Context, analysis projectanalysis.Analysis) error {
	return s.SaveWithResult(ctx, analysis, nil)
}

func (s *ProjectAnalysisStore) SaveWithResult(_ context.Context, analysis projectanalysis.Analysis, result []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.saveWithResultLocked(analysis, result)
}

// SaveWithResultAndHotspots satisfies ports.ProjectAnalysisProjectionStore; it is the
// hotspot-only projection (no issues), delegating to the combined path.
func (s *ProjectAnalysisStore) SaveWithResultAndHotspots(ctx context.Context, analysis projectanalysis.Analysis, result []byte, candidates []hotspot.Candidate) error {
	return s.SaveWithResultAndProjections(ctx, analysis, result, candidates, nil)
}

func (s *ProjectAnalysisStore) SaveWithResultAndProjections(_ context.Context, analysis projectanalysis.Analysis, result []byte, candidates []hotspot.Candidate, issues []issue.Candidate) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := validateCandidates(analysis, candidates); err != nil {
		return err
	}
	if err := validateIssueCandidates(analysis, issues); err != nil {
		return err
	}
	if err := s.saveWithResultLocked(analysis, result); err != nil {
		return err
	}
	for _, candidate := range candidates {
		if err := s.upsertHotspotLocked(analysis, candidate); err != nil {
			return err
		}
	}
	for _, candidate := range issues {
		if err := s.upsertIssueLocked(analysis, candidate); err != nil {
			return err
		}
	}
	return nil
}

func validateIssueCandidates(analysis projectanalysis.Analysis, candidates []issue.Candidate) error {
	for _, candidate := range candidates {
		if _, err := issue.Project(shared.ID(analysis.TenantID), shared.ID(analysis.ProjectID), analysis.ID, analysis.CreatedAt, candidate); err != nil {
			return err
		}
	}
	return nil
}

// upsertIssueLocked projects one issue candidate, preserving the triage lifecycle
// (status/version/review metadata) across rescans; only the descriptive fields and
// last-seen metadata move forward. An issue seen in more than one analysis is no
// longer New Code.
func (s *ProjectAnalysisStore) upsertIssueLocked(analysis projectanalysis.Analysis, candidate issue.Candidate) error {
	for i := range s.issues {
		current := &s.issues[i]
		if current.TenantID != shared.ID(analysis.TenantID) || current.ProjectID != shared.ID(analysis.ProjectID) || current.Key != candidate.Key {
			continue
		}
		if analysis.CreatedAt.Before(current.FirstSeenAt) || (analysis.CreatedAt.Equal(current.FirstSeenAt) && analysis.ID < current.FirstSeenAnalysisID) {
			current.FirstSeenAnalysisID, current.FirstSeenAt = analysis.ID, analysis.CreatedAt
			current.Audit.CreatedAt = analysis.CreatedAt
		}
		if analysis.CreatedAt.After(current.LastSeenAt) || (analysis.CreatedAt.Equal(current.LastSeenAt) && analysis.ID > current.LastSeenAnalysisID) {
			current.FindingIdentity = candidate.FindingIdentity
			current.RuleKey, current.Type, current.Title, current.Description = candidate.RuleKey, candidate.Type, candidate.Title, candidate.Description
			current.Severity, current.Kind, current.CWE = candidate.Severity, candidate.Kind, candidate.CWE
			current.Language, current.File, current.Location = candidate.Language, candidate.File, candidate.Location
			current.SourceLocation = cloneSourceLocation(candidate.SourceLocation)
			current.LastSeenAnalysisID, current.LastSeenAt = analysis.ID, analysis.CreatedAt
			current.Audit.UpdatedAt = analysis.CreatedAt
		}
		current.IsNew = current.FirstSeenAnalysisID == current.LastSeenAnalysisID
		return nil
	}
	item, err := issue.Project(shared.ID(analysis.TenantID), shared.ID(analysis.ProjectID), analysis.ID, analysis.CreatedAt, candidate)
	if err != nil {
		return err
	}
	s.issues = append(s.issues, item)
	return nil
}

func (s *ProjectAnalysisStore) saveWithResultLocked(analysis projectanalysis.Analysis, result []byte) error {
	for _, current := range s.data {
		if current.analysis.ID == analysis.ID {
			return nil
		}
	}
	s.data = append(s.data, storedProjectAnalysis{analysis: cloneProjectAnalysis(analysis), result: slices.Clone(result)})
	return nil
}

func (s *ProjectAnalysisStore) LatestForProjects(_ context.Context, tenantID shared.ID, projectIDs []shared.ID) (map[shared.ID]projectanalysis.Analysis, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	wanted := map[shared.ID]bool{}
	for _, id := range projectIDs {
		wanted[id] = true
	}
	out := map[shared.ID]projectanalysis.Analysis{}
	for _, stored := range s.data {
		analysis := stored.analysis
		id := shared.ID(analysis.ProjectID)
		if !wanted[id] || analysis.ChangedLinesOnly() || (!tenantID.IsZero() && analysis.TenantID != tenantID.String()) {
			continue
		}
		if current, ok := out[id]; !ok || analysis.CreatedAt.After(current.CreatedAt) || (analysis.CreatedAt.Equal(current.CreatedAt) && analysis.ID > current.ID) {
			out[id] = cloneProjectAnalysis(analysis)
		}
	}
	return out, nil
}

func (s *ProjectAnalysisStore) LatestWithResult(_ context.Context, tenantID, projectID shared.ID, branch string) (projectanalysis.Analysis, []byte, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var latest *storedProjectAnalysis
	for i := range s.data {
		current := &s.data[i]
		if current.analysis.ProjectID != projectID.String() || (!tenantID.IsZero() && current.analysis.TenantID != tenantID.String()) || len(current.result) == 0 {
			continue
		}
		if current.analysis.ChangedLinesOnly() || branch != "" && current.analysis.Branch() != branch {
			continue
		}
		if latest == nil || current.analysis.CreatedAt.After(latest.analysis.CreatedAt) || (current.analysis.CreatedAt.Equal(latest.analysis.CreatedAt) && current.analysis.ID > latest.analysis.ID) {
			latest = current
		}
	}
	if latest == nil || len(latest.result) == 0 {
		return projectanalysis.Analysis{}, nil, shared.ErrNotFound
	}
	return cloneProjectAnalysis(latest.analysis), slices.Clone(latest.result), nil
}

func (s *ProjectAnalysisStore) Latest(ctx context.Context, tenantID, projectID shared.ID, branch string) (projectanalysis.Analysis, error) {
	all, _, err := s.List(ctx, tenantID, projectID, branch, math.MaxInt, time.Time{}, "")
	if err != nil {
		return projectanalysis.Analysis{}, err
	}
	for _, analysis := range all {
		if !analysis.ChangedLinesOnly() {
			return analysis, nil
		}
	}
	return projectanalysis.Analysis{}, shared.ErrNotFound
}

func (s *ProjectAnalysisStore) List(_ context.Context, tenantID, projectID shared.ID, branch string, limit int, beforeCreatedAt time.Time, beforeID shared.ID) ([]projectanalysis.Analysis, bool, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]projectanalysis.Analysis, 0)
	for _, stored := range s.data {
		analysis := stored.analysis
		if analysis.ProjectID != projectID.String() || (!tenantID.IsZero() && analysis.TenantID != tenantID.String()) {
			continue
		}
		if branch != "" && analysis.Branch() != branch {
			continue
		}
		if !beforeCreatedAt.IsZero() && (analysis.CreatedAt.After(beforeCreatedAt) || (analysis.CreatedAt.Equal(beforeCreatedAt) && analysis.ID >= beforeID.String())) {
			continue
		}
		out = append(out, cloneProjectAnalysis(analysis))
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].CreatedAt.Equal(out[j].CreatedAt) {
			return out[i].ID > out[j].ID
		}
		return out[i].CreatedAt.After(out[j].CreatedAt)
	})
	hasMore := len(out) > limit
	if hasMore {
		out = out[:limit]
	}
	return out, hasMore, nil
}

// Branches returns the distinct branch values recorded for the project, sorted and stable.
func (s *ProjectAnalysisStore) Branches(_ context.Context, tenantID, projectID shared.ID) ([]string, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	seen := map[string]struct{}{}
	out := make([]string, 0)
	for _, stored := range s.data {
		analysis := stored.analysis
		if analysis.ProjectID != projectID.String() || (!tenantID.IsZero() && analysis.TenantID != tenantID.String()) {
			continue
		}
		branch := analysis.Branch()
		if _, ok := seen[branch]; ok {
			continue
		}
		seen[branch] = struct{}{}
		out = append(out, branch)
	}
	sort.Strings(out)
	return out, nil
}

func (s *ProjectAnalysisStore) PruneBranchAnalyses(_ context.Context, tenantID, projectID shared.ID, branch string, keep int) (int, error) {
	if keep < 1 {
		return 0, nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	type ref struct {
		idx       int
		createdAt time.Time
		id        string
		whole     bool
	}
	if tenantID.IsZero() {
		// The postgres path rejects a zero tenant (requireTenant); a delete must be tenant-scoped, so a
		// zero tenant prunes nothing here rather than sweeping every tenant's rows for this project id.
		return 0, nil
	}
	var refs []ref
	for i := range s.data {
		a := s.data[i].analysis
		if a.ProjectID != projectID.String() || a.TenantID != tenantID.String() {
			continue
		}
		if a.Branch() != branch {
			continue
		}
		refs = append(refs, ref{idx: i, createdAt: a.CreatedAt, id: a.ID, whole: !a.ChangedLinesOnly()})
	}
	if len(refs) <= keep {
		return 0, nil
	}
	// Newest first, mirroring List's ordering, so the keep newest survive.
	sort.Slice(refs, func(i, j int) bool {
		if refs[i].createdAt.Equal(refs[j].createdAt) {
			return refs[i].id > refs[j].id
		}
		return refs[i].createdAt.After(refs[j].createdAt)
	})
	doomed := make(map[int]bool, len(refs)-keep)
	spared := false // the newest whole-Project analysis stays, wherever it sorts
	for i, r := range refs {
		newestWhole := r.whole && !spared
		spared = spared || r.whole
		if i >= keep && !newestWhole {
			doomed[r.idx] = true
		}
	}
	kept := s.data[:0:0]
	for i := range s.data {
		if doomed[i] {
			continue
		}
		kept = append(kept, s.data[i])
	}
	deleted := len(s.data) - len(kept)
	s.data = kept
	return deleted, nil
}

func cloneSourceLocation(in *finding.SourceLocation) *finding.SourceLocation {
	if in == nil {
		return nil
	}
	out := *in
	if in.StartColumn != nil {
		column := *in.StartColumn
		out.StartColumn = &column
	}
	if in.EndColumn != nil {
		column := *in.EndColumn
		out.EndColumn = &column
	}
	return &out
}

func cloneProjectAnalysis(in projectanalysis.Analysis) projectanalysis.Analysis {
	out := in
	out.Measures = maps.Clone(in.Measures)
	out.Gate.Results = slices.Clone(in.Gate.Results)
	out.InternalIssues = slices.Clone(in.InternalIssues)
	out.SourceManifest.Files = slices.Clone(in.SourceManifest.Files)
	if in.SourceManifest.Writer != nil {
		writer := *in.SourceManifest.Writer
		out.SourceManifest.Writer = &writer
	}
	out.Comparison.BaseManifest.Files = slices.Clone(in.Comparison.BaseManifest.Files)
	if in.Comparison.BaseManifest.Writer != nil {
		writer := *in.Comparison.BaseManifest.Writer
		out.Comparison.BaseManifest.Writer = &writer
	}
	out.FileChanges = slices.Clone(in.FileChanges)
	out.Annotations = slices.Clone(in.Annotations)
	for i := range out.Annotations {
		out.Annotations[i].Location = *cloneSourceLocation(&in.Annotations[i].Location)
	}
	out.Issues = cloneCounts(in.Issues)
	out.NewCode.Counts = cloneCounts(in.NewCode.Counts)
	if in.Delta != nil {
		delta := *in.Delta
		delta.Issues = cloneCounts(in.Delta.Issues)
		delta.Measures = maps.Clone(in.Delta.Measures)
		delta.Ratings = maps.Clone(in.Delta.Ratings)
		if in.Delta.Complexity != nil {
			complexity := *in.Delta.Complexity
			complexity.Nodes = maps.Clone(in.Delta.Complexity.Nodes)
			delta.Complexity = &complexity
		}
		out.Delta = &delta
	}
	if in.Coverage != nil {
		coverage := *in.Coverage
		coverage.Files = slices.Clone(in.Coverage.Files)
		coverage.Lines = measure.CloneLines(in.Coverage.Lines)
		out.Coverage = &coverage
	}
	out.Duplication = cloneDuplication(in.Duplication)
	if in.Coupling != nil {
		coupling := *in.Coupling
		coupling.Modules = slices.Clone(in.Coupling.Modules)
		coupling.Edges = slices.Clone(in.Coupling.Edges)
		coupling.Gaps = slices.Clone(in.Coupling.Gaps)
		out.Coupling = &coupling
	}
	if in.BehavioralHotspots != nil {
		report := *in.BehavioralHotspots
		report.Commits = slices.Clone(in.BehavioralHotspots.Commits)
		for i := range report.Commits {
			report.Commits[i].TouchedPaths = slices.Clone(in.BehavioralHotspots.Commits[i].TouchedPaths)
		}
		report.Files = slices.Clone(in.BehavioralHotspots.Files)
		report.Gaps = slices.Clone(in.BehavioralHotspots.Gaps)
		out.BehavioralHotspots = &report
	}
	if len(in.Snapshot.Nodes) > 0 {
		out.Snapshot.Nodes = slices.Clone(in.Snapshot.Nodes)
		for i := range out.Snapshot.Nodes {
			out.Snapshot.Nodes[i].Counters.IssuesByType = maps.Clone(out.Snapshot.Nodes[i].Counters.IssuesByType)
			out.Snapshot.Nodes[i].Counters.IssuesBySeverity = maps.Clone(out.Snapshot.Nodes[i].Counters.IssuesBySeverity)
		}
	}
	if in.Snapshot.NewCodeCoverage.Value != nil {
		val := *in.Snapshot.NewCodeCoverage.Value
		out.Snapshot.NewCodeCoverage.Value = &val
	}
	return out
}

func validateCandidates(analysis projectanalysis.Analysis, candidates []hotspot.Candidate) error {
	for _, candidate := range candidates {
		_, err := hotspot.Project(shared.ID(analysis.TenantID), shared.ID(analysis.ProjectID), analysis.ID, analysis.CreatedAt, candidate)
		if err != nil {
			return err
		}
	}
	return nil
}

func (s *ProjectAnalysisStore) upsertHotspotLocked(analysis projectanalysis.Analysis, candidate hotspot.Candidate) error {
	var itemID shared.ID
	var isNew bool
	var finalStatus hotspot.Status
	var finalVersion int
	var reopened bool

	found := false
	for i := range s.hotspots {
		current := &s.hotspots[i]
		if current.TenantID != shared.ID(analysis.TenantID) || current.ProjectID != shared.ID(analysis.ProjectID) || current.Key != candidate.Key {
			continue
		}
		found = true
		itemID = current.ID

		if current.Status == hotspot.StatusFixed && analysis.CreatedAt.After(current.LastSeenAt) {
			eID := hotspot.DeterministicID(shared.ID(analysis.ID), current.ID, "reopen")
			newVersion := current.Version + 1
			newStatus := hotspot.StatusToReview

			s.reviewEvents = append(s.reviewEvents, hotspot.ReviewEvent{
				ID:              eID,
				TenantID:        current.TenantID,
				ProjectID:       current.ProjectID,
				HotspotID:       current.ID,
				From:            current.Status,
				To:              newStatus,
				Actor:           "system:project-analysis",
				Rationale:       "Automatically reopened: hotspot detected in later analysis.",
				PreviousVersion: current.Version,
				Version:         newVersion,
				CreatedAt:       analysis.CreatedAt,
			})

			current.Status = newStatus
			current.Version = newVersion
			reopened = true
		}

		if analysis.CreatedAt.Before(current.FirstSeenAt) || (analysis.CreatedAt.Equal(current.FirstSeenAt) && analysis.ID < current.FirstSeenAnalysisID) {
			current.FirstSeenAnalysisID, current.FirstSeenAt = analysis.ID, analysis.CreatedAt
			current.Audit.CreatedAt = analysis.CreatedAt
		}
		if analysis.CreatedAt.After(current.LastSeenAt) || (analysis.CreatedAt.Equal(current.LastSeenAt) && analysis.ID > current.LastSeenAnalysisID) {
			current.FindingIdentity = candidate.FindingIdentity
			current.RuleKey, current.Title, current.Description = candidate.RuleKey, candidate.Title, candidate.Description
			current.Severity, current.Kind, current.CWE, current.Location = candidate.Severity, candidate.Kind, candidate.CWE, candidate.Location
			current.SourceLocation = cloneSourceLocation(candidate.SourceLocation)
			current.LastSeenAnalysisID, current.LastSeenAt = analysis.ID, analysis.CreatedAt
			current.Audit.UpdatedAt = analysis.CreatedAt
		}

		isNew = reopened || (current.FirstSeenAnalysisID == analysis.ID && current.LastSeenAnalysisID == analysis.ID)
		finalStatus = current.Status
		finalVersion = current.Version
		break
	}

	if !found {
		item, err := hotspot.Project(
			shared.ID(analysis.TenantID),
			shared.ID(analysis.ProjectID),
			analysis.ID,
			analysis.CreatedAt,
			candidate,
		)
		if err != nil {
			return err
		}

		itemID = item.ID
		s.hotspots = append(s.hotspots, item)
		isNew = true
		finalStatus = item.Status
		finalVersion = item.Version
	}

	// Avoid duplicates in analysisHotspots if called multiple times somehow
	for _, ah := range s.analysisHotspots {
		if ah.AnalysisID.String() == analysis.ID && ah.HotspotID == itemID {
			return nil
		}
	}
	s.analysisHotspots = append(s.analysisHotspots, analysisHotspot{
		AnalysisID: shared.ID(analysis.ID),
		HotspotID:  itemID,
		IsNew:      isNew,
		Status:     finalStatus,
		Version:    finalVersion,
	})

	return nil
}

func cloneCounts(in projectanalysis.Counts) projectanalysis.Counts {
	out := in
	out.ByKind = maps.Clone(in.ByKind)
	out.BySeverity = maps.Clone(in.BySeverity)
	out.ByStatus = maps.Clone(in.ByStatus)
	return out
}

func cloneDuplication(in measure.DuplicationReport) measure.DuplicationReport {
	out := in
	out.Blocks = slices.Clone(in.Blocks)
	for i := range out.Blocks {
		out.Blocks[i].Occurrences = slices.Clone(in.Blocks[i].Occurrences)
	}
	return out
}

func (s *ProjectAnalysisStore) Get(_ context.Context, tenantID, projectID, analysisID shared.ID) (projectanalysis.Analysis, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, stored := range s.data {
		analysis := stored.analysis
		if analysis.ID == analysisID.String() && analysis.ProjectID == projectID.String() && (tenantID.IsZero() || analysis.TenantID == tenantID.String()) {
			return cloneProjectAnalysis(analysis), nil
		}
	}
	return projectanalysis.Analysis{}, shared.ErrNotFound
}
