package projectuc

import (
	"context"
	"errors"
	"math"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/measure"
	"github.com/KKloudTarus/synapse-ce/internal/domain/project"
	"github.com/KKloudTarus/synapse-ce/internal/domain/projectanalysis"
	"github.com/KKloudTarus/synapse-ce/internal/domain/qualitygate"
	"github.com/KKloudTarus/synapse-ce/internal/domain/rating"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
)

type overviewProjectRepoSpy struct {
	project *project.Project
	err     error
	calls   int
	tenant  shared.ID
	key     string
}

func (r *overviewProjectRepoSpy) Create(context.Context, *project.Project) error {
	panic("unexpected Create")
}
func (r *overviewProjectRepoSpy) List(context.Context, shared.ID) ([]*project.Project, error) {
	panic("unexpected List")
}
func (r *overviewProjectRepoSpy) GetByKey(_ context.Context, tenantID shared.ID, key string) (*project.Project, error) {
	r.calls++
	r.tenant, r.key = tenantID, key
	if r.err != nil {
		return nil, r.err
	}
	return r.project, nil
}
func (r *overviewProjectRepoSpy) GetByID(context.Context, shared.ID, shared.ID) (*project.Project, error) {
	panic("unexpected GetByID")
}
func (r *overviewProjectRepoSpy) UpdateGate(context.Context, shared.ID, string, string) error {
	panic("unexpected UpdateGate")
}
func (r *overviewProjectRepoSpy) SetPullRequestDecoration(context.Context, shared.ID, string, bool) error {
	panic("unexpected SetPullRequestDecoration")
}
func (r *overviewProjectRepoSpy) AssignProfile(context.Context, shared.ID, string, string, string) error {
	panic("unexpected AssignProfile")
}
func (r *overviewProjectRepoSpy) CountByGate(context.Context, shared.ID, string) (int, error) {
	panic("unexpected CountByGate")
}
func (r *overviewProjectRepoSpy) DeleteByKey(context.Context, shared.ID, string) error {
	panic("unexpected DeleteByKey")
}

type overviewAnalysisStoreSpy struct {
	latest     map[shared.ID]projectanalysis.Analysis
	err        error
	calls      int
	tenant     shared.ID
	projectIDs []shared.ID
}

func (s *overviewAnalysisStoreSpy) Save(context.Context, projectanalysis.Analysis) error {
	panic("unexpected Save")
}
func (s *overviewAnalysisStoreSpy) SaveWithResult(context.Context, projectanalysis.Analysis, []byte) error {
	panic("unexpected SaveWithResult")
}
func (s *overviewAnalysisStoreSpy) LatestWithResult(context.Context, shared.ID, shared.ID, string) (projectanalysis.Analysis, []byte, error) {
	panic("unexpected LatestWithResult")
}
func (s *overviewAnalysisStoreSpy) LatestForProjects(_ context.Context, tenantID shared.ID, projectIDs []shared.ID) (map[shared.ID]projectanalysis.Analysis, error) {
	s.calls++
	s.tenant = tenantID
	s.projectIDs = append([]shared.ID(nil), projectIDs...)
	if s.err != nil {
		return nil, s.err
	}
	return s.latest, nil
}
func (s *overviewAnalysisStoreSpy) Latest(context.Context, shared.ID, shared.ID, string) (projectanalysis.Analysis, error) {
	panic("unexpected Latest")
}
func (s *overviewAnalysisStoreSpy) List(context.Context, shared.ID, shared.ID, string, int, time.Time, shared.ID) ([]projectanalysis.Analysis, bool, error) {
	panic("unexpected List")
}
func (s *overviewAnalysisStoreSpy) Branches(context.Context, shared.ID, shared.ID) ([]string, error) {
	panic("unexpected Branches")
}
func (s *overviewAnalysisStoreSpy) Get(context.Context, shared.ID, shared.ID, shared.ID) (projectanalysis.Analysis, error) {
	panic("unexpected Get")
}
func (s *overviewAnalysisStoreSpy) PruneBranchAnalyses(context.Context, shared.ID, shared.ID, string, int) (int, error) {
	panic("unexpected PruneBranchAnalyses")
}

func overviewTestProject() *project.Project {
	return &project.Project{ID: "p1", TenantID: "tenant-a", Key: "payments-api", Name: "Payments API"}
}

func TestOverviewProjectNotFound(t *testing.T) {
	repo := &overviewProjectRepoSpy{err: shared.ErrNotFound}
	svc := NewService(repo, nil, fixedClock{}, fixedIDs{}, &captureAudit{}, true)
	svc.SetAnalysisStore(&overviewAnalysisStoreSpy{})
	_, err := svc.Overview(context.Background(), "tenant-a", "missing", "")
	if !errors.Is(err, shared.ErrNotFound) {
		t.Fatalf("error=%v, want not found", err)
	}
}

func TestOverviewRequiresAnalysisStore(t *testing.T) {
	svc := NewService(&overviewProjectRepoSpy{project: overviewTestProject()}, nil, fixedClock{}, fixedIDs{}, &captureAudit{}, true)
	_, err := svc.Overview(context.Background(), "tenant-a", "payments-api", "")
	if err == nil || errors.Is(err, shared.ErrNotFound) || errors.Is(err, shared.ErrValidation) {
		t.Fatalf("error=%v, want internal configuration error", err)
	}
}

func TestOverviewNotAnalyzedUsesExplicitUnavailableMetrics(t *testing.T) {
	repo := &overviewProjectRepoSpy{project: overviewTestProject()}
	store := &overviewAnalysisStoreSpy{latest: map[shared.ID]projectanalysis.Analysis{}}
	svc := NewService(repo, nil, fixedClock{}, fixedIDs{}, &captureAudit{}, true)
	svc.SetAnalysisStore(store)

	got, err := svc.Overview(context.Background(), "tenant-a", "  payments-api ", "")
	if err != nil {
		t.Fatal(err)
	}
	if got.State != OverviewStateNotAnalyzed || got.Project.Key != "payments-api" || got.LatestAnalysis != nil || got.Gate != nil {
		t.Fatalf("overview=%+v", got)
	}
	if repo.calls != 1 || repo.tenant != "tenant-a" || repo.key != "payments-api" {
		t.Fatalf("project lookup calls=%d tenant=%q key=%q", repo.calls, repo.tenant, repo.key)
	}
	if store.calls != 1 || store.tenant != "tenant-a" || len(store.projectIDs) != 1 || store.projectIDs[0] != "p1" {
		t.Fatalf("latest calls=%d tenant=%q ids=%v", store.calls, store.tenant, store.projectIDs)
	}
	assertRatingUnavailable(t, got.Overall.Security, ReasonNoAnalysis)
	assertRatingUnavailable(t, got.NewCode.Maintainability, ReasonNoAnalysis)
	assertPercentageUnavailable(t, got.Overall.Coverage, MetricUnavailable, ReasonNoAnalysis)
	assertPercentageUnavailable(t, got.NewCode.Duplications, MetricUnavailable, ReasonNoAnalysis)
	assertCountUnavailable(t, got.IssueSummary.NewCodeTotal, ReasonNoAnalysis)
	assertCountUnavailable(t, got.IssueSummary.AcceptedOverallTotal, ReasonNoAnalysis)
}

func TestOverviewAnalyzedMapsImmutableSnapshot(t *testing.T) {
	maintainability := rating.GradeB
	created := time.Date(2026, 7, 17, 10, 0, 0, 0, time.UTC)
	analysis := projectanalysis.Analysis{
		ID: "analysis-42", TenantID: "tenant-a", ProjectID: "p1", ProjectKey: "payments-api",
		CreatedAt: created, SourceRef: "main", SourceCommit: "abc123",
		Rating: rating.Report{Security: rating.GradeB, Reliability: rating.GradeA, Maintainability: rating.GradeC},
		NewCode: projectanalysis.NewCode{
			PreviousID: "analysis-41",
			Counts:     projectanalysis.Counts{Total: 4},
			Rating:     projectanalysis.NewCodeRating{Security: rating.GradeA, Reliability: rating.GradeB, Maintainability: &maintainability},
		},
		Coverage:    &measure.CoverageReport{CoveredLines: 72349, TotalLines: 100000},
		Duplication: measure.DuplicationReport{DuplicatedLines: 17, TotalLines: 400},
		Gate: qualitygate.Result{Passed: false, Results: []qualitygate.ConditionResult{
			{Condition: qualitygate.Condition{Metric: "new_critical", Op: qualitygate.OpLE, Threshold: 0}, Actual: 0, Passed: true},
			{Condition: qualitygate.Condition{Metric: "new_high", Op: qualitygate.OpLE, Threshold: 0}, Actual: 2, Passed: false},
		}},
		GateInfo:       projectanalysis.GateInfo{Key: "release", Name: "Release", Source: "managed"},
		InternalIssues: []projectanalysis.Issue{{Key: "secret-sentinel"}},
	}
	svc := NewService(&overviewProjectRepoSpy{project: overviewTestProject()}, nil, fixedClock{}, fixedIDs{}, &captureAudit{}, true)
	svc.SetAnalysisStore(&overviewAnalysisStoreSpy{latest: map[shared.ID]projectanalysis.Analysis{"p1": analysis}})

	got, err := svc.Overview(context.Background(), "tenant-a", "payments-api", "")
	if err != nil {
		t.Fatal(err)
	}
	if got.State != OverviewStateAnalyzed || got.LatestAnalysis == nil || got.LatestAnalysis.ID != "analysis-42" || got.LatestAnalysis.CreatedAt != created {
		t.Fatalf("overview=%+v", got)
	}
	if !got.LatestAnalysis.NewCode.HasBaseline || got.LatestAnalysis.NewCode.FirstAnalysis || got.LatestAnalysis.NewCode.BaselineAnalysisID == nil || *got.LatestAnalysis.NewCode.BaselineAnalysisID != "analysis-41" {
		t.Fatalf("new-code period=%+v", got.LatestAnalysis.NewCode)
	}
	assertRatingAvailable(t, got.Overall.Security, OverviewGradeB)
	assertRatingAvailable(t, got.Overall.Reliability, OverviewGradeA)
	assertRatingAvailable(t, got.Overall.Maintainability, OverviewGradeC)
	assertRatingAvailable(t, got.NewCode.Maintainability, OverviewGradeB)
	assertPercentageAvailable(t, got.Overall.Coverage, 72.349)
	assertPercentageAvailable(t, got.Overall.Duplications, 4.25)
	assertPercentageUnavailable(t, got.NewCode.Coverage, MetricUnavailable, ReasonChangedLineMetricsNotAvailable)
	assertPercentageUnavailable(t, got.Overall.SecurityHotspotsReviewed, MetricUnavailable, ReasonSecurityHotspotsNotAvailable)
	assertCountAvailable(t, got.IssueSummary.NewCodeTotal, 4)
	assertCountUnavailable(t, got.IssueSummary.AcceptedOverallTotal, ReasonIssueLifecycleNotAvailable)
	if got.Gate == nil || got.Gate.Status != OverviewGateFailed || len(got.Gate.FailedConditions) != 1 || got.Gate.FailedConditions[0].Metric != "new_high" {
		t.Fatalf("gate=%+v", got.Gate)
	}
	if got.Gate.Key == nil || *got.Gate.Key != "release" || got.Gate.Name == nil || *got.Gate.Name != "Release" || got.Gate.Source == nil || *got.Gate.Source != "managed" {
		t.Fatalf("gate metadata=%+v", got.Gate)
	}
}

func TestOverviewMapsUnavailableAndNotApplicableMetrics(t *testing.T) {
	got, err := analyzedOverview(overviewTestProject(), projectanalysis.Analysis{
		ID: "analysis-1", ProjectID: "p1", CreatedAt: time.Unix(1, 0),
		Rating:      rating.Report{Security: rating.Grade("?"), Reliability: "", Maintainability: rating.GradeA},
		NewCode:     projectanalysis.NewCode{Rating: projectanalysis.NewCodeRating{Security: rating.Grade("?"), Reliability: rating.GradeA}},
		Coverage:    &measure.CoverageReport{},
		Duplication: measure.DuplicationReport{},
		Gate:        qualitygate.Result{Passed: true},
	})
	if err != nil {
		t.Fatal(err)
	}
	assertRatingUnavailable(t, got.Overall.Security, ReasonRatingNotAvailable)
	assertRatingUnavailable(t, got.Overall.Reliability, ReasonRatingNotAvailable)
	assertRatingUnavailable(t, got.NewCode.Security, ReasonRatingNotAvailable)
	assertRatingUnavailable(t, got.NewCode.Maintainability, ReasonChangedLineMetricsNotAvailable)
	assertPercentageUnavailable(t, got.Overall.Coverage, MetricNotApplicable, ReasonNoExecutableLines)
	// No duplication report was supplied (no duplication_density in the snapshot): unavailable, as the gate
	// and Measures show it, not "not applicable".
	assertPercentageUnavailable(t, got.Overall.Duplications, MetricUnavailable, ReasonDuplicationNotAvailable)
	if got.Gate == nil || got.Gate.Status != OverviewGatePassed || len(got.Gate.FailedConditions) != 0 {
		t.Fatalf("gate=%+v", got.Gate)
	}
	if got.LatestAnalysis == nil || !got.LatestAnalysis.NewCode.FirstAnalysis || got.LatestAnalysis.NewCode.HasBaseline || got.LatestAnalysis.NewCode.BaselineAnalysisID != nil {
		t.Fatalf("period=%+v", got.LatestAnalysis)
	}
}

// The New Code lens reads the same stored snapshot the gate evaluates. A measured value, including a
// measured zero, is available; an absent key keeps the changed-line reason; a stored value outside 0-100 is
// rejected as corrupt evidence rather than shown.
func TestOverviewNewCodeLensReadsStoredMeasures(t *testing.T) {
	base := func(measures qualitygate.Snapshot) projectanalysis.Analysis {
		return projectanalysis.Analysis{
			ID: "analysis-1", ProjectID: "p1", CreatedAt: time.Unix(1, 0),
			Rating:      rating.Report{Security: rating.GradeA, Reliability: rating.GradeA, Maintainability: rating.GradeA},
			NewCode:     projectanalysis.NewCode{Rating: projectanalysis.NewCodeRating{Security: rating.GradeA, Reliability: rating.GradeA}},
			Coverage:    &measure.CoverageReport{CoveredLines: 90, TotalLines: 100},
			Duplication: measure.DuplicationReport{DuplicatedLines: 20, TotalLines: 100},
			Measures:    measures,
			Gate:        qualitygate.Result{Passed: true},
		}
	}
	type want struct {
		available bool
		value     float64
	}
	tests := []struct {
		name        string
		measures    qualitygate.Snapshot
		coverage    want
		duplication want
	}{
		{name: "both measured", measures: qualitygate.Snapshot{qualitygate.MetricNewCoverage: 100, qualitygate.MetricNewDuplication: 50},
			coverage: want{true, 100}, duplication: want{true, 50}},
		{name: "measured zero", measures: qualitygate.Snapshot{qualitygate.MetricNewCoverage: 0, qualitygate.MetricNewDuplication: 0},
			coverage: want{true, 0}, duplication: want{true, 0}},
		{name: "coverage only", measures: qualitygate.Snapshot{qualitygate.MetricNewCoverage: 37.5},
			coverage: want{true, 37.5}, duplication: want{false, 0}},
		{name: "duplication only", measures: qualitygate.Snapshot{qualitygate.MetricNewDuplication: 12.5},
			coverage: want{false, 0}, duplication: want{true, 12.5}},
		{name: "both absent", measures: qualitygate.Snapshot{qualitygate.MetricCoveragePct: 90, qualitygate.MetricDuplicationPct: 20},
			coverage: want{false, 0}, duplication: want{false, 0}},
		{name: "no snapshot", measures: nil, coverage: want{false, 0}, duplication: want{false, 0}},
	}
	check := func(t *testing.T, label string, got PercentageMetric, w want) {
		t.Helper()
		if w.available {
			if got.Availability != MetricAvailable || got.Value == nil || *got.Value != w.value || got.UnavailableReason != nil {
				t.Fatalf("%s = %+v, want available %v", label, got, w.value)
			}
			return
		}
		assertPercentageUnavailable(t, got, MetricUnavailable, ReasonChangedLineMetricsNotAvailable)
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := analyzedOverview(overviewTestProject(), base(tc.measures))
			if err != nil {
				t.Fatal(err)
			}
			check(t, "new-code coverage", got.NewCode.Coverage, tc.coverage)
			check(t, "new-code duplication", got.NewCode.Duplications, tc.duplication)
			// The overall lens keeps its own report-derived values whatever the snapshot holds.
			assertPercentageAvailable(t, got.Overall.Coverage, 90)
			assertPercentageAvailable(t, got.Overall.Duplications, 20)
		})
	}
	for _, metric := range []string{qualitygate.MetricNewCoverage, qualitygate.MetricNewDuplication} {
		if _, err := analyzedOverview(overviewTestProject(), base(qualitygate.Snapshot{metric: 150})); err == nil {
			t.Fatalf("%s = 150 was accepted, want a corrupt-evidence error", metric)
		}
	}
}

// A duplication report with no eligible code lines is a measured 0 on the Overview, the value the gate
// snapshot records; a missing report stays unavailable; a nonzero density keeps its value.
func TestOverviewOverallDuplicationMatchesTheGate(t *testing.T) {
	base := func(report measure.DuplicationReport, measures qualitygate.Snapshot) projectanalysis.Analysis {
		return projectanalysis.Analysis{
			ID: "analysis-1", ProjectID: "p1", CreatedAt: time.Unix(1, 0),
			Rating:      rating.Report{Security: rating.GradeA, Reliability: rating.GradeA, Maintainability: rating.GradeA},
			NewCode:     projectanalysis.NewCode{Rating: projectanalysis.NewCodeRating{Security: rating.GradeA, Reliability: rating.GradeA}},
			Duplication: report,
			Measures:    measures,
			Gate:        qualitygate.Result{Passed: true},
		}
	}
	missing, err := analyzedOverview(overviewTestProject(), base(measure.DuplicationReport{}, qualitygate.Snapshot{qualitygate.MetricNewIssues: 0}))
	if err != nil {
		t.Fatal(err)
	}
	assertPercentageUnavailable(t, missing.Overall.Duplications, MetricUnavailable, ReasonDuplicationNotAvailable)

	zero, err := analyzedOverview(overviewTestProject(), base(measure.DuplicationReport{}, qualitygate.Snapshot{qualitygate.MetricDuplicationPct: 0}))
	if err != nil {
		t.Fatal(err)
	}
	assertPercentageAvailable(t, zero.Overall.Duplications, 0)

	measured, err := analyzedOverview(overviewTestProject(), base(measure.DuplicationReport{DuplicatedLines: 20, TotalLines: 100}, qualitygate.Snapshot{qualitygate.MetricDuplicationPct: 20}))
	if err != nil {
		t.Fatal(err)
	}
	assertPercentageAvailable(t, measured.Overall.Duplications, 20)

	if _, err := analyzedOverview(overviewTestProject(), base(measure.DuplicationReport{}, qualitygate.Snapshot{qualitygate.MetricDuplicationPct: 150})); err == nil {
		t.Fatal("a stored duplication_density of 150 was accepted, want a corrupt-evidence error")
	}
}

func TestOverviewCoverageNotSupplied(t *testing.T) {
	got, err := analyzedOverview(overviewTestProject(), projectanalysis.Analysis{
		ID: "analysis-1", ProjectID: "p1", CreatedAt: time.Unix(1, 0),
		Rating:      rating.Report{Security: rating.GradeA, Reliability: rating.GradeA, Maintainability: rating.GradeA},
		NewCode:     projectanalysis.NewCode{Rating: projectanalysis.NewCodeRating{Security: rating.GradeA, Reliability: rating.GradeA}},
		Duplication: measure.DuplicationReport{DuplicatedLines: 0, TotalLines: 10},
		Gate:        qualitygate.Result{Passed: true},
	})
	if err != nil {
		t.Fatal(err)
	}
	assertPercentageUnavailable(t, got.Overall.Coverage, MetricNotSupplied, ReasonCoverageNotSupplied)
}

func TestOverviewRejectsInvalidPersistedEvidence(t *testing.T) {
	valid := projectanalysis.Analysis{
		ID: "analysis-1", ProjectID: "p1", CreatedAt: time.Unix(1, 0),
		Rating:      rating.Report{Security: rating.GradeA, Reliability: rating.GradeA, Maintainability: rating.GradeA},
		NewCode:     projectanalysis.NewCode{Counts: projectanalysis.Counts{Total: 1}, Rating: projectanalysis.NewCodeRating{Security: rating.GradeA, Reliability: rating.GradeA}},
		Coverage:    &measure.CoverageReport{CoveredLines: 1, TotalLines: 1},
		Duplication: measure.DuplicationReport{DuplicatedLines: 0, TotalLines: 1},
		Gate:        qualitygate.Result{Passed: true},
	}
	tests := map[string]func(projectanalysis.Analysis) projectanalysis.Analysis{
		"bad grade": func(a projectanalysis.Analysis) projectanalysis.Analysis {
			a.Rating.Security = rating.Grade("Z")
			return a
		},
		"bad coverage": func(a projectanalysis.Analysis) projectanalysis.Analysis {
			a.Coverage = &measure.CoverageReport{CoveredLines: 2, TotalLines: 1}
			return a
		},
		"bad duplication": func(a projectanalysis.Analysis) projectanalysis.Analysis {
			a.Duplication = measure.DuplicationReport{DuplicatedLines: 2, TotalLines: 1}
			return a
		},
		"bad gate numeric": func(a projectanalysis.Analysis) projectanalysis.Analysis {
			a.Gate = qualitygate.Result{Passed: false, Results: []qualitygate.ConditionResult{{Condition: qualitygate.Condition{Metric: "coverage", Op: qualitygate.OpGE, Threshold: math.NaN()}, Actual: 1}}}
			return a
		},
		"bad gate actual": func(a projectanalysis.Analysis) projectanalysis.Analysis {
			a.Gate = qualitygate.Result{Passed: false, Results: []qualitygate.ConditionResult{{Condition: qualitygate.Condition{Metric: "coverage", Op: qualitygate.OpGE, Threshold: 80}, Actual: math.Inf(1)}}}
			return a
		},
		"bad gate metric": func(a projectanalysis.Analysis) projectanalysis.Analysis {
			a.Gate = qualitygate.Result{Passed: false, Results: []qualitygate.ConditionResult{{Condition: qualitygate.Condition{Metric: "mystery", Op: qualitygate.OpGE, Threshold: 80}, Actual: 70}}}
			return a
		},
		"bad gate operator": func(a projectanalysis.Analysis) projectanalysis.Analysis {
			a.Gate = qualitygate.Result{Passed: false, Results: []qualitygate.ConditionResult{{Condition: qualitygate.Condition{Metric: "coverage", Op: qualitygate.Op("!="), Threshold: 80}, Actual: 70}}}
			return a
		},
		"bad gate source": func(a projectanalysis.Analysis) projectanalysis.Analysis {
			a.GateInfo.Source = "custom"
			return a
		},
		"inconsistent passed gate": func(a projectanalysis.Analysis) projectanalysis.Analysis {
			a.Gate = qualitygate.Result{Passed: true, Results: []qualitygate.ConditionResult{{Condition: qualitygate.Condition{Metric: "coverage", Op: qualitygate.OpGE, Threshold: 80}, Actual: 70, Passed: false}}}
			return a
		},
		"inconsistent failed gate": func(a projectanalysis.Analysis) projectanalysis.Analysis {
			a.Gate = qualitygate.Result{Passed: false, Results: []qualitygate.ConditionResult{{Condition: qualitygate.Condition{Metric: "coverage", Op: qualitygate.OpGE, Threshold: 80}, Actual: 90, Passed: true}}}
			return a
		},
		"empty analysis id": func(a projectanalysis.Analysis) projectanalysis.Analysis {
			a.ID = " "
			return a
		},
		"zero timestamp": func(a projectanalysis.Analysis) projectanalysis.Analysis {
			a.CreatedAt = time.Time{}
			return a
		},
		"blank baseline id": func(a projectanalysis.Analysis) projectanalysis.Analysis {
			a.NewCode.PreviousID = " "
			return a
		},
		"bad count": func(a projectanalysis.Analysis) projectanalysis.Analysis {
			a.NewCode.Counts.Total = -1
			return a
		},
	}
	for name, mutate := range tests {
		t.Run(name, func(t *testing.T) {
			if _, err := analyzedOverview(overviewTestProject(), mutate(valid)); err == nil {
				t.Fatal("expected error")
			}
		})
	}
}

func TestOverviewGateAcceptsSupportedOperators(t *testing.T) {
	for _, op := range []qualitygate.Op{qualitygate.OpLE, qualitygate.OpGE, qualitygate.OpEQ, qualitygate.OpLT, qualitygate.OpGT} {
		t.Run(string(op), func(t *testing.T) {
			gate, err := overviewGate(qualitygate.Result{
				Passed: false,
				Results: []qualitygate.ConditionResult{{
					Condition: qualitygate.Condition{Metric: qualitygate.MetricNewHigh, Op: op, Threshold: 1},
					Actual:    2,
					Passed:    false,
				}},
			}, projectanalysis.GateInfo{Source: "managed"})
			if err != nil {
				t.Fatal(err)
			}
			if got := gate.FailedConditions[0].Operator; string(got) != string(op) {
				t.Fatalf("operator=%q, want %q", got, op)
			}
		})
	}
}

func TestOverviewGateRejectsInvalidConditionEvidence(t *testing.T) {
	tests := map[string]qualitygate.ConditionResult{
		"empty metric":       {Condition: qualitygate.Condition{Metric: "", Op: qualitygate.OpLE, Threshold: 0}, Actual: 1},
		"whitespace metric":  {Condition: qualitygate.Condition{Metric: " ", Op: qualitygate.OpLE, Threshold: 0}, Actual: 1},
		"unknown metric":     {Condition: qualitygate.Condition{Metric: "unknown", Op: qualitygate.OpLE, Threshold: 0}, Actual: 1},
		"nan threshold":      {Condition: qualitygate.Condition{Metric: qualitygate.MetricNewHigh, Op: qualitygate.OpLE, Threshold: math.NaN()}, Actual: 1},
		"positive threshold": {Condition: qualitygate.Condition{Metric: qualitygate.MetricNewHigh, Op: qualitygate.OpLE, Threshold: math.Inf(1)}, Actual: 1},
		"negative threshold": {Condition: qualitygate.Condition{Metric: qualitygate.MetricNewHigh, Op: qualitygate.OpLE, Threshold: math.Inf(-1)}, Actual: 1},
		"nan actual":         {Condition: qualitygate.Condition{Metric: qualitygate.MetricNewHigh, Op: qualitygate.OpLE, Threshold: 0}, Actual: math.NaN()},
		"positive actual":    {Condition: qualitygate.Condition{Metric: qualitygate.MetricNewHigh, Op: qualitygate.OpLE, Threshold: 0}, Actual: math.Inf(1)},
		"negative actual":    {Condition: qualitygate.Condition{Metric: qualitygate.MetricNewHigh, Op: qualitygate.OpLE, Threshold: 0}, Actual: math.Inf(-1)},
		"bad operator":       {Condition: qualitygate.Condition{Metric: qualitygate.MetricNewHigh, Op: qualitygate.Op("approximately"), Threshold: 0}, Actual: 1},
	}
	for name, result := range tests {
		t.Run(name, func(t *testing.T) {
			result.Passed = false
			_, err := overviewGate(qualitygate.Result{Passed: false, Results: []qualitygate.ConditionResult{result}}, projectanalysis.GateInfo{Source: "managed"})
			if err == nil {
				t.Fatal("expected error")
			}
		})
	}
}

func TestOverviewGateReportsIncompleteAnalysis(t *testing.T) {
	gate, err := overviewGate(qualitygate.Result{
		Incomplete: true,
		Results: []qualitygate.ConditionResult{{
			Condition: qualitygate.Condition{Metric: qualitygate.MetricNewHigh, Op: qualitygate.OpLE, Threshold: 0},
			Actual:    0,
			Passed:    true,
		}},
	}, projectanalysis.GateInfo{Source: "managed"})
	if err != nil || gate.Status != OverviewGateIncomplete || len(gate.FailedConditions) != 0 {
		t.Fatalf("gate=%+v err=%v", gate, err)
	}
}

func TestOverviewGateSources(t *testing.T) {
	for _, source := range []string{"", "default", "repository", "managed", " managed "} {
		t.Run(source, func(t *testing.T) {
			_, err := overviewGate(qualitygate.Result{Passed: true}, projectanalysis.GateInfo{Source: source})
			if err != nil {
				t.Fatal(err)
			}
		})
	}
	if _, err := overviewGate(qualitygate.Result{Passed: true}, projectanalysis.GateInfo{Source: "imported"}); err == nil {
		t.Fatal("expected error for unknown gate source")
	}
}

func TestOverviewGateConsistencyAndOrder(t *testing.T) {
	gate, err := overviewGate(qualitygate.Result{Passed: false, Results: []qualitygate.ConditionResult{
		{Condition: qualitygate.Condition{Metric: qualitygate.MetricNewHigh, Op: qualitygate.OpLE, Threshold: 0}, Actual: 2, Passed: false},
		{Condition: qualitygate.Condition{Metric: qualitygate.MetricCoveragePct, Op: qualitygate.OpGE, Threshold: 80}, Actual: 90, Passed: true},
		{Condition: qualitygate.Condition{Metric: qualitygate.MetricNewCritical, Op: qualitygate.OpLE, Threshold: 0}, Actual: 1, Passed: false},
	}}, projectanalysis.GateInfo{Source: "repository"})
	if err != nil {
		t.Fatal(err)
	}
	if len(gate.FailedConditions) != 2 || gate.FailedConditions[0].Metric != qualitygate.MetricNewHigh || gate.FailedConditions[1].Metric != qualitygate.MetricNewCritical {
		t.Fatalf("failed conditions=%+v", gate.FailedConditions)
	}
	if _, err := overviewGate(qualitygate.Result{Passed: false}, projectanalysis.GateInfo{}); err == nil {
		t.Fatal("expected failed gate with no results to fail closed")
	}
	if _, err := overviewGate(qualitygate.Result{Passed: true}, projectanalysis.GateInfo{}); err != nil {
		t.Fatalf("passed gate with no results should remain valid for legacy snapshots: %v", err)
	}
}

func TestOverviewRejectsInvalidProjectIdentity(t *testing.T) {
	for name, mutate := range map[string]func(*project.Project){
		"empty key":  func(p *project.Project) { p.Key = " " },
		"empty name": func(p *project.Project) { p.Name = " " },
	} {
		t.Run(name, func(t *testing.T) {
			p := overviewTestProject()
			mutate(p)
			if _, err := validateOverviewProject(p); err == nil {
				t.Fatal("expected error")
			}
		})
	}
}

func TestOverviewNewCodePeriodRequiresExactStates(t *testing.T) {
	id := "analysis-1"
	valid := []OverviewNewCodePeriod{
		{FirstAnalysis: true},
		{HasBaseline: true, BaselineAnalysisID: &id},
	}
	for _, period := range valid {
		if err := validateNewCodePeriod(period); err != nil {
			t.Fatalf("period=%+v error=%v", period, err)
		}
	}
	invalid := []OverviewNewCodePeriod{
		{FirstAnalysis: true, HasBaseline: true, BaselineAnalysisID: &id},
		{},
		{BaselineAnalysisID: &id},
		{HasBaseline: true},
		{HasBaseline: true, BaselineAnalysisID: ptrString(" ")},
	}
	for _, period := range invalid {
		if err := validateNewCodePeriod(period); err == nil {
			t.Fatalf("period=%+v expected error", period)
		}
	}
}

func ptrString(value string) *string { return &value }

func assertRatingAvailable(t *testing.T, got RatingMetric, grade OverviewGrade) {
	t.Helper()
	if got.Availability != MetricAvailable || got.Grade == nil || *got.Grade != grade || got.UnavailableReason != nil {
		t.Fatalf("rating=%+v, want available %s", got, grade)
	}
}

func assertRatingUnavailable(t *testing.T, got RatingMetric, reason UnavailableReason) {
	t.Helper()
	if got.Availability == MetricAvailable || got.Grade != nil || got.UnavailableReason == nil || *got.UnavailableReason != reason {
		t.Fatalf("rating=%+v, want unavailable %s", got, reason)
	}
}

func assertPercentageAvailable(t *testing.T, got PercentageMetric, value float64) {
	t.Helper()
	if got.Availability != MetricAvailable || got.Value == nil || *got.Value != value || got.UnavailableReason != nil {
		t.Fatalf("percentage=%+v, want %v", got, value)
	}
}

func assertPercentageUnavailable(t *testing.T, got PercentageMetric, availability MetricAvailability, reason UnavailableReason) {
	t.Helper()
	if got.Availability != availability || got.Value != nil || got.UnavailableReason == nil || *got.UnavailableReason != reason {
		t.Fatalf("percentage=%+v, want %s %s", got, availability, reason)
	}
}

func assertCountAvailable(t *testing.T, got CountMetric, value int) {
	t.Helper()
	if got.Availability != MetricAvailable || got.Value == nil || *got.Value != value || got.UnavailableReason != nil {
		t.Fatalf("count=%+v, want %d", got, value)
	}
}

func assertCountUnavailable(t *testing.T, got CountMetric, reason UnavailableReason) {
	t.Helper()
	if got.Availability == MetricAvailable || got.Value != nil || got.UnavailableReason == nil || *got.UnavailableReason != reason {
		t.Fatalf("count=%+v, want unavailable %s", got, reason)
	}
}

// TestOverviewGateCarriesUnmeasured: a condition that failed for lack of data must reach the overview as
// such. Showing it as `actual: 0` alone would present "nobody measured this" as "this measured zero".
func TestOverviewGateCarriesUnmeasured(t *testing.T) {
	gate, err := overviewGate(qualitygate.Evaluate(qualitygate.Gate{Conditions: []qualitygate.Condition{
		{Metric: qualitygate.MetricNewDuplication, Op: qualitygate.OpLE, Threshold: 3},
		{Metric: qualitygate.MetricNewHigh, Op: qualitygate.OpLE, Threshold: 0},
	}}, qualitygate.Snapshot{qualitygate.MetricNewHigh: 2}), projectanalysis.GateInfo{Source: "repository"})
	if err != nil {
		t.Fatal(err)
	}
	if len(gate.FailedConditions) != 2 {
		t.Fatalf("failed conditions=%+v, want the unmeasured one and the real one", gate.FailedConditions)
	}
	dup, high := gate.FailedConditions[0], gate.FailedConditions[1]
	if dup.Metric != qualitygate.MetricNewDuplication || !dup.Unmeasured || dup.Actual != 0 {
		t.Fatalf("new_duplication must surface as unmeasured: %+v", dup)
	}
	if high.Metric != qualitygate.MetricNewHigh || high.Unmeasured || high.Actual != 2 {
		t.Fatalf("a condition that failed on a value must not read as unmeasured: %+v", high)
	}
}

// A grade whose required check was meant to run and did not must not read as an available pass.
func TestOverviewHidesGradesTheAnalysisCannotSupport(t *testing.T) {
	gaps := []rating.Gap{
		{Dimension: rating.Maintainability, Missing: []rating.CheckOutcome{{Check: "structural", Status: rating.CheckNotRequested}}},
		{Dimension: rating.Reliability, Missing: []rating.CheckOutcome{{Check: "bugs", Status: rating.CheckUnavailable, Reason: "confined_tool_runner_unavailable"}}},
	}
	analysis := projectanalysis.Analysis{
		ID: "analysis-1", ProjectID: "p1", CreatedAt: time.Unix(1, 0),
		Rating:      rating.Report{Security: rating.GradeA, Reliability: rating.GradeA, Maintainability: rating.GradeA, Gaps: gaps},
		NewCode:     projectanalysis.NewCode{Rating: projectanalysis.NewCodeRating{Security: rating.GradeA, Reliability: rating.GradeA}},
		Coverage:    &measure.CoverageReport{},
		Duplication: measure.DuplicationReport{},
		Gate:        qualitygate.Result{Incomplete: true},
	}
	got, err := analyzedOverview(overviewTestProject(), analysis)
	if err != nil {
		t.Fatal(err)
	}
	assertRatingUnavailable(t, got.Overall.Reliability, ReasonRatingNotAvailable)
	assertRatingUnavailable(t, got.NewCode.Reliability, ReasonRatingNotAvailable)
	for name, metric := range map[string]RatingMetric{"security": got.Overall.Security, "maintainability": got.Overall.Maintainability, "new security": got.NewCode.Security} {
		if metric.Availability != MetricAvailable || metric.Grade == nil || *metric.Grade != OverviewGradeA {
			t.Fatalf("%s rating=%+v, want available A", name, metric)
		}
	}

	measures := mapDomainMeasures(&measure.Node{Kind: measure.NodeProject}, map[string]bool{"ratings": true}, &analysis)
	if r := measures.Ratings.Reliability; r.Availability != AvailabilityUnavailable || r.Grade != nil || r.Reason == nil || *r.Reason != "rating_not_available" {
		t.Fatalf("measures reliability=%+v", r)
	}
	if r := measures.Ratings.Maintainability; r.Availability != AvailabilityAvailable || r.Grade == nil || *r.Grade != "A" {
		t.Fatalf("measures maintainability=%+v", r)
	}

	// An unavailable structural check leaves maintainability unsupported as well.
	newMaintainability := rating.GradeA
	analysis.Rating.Gaps = []rating.Gap{{Dimension: rating.Maintainability, Missing: []rating.CheckOutcome{{Check: "structural", Status: rating.CheckUnavailable, Reason: "backend_unavailable"}}}}
	analysis.NewCode.Rating.Maintainability = &newMaintainability
	got, err = analyzedOverview(overviewTestProject(), analysis)
	if err != nil {
		t.Fatal(err)
	}
	assertRatingUnavailable(t, got.Overall.Maintainability, ReasonRatingNotAvailable)
	assertRatingUnavailable(t, got.NewCode.Maintainability, ReasonRatingNotAvailable)
	measures = mapDomainMeasures(&measure.Node{Kind: measure.NodeProject}, map[string]bool{"ratings": true}, &analysis)
	if r := measures.Ratings.Maintainability; r.Availability != AvailabilityUnavailable || r.Grade != nil || r.Reason == nil || *r.Reason != "rating_not_available" {
		t.Fatalf("measures maintainability=%+v", r)
	}
}
