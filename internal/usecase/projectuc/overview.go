package projectuc

import (
	"context"
	"errors"
	"fmt"
	"math"
	"strings"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/hotspot"
	"github.com/KKloudTarus/synapse-ce/internal/domain/measure"
	"github.com/KKloudTarus/synapse-ce/internal/domain/project"
	"github.com/KKloudTarus/synapse-ce/internal/domain/projectanalysis"
	"github.com/KKloudTarus/synapse-ce/internal/domain/qualitygate"
	"github.com/KKloudTarus/synapse-ce/internal/domain/rating"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
)

type OverviewState string

const (
	OverviewStateNotAnalyzed OverviewState = "not_analyzed"
	OverviewStateAnalyzed    OverviewState = "analyzed"
)

type MetricAvailability string

const (
	MetricAvailable     MetricAvailability = "available"
	MetricUnavailable   MetricAvailability = "unavailable"
	MetricNotSupplied   MetricAvailability = "not_supplied"
	MetricNotApplicable MetricAvailability = "not_applicable"
)

type UnavailableReason string

const (
	ReasonNoAnalysis                     UnavailableReason = "no_analysis"
	ReasonRatingNotAvailable             UnavailableReason = "rating_not_available"
	ReasonIssueLifecycleNotAvailable     UnavailableReason = "issue_lifecycle_not_available"
	ReasonSecurityHotspotsNotAvailable   UnavailableReason = "security_hotspots_not_available"
	ReasonChangedLineMetricsNotAvailable UnavailableReason = "changed_line_metrics_not_available"
	ReasonCoverageNotSupplied            UnavailableReason = "coverage_not_supplied"
	ReasonNoExecutableLines              UnavailableReason = "no_executable_lines"
	ReasonDuplicationNotAvailable        UnavailableReason = "duplication_not_available"
)

type OverviewGrade string

const (
	OverviewGradeA OverviewGrade = "A"
	OverviewGradeB OverviewGrade = "B"
	OverviewGradeC OverviewGrade = "C"
	OverviewGradeD OverviewGrade = "D"
	OverviewGradeE OverviewGrade = "E"
)

type OverviewGateStatus string

const (
	OverviewGatePassed     OverviewGateStatus = "passed"
	OverviewGateFailed     OverviewGateStatus = "failed"
	OverviewGateIncomplete OverviewGateStatus = "incomplete"
)

type OverviewGateOperator string

const (
	OverviewGateOperatorLE OverviewGateOperator = "<="
	OverviewGateOperatorGE OverviewGateOperator = ">="
	OverviewGateOperatorEQ OverviewGateOperator = "=="
	OverviewGateOperatorLT OverviewGateOperator = "<"
	OverviewGateOperatorGT OverviewGateOperator = ">"
)

type OverviewGateSource string

const (
	OverviewGateSourceDefault    OverviewGateSource = "default"
	OverviewGateSourceRepository OverviewGateSource = "repository"
	OverviewGateSourceManaged    OverviewGateSource = "managed"
)

type RatingMetric struct {
	Availability      MetricAvailability
	Grade             *OverviewGrade
	UnavailableReason *UnavailableReason
}

type PercentageMetric struct {
	Availability      MetricAvailability
	Value             *float64
	Grade             *OverviewGrade
	UnavailableReason *UnavailableReason
}

type CountMetric struct {
	Availability      MetricAvailability
	Value             *int
	UnavailableReason *UnavailableReason
}

type OverviewProject struct {
	Key  string
	Name string
}

type OverviewNewCodePeriod struct {
	FirstAnalysis      bool
	HasBaseline        bool
	BaselineAnalysisID *string
	// AddedChecks and DroppedChecks are the checks only this analysis or only the baseline completed.
	AddedChecks   []string
	DroppedChecks []string
}

type OverviewAnalysis struct {
	ID           string
	CreatedAt    time.Time
	SourceRef    string
	SourceCommit string
	NewCode      OverviewNewCodePeriod
	// Gaps lists the grades that rest on checks which did not run or stopped early. With an unavailable or
	// failed check among them, the counts and grades are a lower bound whatever the gate decided.
	Gaps []rating.Gap
}

type OverviewGateCondition struct {
	Metric    string
	Operator  OverviewGateOperator
	Threshold float64
	Actual    float64
	// Unmeasured: the condition failed because its metric had no measurement, not on a value; Actual
	// is 0 only because there is nothing to report.
	Unmeasured bool
}

type OverviewGate struct {
	Status           OverviewGateStatus
	Key              *string
	Name             *string
	Source           *OverviewGateSource
	FailedConditions []OverviewGateCondition
}

type OverviewIssueSummary struct {
	NewCodeTotal         CountMetric
	AcceptedOverallTotal CountMetric
}

type OverviewLens struct {
	Security                 RatingMetric
	Reliability              RatingMetric
	Maintainability          RatingMetric
	SecurityHotspotsReviewed PercentageMetric
	Coverage                 PercentageMetric
	Duplications             PercentageMetric
}

type Overview struct {
	State          OverviewState
	Project        OverviewProject
	LatestAnalysis *OverviewAnalysis
	Gate           *OverviewGate
	IssueSummary   OverviewIssueSummary
	Overall        OverviewLens
	NewCode        OverviewLens
}

// Overview summarizes the project's newest analysis. An empty branch reflects the latest overall
// analysis; a non-empty branch reflects that branch's newest completed analysis.
func (s *Service) Overview(ctx context.Context, tenantID shared.ID, key, branch string) (Overview, error) {
	if strings.TrimSpace(key) == "" {
		return Overview{}, fmt.Errorf("%w: project key is required", shared.ErrValidation)
	}
	p, err := s.Get(ctx, tenantID, key)
	if err != nil {
		return Overview{}, err
	}
	projectView, err := validateOverviewProject(p)
	if err != nil {
		return Overview{}, err
	}
	if s.analyses == nil {
		return Overview{}, fmt.Errorf("project analysis store is not configured")
	}
	analysis, ok, err := s.overviewLatestAnalysis(ctx, tenantID, p.ID, branch)
	if err != nil {
		return Overview{}, err
	}
	if !ok {
		return notAnalyzedOverview(projectView), nil
	}
	if s.hotspots != nil {
		if overallSum, err := s.hotspots.CurrentAnalysisHotspotSummary(ctx, tenantID, p.ID, shared.ID(analysis.ID), hotspot.LensOverall); err == nil {
			analysis.Hotspots = overallSum
		}
		if newCodeSum, err := s.hotspots.CurrentAnalysisHotspotSummary(ctx, tenantID, p.ID, shared.ID(analysis.ID), hotspot.LensNewCode); err == nil {
			analysis.NewHotspots = newCodeSum
		}
	}
	return analyzedOverview(p, analysis)
}

// DeletionBlockedReason reports why Delete would refuse, or "" when it would not. It asks the same
// thing the refusal does: the project's analysis-context engagement, and whether its evidence chain
// has a head. A read failure returns "": the overview must not claim a project is permanent on a
// transient error, and the delete path still refuses correctly if it is.
func (s *Service) DeletionBlockedReason(ctx context.Context, tenantID, projectID shared.ID) string {
	if s.evidence == nil || s.engagements == nil {
		return ""
	}
	e, err := s.engagements.GetByProjectID(ctx, tenantID, projectID)
	if err != nil || e == nil {
		return ""
	}
	head, err := s.evidence.Head(ctx, e.ID)
	if err != nil || head == "" {
		return ""
	}
	return "This project's analyses sealed evidence, and the custody chain is append-only, so it cannot be deleted."
}

// overviewLatestAnalysis resolves the analysis the overview should reflect. With no branch it uses
// the cross-project latest-overall read (the project list shares that query); with a branch it reads
// that branch's newest completed analysis, and a project with no analysis on that branch reads as
// not-analyzed rather than an error.
func (s *Service) overviewLatestAnalysis(ctx context.Context, tenantID, projectID shared.ID, branch string) (projectanalysis.Analysis, bool, error) {
	if branch != "" {
		analysis, _, err := s.analyses.LatestWithResult(ctx, tenantID, projectID, branch)
		if errors.Is(err, shared.ErrNotFound) {
			return projectanalysis.Analysis{}, false, nil
		}
		if err != nil {
			return projectanalysis.Analysis{}, false, fmt.Errorf("get latest project overview analysis: %w", err)
		}
		return analysis, true, nil
	}
	latest, err := s.analyses.LatestForProjects(ctx, tenantID, []shared.ID{projectID})
	if err != nil {
		return projectanalysis.Analysis{}, false, fmt.Errorf("get latest project overview analysis: %w", err)
	}
	analysis, ok := latest[projectID]
	return analysis, ok, nil
}

func notAnalyzedOverview(p OverviewProject) Overview {
	reason := ReasonNoAnalysis
	return Overview{
		State:   OverviewStateNotAnalyzed,
		Project: p,
		IssueSummary: OverviewIssueSummary{
			NewCodeTotal:         unavailableCount(reason),
			AcceptedOverallTotal: unavailableCount(reason),
		},
		Overall: noAnalysisLens(),
		NewCode: noAnalysisLens(),
	}
}

func analyzedOverview(p *project.Project, analysis projectanalysis.Analysis) (Overview, error) {
	projectView, err := validateOverviewProject(p)
	if err != nil {
		return Overview{}, err
	}
	overall, err := overallLens(analysis)
	if err != nil {
		return Overview{}, err
	}
	newCode, err := newCodeLens(analysis)
	if err != nil {
		return Overview{}, err
	}
	gate, err := overviewGate(analysis.Gate, analysis.GateInfo)
	if err != nil {
		return Overview{}, err
	}
	newIssues, err := availableCount(analysis.NewCode.Counts.Total)
	if err != nil {
		return Overview{}, fmt.Errorf("invalid new issue count: %w", err)
	}
	latest, err := overviewAnalysis(analysis)
	if err != nil {
		return Overview{}, err
	}
	if err := validateNewCodePeriod(latest.NewCode); err != nil {
		return Overview{}, err
	}
	return Overview{
		State:          OverviewStateAnalyzed,
		Project:        projectView,
		LatestAnalysis: &latest,
		Gate:           &gate,
		IssueSummary: OverviewIssueSummary{
			NewCodeTotal:         newIssues,
			AcceptedOverallTotal: unavailableCount(ReasonIssueLifecycleNotAvailable),
		},
		Overall: overall,
		NewCode: newCode,
	}, nil
}

func overviewProject(p *project.Project) OverviewProject {
	key, name := strings.TrimSpace(p.Key), strings.TrimSpace(p.Name)
	return OverviewProject{Key: key, Name: name}
}

func validateOverviewProject(p *project.Project) (OverviewProject, error) {
	if p == nil {
		return OverviewProject{}, fmt.Errorf("project snapshot is required")
	}
	out := overviewProject(p)
	if out.Key == "" {
		return OverviewProject{}, fmt.Errorf("project key is required")
	}
	if out.Name == "" {
		return OverviewProject{}, fmt.Errorf("project name is required")
	}
	return out, nil
}

func overviewAnalysis(analysis projectanalysis.Analysis) (OverviewAnalysis, error) {
	id := strings.TrimSpace(analysis.ID)
	if id == "" {
		return OverviewAnalysis{}, fmt.Errorf("analysis id is required")
	}
	if analysis.CreatedAt.IsZero() {
		return OverviewAnalysis{}, fmt.Errorf("analysis created_at is required")
	}
	period := OverviewNewCodePeriod{FirstAnalysis: true}
	if analysis.NewCode.PreviousID != "" {
		previous := strings.TrimSpace(analysis.NewCode.PreviousID)
		if previous == "" {
			return OverviewAnalysis{}, fmt.Errorf("baseline analysis id is required")
		}
		period = OverviewNewCodePeriod{HasBaseline: true, BaselineAnalysisID: &previous, AddedChecks: analysis.NewCode.AddedChecks, DroppedChecks: analysis.NewCode.DroppedChecks}
	}
	return OverviewAnalysis{
		ID: id, CreatedAt: analysis.CreatedAt, SourceRef: analysis.SourceRef,
		SourceCommit: analysis.SourceCommit, NewCode: period, Gaps: analysis.Rating.Gaps,
	}, nil
}

func validateNewCodePeriod(period OverviewNewCodePeriod) error {
	if period.FirstAnalysis && period.HasBaseline {
		return fmt.Errorf("invalid new-code period: first analysis cannot have a baseline")
	}
	if period.FirstAnalysis {
		if period.BaselineAnalysisID != nil {
			return fmt.Errorf("invalid new-code period: baseline id without baseline")
		}
		return nil
	}
	if !period.HasBaseline {
		return fmt.Errorf("invalid new-code period: baseline is required after first analysis")
	}
	if period.BaselineAnalysisID == nil || strings.TrimSpace(*period.BaselineAnalysisID) == "" {
		return fmt.Errorf("invalid new-code period: baseline id is required")
	}
	return nil
}

func noAnalysisLens() OverviewLens {
	reason := ReasonNoAnalysis
	return OverviewLens{
		Security:                 unavailableRating(reason),
		Reliability:              unavailableRating(reason),
		Maintainability:          unavailableRating(reason),
		SecurityHotspotsReviewed: unavailablePercentage(reason),
		Coverage:                 unavailablePercentage(reason),
		Duplications:             unavailablePercentage(reason),
	}
}

func overallLens(analysis projectanalysis.Analysis) (OverviewLens, error) {
	security, err := supportedRatingMetric(analysis.Rating, rating.Security, analysis.Rating.Security)
	if err != nil {
		return OverviewLens{}, fmt.Errorf("invalid overall security rating: %w", err)
	}
	reliability, err := supportedRatingMetric(analysis.Rating, rating.Reliability, analysis.Rating.Reliability)
	if err != nil {
		return OverviewLens{}, fmt.Errorf("invalid overall reliability rating: %w", err)
	}
	maintainability, err := supportedRatingMetric(analysis.Rating, rating.Maintainability, analysis.Rating.Maintainability)
	if err != nil {
		return OverviewLens{}, fmt.Errorf("invalid overall maintainability rating: %w", err)
	}
	coverage, err := coverageMetric(analysis.Coverage)
	if err != nil {
		return OverviewLens{}, err
	}
	duplication, err := duplicationMetric(analysis)
	if err != nil {
		return OverviewLens{}, err
	}
	var hotspotsReviewed PercentageMetric
	if analysis.Hotspots.Grade == "" {
		hotspotsReviewed = unavailablePercentage(ReasonSecurityHotspotsNotAvailable)
	} else {
		hotspotsReviewed, err = availablePercentage(analysis.Hotspots.ReviewedPct, &analysis.Hotspots.Grade)
		if err != nil {
			return OverviewLens{}, err
		}
	}
	return OverviewLens{
		Security: security, Reliability: reliability, Maintainability: maintainability,
		SecurityHotspotsReviewed: hotspotsReviewed,
		Coverage:                 coverage, Duplications: duplication,
	}, nil
}

func newCodeLens(analysis projectanalysis.Analysis) (OverviewLens, error) {
	security, err := supportedRatingMetric(analysis.Rating, rating.Security, analysis.NewCode.Rating.Security)
	if err != nil {
		return OverviewLens{}, fmt.Errorf("invalid new-code security rating: %w", err)
	}
	reliability, err := supportedRatingMetric(analysis.Rating, rating.Reliability, analysis.NewCode.Rating.Reliability)
	if err != nil {
		return OverviewLens{}, fmt.Errorf("invalid new-code reliability rating: %w", err)
	}
	maintainability := unavailableRating(ReasonChangedLineMetricsNotAvailable)
	if analysis.NewCode.Rating.Maintainability != nil {
		maintainability, err = supportedRatingMetric(analysis.Rating, rating.Maintainability, *analysis.NewCode.Rating.Maintainability)
		if err != nil {
			return OverviewLens{}, fmt.Errorf("invalid new-code maintainability rating: %w", err)
		}
	}
	var newHotspotsReviewed PercentageMetric
	if analysis.NewHotspots.Grade == "" {
		newHotspotsReviewed = unavailablePercentage(ReasonSecurityHotspotsNotAvailable)
	} else {
		newHotspotsReviewed, err = availablePercentage(analysis.NewHotspots.ReviewedPct, &analysis.NewHotspots.Grade)
		if err != nil {
			return OverviewLens{}, err
		}
	}
	newCoverage, err := changedLineMeasure(analysis.Measures, qualitygate.MetricNewCoverage)
	if err != nil {
		return OverviewLens{}, fmt.Errorf("invalid new-code coverage: %w", err)
	}
	newDuplication, err := changedLineMeasure(analysis.Measures, qualitygate.MetricNewDuplication)
	if err != nil {
		return OverviewLens{}, fmt.Errorf("invalid new-code duplication: %w", err)
	}
	return OverviewLens{
		Security: security, Reliability: reliability, Maintainability: maintainability,
		SecurityHotspotsReviewed: newHotspotsReviewed,
		Coverage:                 newCoverage,
		Duplications:             newDuplication,
	}, nil
}

// changedLineMeasure reads a new-code percentage from the stored gate snapshot. The snapshot holds the key
// only when the analysis measured it (line coverage or a duplication report plus added line ranges), so a
// present key, including 0, is a measured value and an absent key keeps the changed-line reason. Reading the
// same snapshot the gate evaluates keeps the tile and the gate card from disagreeing.
func changedLineMeasure(measures qualitygate.Snapshot, metric string) (PercentageMetric, error) {
	value, ok := measures[metric]
	if !ok {
		return unavailablePercentage(ReasonChangedLineMetricsNotAvailable), nil
	}
	return availablePercentage(value, nil)
}

func ratingMetric(grade rating.Grade) (RatingMetric, error) {
	switch grade {
	case rating.GradeA:
		return availableRating(OverviewGradeA), nil
	case rating.GradeB:
		return availableRating(OverviewGradeB), nil
	case rating.GradeC:
		return availableRating(OverviewGradeC), nil
	case rating.GradeD:
		return availableRating(OverviewGradeD), nil
	case rating.GradeE:
		return availableRating(OverviewGradeE), nil
	case "", rating.Grade("?"):
		return unavailableRating(ReasonRatingNotAvailable), nil
	default:
		return RatingMetric{}, fmt.Errorf("unsupported grade %q", grade)
	}
}

// supportedRatingMetric reports grade as unavailable when a check it requires was meant to run and did
// not, because the grade would otherwise read as a pass the analysis cannot support.
func supportedRatingMetric(rep rating.Report, dim rating.Dimension, grade rating.Grade) (RatingMetric, error) {
	if rep.Undecided(dim, grade) {
		return unavailableRating(ReasonRatingNotAvailable), nil
	}
	return ratingMetric(grade)
}

// SupportedRatingGrade gives compact portfolio responses the same withheld grades as the Overview.
func SupportedRatingGrade(rep rating.Report, dim rating.Dimension, grade rating.Grade) rating.Grade {
	metric, err := supportedRatingMetric(rep, dim, grade)
	if err != nil || metric.Grade == nil {
		return rating.Grade("?")
	}
	return grade
}

func availableRating(grade OverviewGrade) RatingMetric {
	g := grade
	return RatingMetric{Availability: MetricAvailable, Grade: &g}
}

func unavailableRating(reason UnavailableReason) RatingMetric {
	r := reason
	return RatingMetric{Availability: MetricUnavailable, UnavailableReason: &r}
}

func availablePercentage(value float64, grade *rating.Grade) (PercentageMetric, error) {
	if !finitePercent(value) {
		return PercentageMetric{}, fmt.Errorf("invalid percentage %v", value)
	}
	v := value
	var overviewGrade *OverviewGrade
	if grade != nil {
		gm, err := ratingMetric(*grade)
		if err == nil && gm.Grade != nil {
			overviewGrade = gm.Grade
		}
	}
	return PercentageMetric{Availability: MetricAvailable, Value: &v, Grade: overviewGrade}, nil
}

func unavailablePercentage(reason UnavailableReason) PercentageMetric {
	r := reason
	return PercentageMetric{Availability: MetricUnavailable, UnavailableReason: &r}
}

func notSuppliedPercentage(reason UnavailableReason) PercentageMetric {
	r := reason
	return PercentageMetric{Availability: MetricNotSupplied, UnavailableReason: &r}
}

func notApplicablePercentage(reason UnavailableReason) PercentageMetric {
	r := reason
	return PercentageMetric{Availability: MetricNotApplicable, UnavailableReason: &r}
}

func availableCount(value int) (CountMetric, error) {
	if value < 0 {
		return CountMetric{}, fmt.Errorf("count must be non-negative")
	}
	v := value
	return CountMetric{Availability: MetricAvailable, Value: &v}, nil
}

func unavailableCount(reason UnavailableReason) CountMetric {
	r := reason
	return CountMetric{Availability: MetricUnavailable, UnavailableReason: &r}
}

func coverageMetric(report *measure.CoverageReport) (PercentageMetric, error) {
	if report == nil {
		return notSuppliedPercentage(ReasonCoverageNotSupplied), nil
	}
	if report.TotalLines < 0 || report.CoveredLines < 0 || report.CoveredLines > report.TotalLines {
		return PercentageMetric{}, fmt.Errorf("invalid coverage counts")
	}
	if report.TotalLines == 0 {
		return notApplicablePercentage(ReasonNoExecutableLines), nil
	}
	value := report.Percent()
	if !finitePercent(value) {
		return PercentageMetric{}, fmt.Errorf("invalid coverage percentage %v", value)
	}
	return availablePercentage(value, nil)
}

// duplicationMetric shows overall duplication the way the gate and Measures do: an analysis without a
// duplication report is unavailable, and a report with no eligible code lines is a measured 0.
func duplicationMetric(analysis projectanalysis.Analysis) (PercentageMetric, error) {
	report := analysis.Duplication
	if report.TotalLines < 0 || report.DuplicatedLines < 0 || report.DuplicatedLines > report.TotalLines {
		return PercentageMetric{}, fmt.Errorf("invalid duplication counts")
	}
	value, measured := analysis.OverallDuplication()
	if !measured {
		return unavailablePercentage(ReasonDuplicationNotAvailable), nil
	}
	if !finitePercent(value) {
		return PercentageMetric{}, fmt.Errorf("invalid duplication density %v", value)
	}
	return availablePercentage(value, nil)
}

func finitePercent(value float64) bool {
	return !math.IsNaN(value) && !math.IsInf(value, 0) && value >= 0 && value <= 100
}

// OverviewGateStatusFor is shared by the Overview and compact portfolio decisions.
func OverviewGateStatusFor(gate qualitygate.Result) OverviewGateStatus {
	status := OverviewGateFailed
	if gate.Incomplete {
		status = OverviewGateIncomplete
	} else if gate.Passed {
		status = OverviewGatePassed
	}
	return status
}

func overviewGate(gate qualitygate.Result, info projectanalysis.GateInfo) (OverviewGate, error) {
	status := OverviewGateStatusFor(gate)
	source, err := overviewGateSource(info.Source)
	if err != nil {
		return OverviewGate{}, err
	}
	out := OverviewGate{
		Status:           status,
		Key:              nonEmptyString(info.Key),
		Name:             nonEmptyString(info.Name),
		Source:           source,
		FailedConditions: []OverviewGateCondition{},
	}
	allPassed := true
	for _, result := range gate.Results {
		metric := strings.TrimSpace(result.Condition.Metric)
		if metric == "" {
			return OverviewGate{}, fmt.Errorf("gate condition metric is required")
		}
		if !qualitygate.ValidMetric(metric) {
			return OverviewGate{}, fmt.Errorf("unsupported gate condition metric")
		}
		operator, err := overviewGateOperator(result.Condition.Op)
		if err != nil {
			return OverviewGate{}, err
		}
		if !finiteNumber(result.Condition.Threshold) || !finiteNumber(result.Actual) {
			return OverviewGate{}, fmt.Errorf("invalid gate condition evidence")
		}
		if !result.Passed {
			allPassed = false
			out.FailedConditions = append(out.FailedConditions, OverviewGateCondition{
				Metric: metric, Operator: operator,
				Threshold: result.Condition.Threshold, Actual: result.Actual, Unmeasured: result.Unmeasured,
			})
		}
	}
	if gate.Passed != (allPassed && !gate.Incomplete) {
		return OverviewGate{}, fmt.Errorf("inconsistent gate result")
	}
	if gate.Passed && len(out.FailedConditions) != 0 {
		return OverviewGate{}, fmt.Errorf("passed gate has failed conditions")
	}
	if !gate.Passed && !gate.Incomplete && len(out.FailedConditions) == 0 {
		return OverviewGate{}, fmt.Errorf("failed gate has no failed conditions")
	}
	return out, nil
}

func nonEmptyString(value string) *string {
	value = strings.TrimSpace(value)
	if value == "" {
		return nil
	}
	return &value
}

func overviewGateOperator(op qualitygate.Op) (OverviewGateOperator, error) {
	switch op {
	case qualitygate.OpLE:
		return OverviewGateOperatorLE, nil
	case qualitygate.OpGE:
		return OverviewGateOperatorGE, nil
	case qualitygate.OpEQ:
		return OverviewGateOperatorEQ, nil
	case qualitygate.OpLT:
		return OverviewGateOperatorLT, nil
	case qualitygate.OpGT:
		return OverviewGateOperatorGT, nil
	default:
		return "", fmt.Errorf("unsupported gate operator")
	}
}

func overviewGateSource(source string) (*OverviewGateSource, error) {
	source = strings.TrimSpace(source)
	if source == "" {
		return nil, nil
	}
	var out OverviewGateSource
	switch source {
	case string(OverviewGateSourceDefault):
		out = OverviewGateSourceDefault
	case string(OverviewGateSourceRepository):
		out = OverviewGateSourceRepository
	case string(OverviewGateSourceManaged):
		out = OverviewGateSourceManaged
	default:
		return nil, fmt.Errorf("unsupported gate source")
	}
	return &out, nil
}

func finiteNumber(value float64) bool {
	return !math.IsNaN(value) && !math.IsInf(value, 0)
}
