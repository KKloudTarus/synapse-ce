// Package projectanalysis models immutable, tenant-scoped Project analysis snapshots.
package projectanalysis

import (
	"encoding/json"
	"fmt"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/finding"
	"github.com/KKloudTarus/synapse-ce/internal/domain/hotspot"
	"github.com/KKloudTarus/synapse-ce/internal/domain/measure"
	"github.com/KKloudTarus/synapse-ce/internal/domain/qualitygate"
	"github.com/KKloudTarus/synapse-ce/internal/domain/rating"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
)

// Issue is the compact, stable identity retained to derive the next New Code period.
type Issue struct {
	Key      string          `json:"key"`
	Kind     finding.Kind    `json:"kind"`
	Severity shared.Severity `json:"severity"`
	Status   finding.Status  `json:"status"`
}

// Counts groups issues along the dimensions exposed by Activity.
type Counts struct {
	Total      int            `json:"total"`
	ByKind     map[string]int `json:"by_kind"`
	BySeverity map[string]int `json:"by_severity"`
	ByStatus   map[string]int `json:"by_status"`
}

// Delta is a signed comparison with the immediately previous successful analysis.
type Delta struct {
	Issues     Counts             `json:"issues"`
	Measures   map[string]float64 `json:"measures"`
	Ratings    map[string]int     `json:"ratings"`
	Complexity *ComplexityDelta   `json:"complexity,omitempty"`
}

// ComplexityDeltaSchemaVersion is the wire schema version for complexity trends.
const ComplexityDeltaSchemaVersion = 1

// ComplexityNodeDelta is a signed, path-scoped complexity change. A nil value is represented by
// AvailabilityUnavailable and a reason; zero is a measured delta and must remain distinguishable.
type ComplexityNodeDelta struct {
	Kind         measure.NodeKind     `json:"kind"`
	Cyclomatic   int                  `json:"cyclomatic"`
	Cognitive    int                  `json:"cognitive"`
	Availability measure.Availability `json:"availability"`
	Reason       string               `json:"reason,omitempty"`
}

// ComplexityDelta is immutable trend evidence tied to the exact baseline analysis used at record time.
type ComplexityDelta struct {
	Version            int                            `json:"version"`
	BaselineAnalysisID string                         `json:"baseline_analysis_id,omitempty"`
	BaselineCreatedAt  time.Time                      `json:"baseline_created_at,omitempty"`
	BaselineSourceRef  string                         `json:"baseline_source_ref,omitempty"`
	Reason             string                         `json:"reason,omitempty"`
	Nodes              map[string]ComplexityNodeDelta `json:"nodes,omitempty"`
}

// NewCode retains the derived period state used by the default gate.
type NewCode struct {
	PreviousID string        `json:"previous_id,omitempty"`
	Counts     Counts        `json:"counts"`
	Rating     NewCodeRating `json:"rating"`
	// AddedChecks completed in this analysis but not in its baseline, so existing problems they find count as
	// new. DroppedChecks completed only in the baseline, so their issues are absent without being fixed.
	AddedChecks   []string `json:"added_checks,omitempty"`
	DroppedChecks []string `json:"dropped_checks,omitempty"`
}

// CheckChangeNote says how the compared analyses differ in checks, or "" when they do not.
func (n NewCode) CheckChangeNote() string {
	var parts []string
	if len(n.AddedChecks) > 0 {
		parts = append(parts, "not in the baseline: "+strings.Join(n.AddedChecks, ", ")+" (existing problems they find count as new)")
	}
	if len(n.DroppedChecks) > 0 {
		parts = append(parts, "only in the baseline: "+strings.Join(n.DroppedChecks, ", ")+" (their issues are missing, not fixed)")
	}
	if len(parts) == 0 {
		return ""
	}
	return "this analysis and its baseline did not complete the same checks; " + strings.Join(parts, "; ")
}

// NewCodeRating omits maintainability until Project scans retain changed-line LOC.
type NewCodeRating struct {
	Security        rating.Grade  `json:"security"`
	Reliability     rating.Grade  `json:"reliability"`
	Maintainability *rating.Grade `json:"maintainability"`
}

// GateInfo records which policy produced the immutable evaluated result.
type GateInfo struct {
	Key    string `json:"key,omitempty"`
	Name   string `json:"name"`
	Source string `json:"source"`
}

// Analysis is an append-only Project analysis snapshot. InternalIssues never crosses
// the HTTP boundary; it is only persisted to compute the next snapshot's identity set.
type Analysis struct {
	ID         string    `json:"id"`
	TenantID   string    `json:"tenant_id"`
	ProjectID  string    `json:"project_id"`
	ProjectKey string    `json:"project_key"`
	CreatedAt  time.Time `json:"created_at"`
	// Origin says whether the server produced this analysis or a pipeline pushed it. Absent on rows
	// written before the field existed, which the reader treats as OriginServer: every analysis
	// before the import route was a server analysis.
	Origin Origin `json:"origin,omitempty"`
	// CI is the pipeline's own account of the run, present only for OriginCI.
	CI             *CIContext         `json:"ci,omitempty"`
	SourceRef      string             `json:"source_ref,omitempty"`
	SourceCommit   string             `json:"source_commit,omitempty"`
	SourceRevision SourceRevision     `json:"source_revision,omitempty"`
	Capabilities   SourceCapabilities `json:"capabilities,omitempty"`
	SourceManifest SourceManifest     `json:"source_manifest,omitempty"`
	// SourceBackend is the storage that holds SourceManifest's bytes. It is storage metadata, separate
	// from the analysis's server or CI provenance, and empty for analyses that predate it (local).
	SourceBackend      string                            `json:"source_backend,omitempty"`
	Comparison         Comparison                        `json:"comparison,omitempty"`
	LiteralDiffPaths   bool                              `json:"literal_diff_paths,omitempty"`
	FileChanges        []FileChange                      `json:"file_changes,omitempty"`
	Annotations        []Annotation                      `json:"annotations,omitempty"`
	Measures           qualitygate.Snapshot              `json:"measures"`
	Gate               qualitygate.Result                `json:"gate"`
	GateInfo           GateInfo                          `json:"gate_info"`
	Issues             Counts                            `json:"issues"`
	InternalIssues     []Issue                           `json:"internal_issues"`
	NewCode            NewCode                           `json:"new_code"`
	Delta              *Delta                            `json:"delta"`
	Coverage           *measure.CoverageReport           `json:"coverage"`
	Duplication        measure.DuplicationReport         `json:"duplication"`
	Coupling           *measure.CouplingReport           `json:"coupling,omitempty"`
	BehavioralHotspots *measure.BehavioralHotspotsReport `json:"behavioral_hotspots,omitempty"`
	Rating             rating.Report                     `json:"rating"`
	Hotspots           hotspot.Summary                   `json:"hotspots"`
	NewHotspots        hotspot.Summary                   `json:"new_hotspots"`
	Snapshot           measure.Snapshot                  `json:"snapshot"`
	// ChecksRecorded is false on analyses stored before Rating.Gaps existed, where no gaps means unknown.
	ChecksRecorded bool `json:"checks_recorded,omitempty"`
}

// UnmarshalJSON handles legacy decoding where Snapshot might be empty or missing.
func (a *Analysis) UnmarshalJSON(data []byte) error {
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	_, hasSnapshot := raw["snapshot"]

	type Alias Analysis
	aux := &struct {
		*Alias
	}{
		Alias: (*Alias)(a),
	}
	if err := json.Unmarshal(data, &aux); err != nil {
		return err
	}
	if !hasSnapshot {
		a.Snapshot = measure.Snapshot{
			Nodes: []measure.Node{
				{
					Path: "",
					Kind: measure.NodeProject,
					Counters: measure.Counters{
						IssuesByType:     make(map[string]int),
						IssuesBySeverity: make(map[string]int),
					},
					FunctionsKnown:       false,
					ComplexityAvailable:  false,
					CoverageAvailable:    false,
					DuplicationAvailable: false,
					TechDebtAvailable:    false,
					IssueTypeAvailable:   false,
					AttributionAvailable: false,
				},
			},
			NewCodeCoverage: measure.DecimalMetric{Availability: measure.AvailabilityUnavailable, Reason: "legacy_analysis"},
		}
	}
	return nil
}

// OverallDuplication reports the analysis's overall duplicated-lines density and whether it was measured.
// The persisted Duplication report cannot tell a missing report from one with no eligible code lines (both
// store as the zero report), so presence comes from the gate snapshot, which records duplication_density
// only when a report was supplied. Older analyses recorded a 0 there without a report too, so the measures
// snapshot, which always kept the difference, has the last word. Every surface that shows overall
// duplication (Overview, analysis detail, Activity, pull request comment) reads this one answer.
func (a Analysis) OverallDuplication() (density float64, measured bool) {
	if a.Duplication.TotalLines > 0 {
		return a.Duplication.Density(), true
	}
	for _, node := range a.Snapshot.Nodes {
		if node.Kind == measure.NodeProject && !node.DuplicationAvailable {
			return 0, false
		}
	}
	value, ok := a.Measures[qualitygate.MetricDuplicationPct]
	return value, ok
}

// Branch is the normalized branch/tag this analysis was produced on. It falls back to the CI-reported
// branch, and is empty for a legacy analysis that recorded neither.
func (a Analysis) Branch() string {
	if a.SourceRef != "" {
		return a.SourceRef
	}
	if a.CI != nil {
		return a.CI.Branch
	}
	return ""
}

// ChangedLinesOnly reports whether a pipeline kept only the findings on the lines a change touched. Such an
// analysis stays in the history, but it is never a baseline and never stands for the Project's state.
func (a Analysis) ChangedLinesOnly() bool {
	return a.Rating.ChangedLinesOnly()
}

// Input supplies one completed scan's project-facing facts. Findings must be the
// merged root and code-quality findings, not two independently counted lists.
type Input struct {
	ID                       string
	TenantID                 shared.ID
	ProjectID                shared.ID
	ProjectKey               string
	CreatedAt                time.Time
	Origin                   Origin
	CI                       *CIContext
	SourceRef                string
	SourceCommit             string
	SourceRevision           SourceRevision
	Capabilities             SourceCapabilities
	SourceManifest           SourceManifest
	SourceBackend            string
	Comparison               Comparison
	FileChanges              []FileChange
	Annotations              []Annotation
	Findings                 []finding.Finding
	Gate                     qualitygate.Gate
	GateSource               string
	GateExempt               map[string]bool
	LinesOfCode              int
	Coverage                 *measure.CoverageReport
	Duplication              *measure.DuplicationReport // nil when no duplication walk ran, like Coverage
	Coupling                 *measure.CouplingReport
	BehavioralHotspots       *measure.BehavioralHotspotsReport
	AnalysisTruncated        bool
	Previous                 *Analysis
	ComplexityBaseline       *Analysis
	ComplexityBaselineReason string
	Hotspots                 hotspot.Summary
	NewHotspots              hotspot.Summary
	Snapshot                 measure.Snapshot
	// RatingGaps lists the grades whose required checks did not run, as the code-quality report or a CI
	// import recorded them. Nil when the source recorded no check outcomes.
	RatingGaps []rating.Gap
}

// Build returns one immutable snapshot and evaluates the built-in gate at creation.
func Build(in Input) (Analysis, error) {
	switch in.SourceBackend {
	case "", SourceBackendLocal, SourceBackendObject:
	default:
		return Analysis{}, fmt.Errorf("unknown source backend %q", in.SourceBackend)
	}
	if in.Coupling != nil {
		if err := in.Coupling.Validate(); err != nil {
			return Analysis{}, fmt.Errorf("invalid coupling report: %w", err)
		}
	}
	if in.BehavioralHotspots != nil {
		if err := in.BehavioralHotspots.Validate(); err != nil {
			return Analysis{}, fmt.Errorf("invalid behavioral hotspots report: %w", err)
		}
	}
	pairs, err := compactIssues(finding.Publishable(in.Findings))
	if err != nil {
		return Analysis{}, err
	}
	issues := make([]Issue, len(pairs))
	normalized := make([]finding.Finding, len(pairs))
	currentByKey := make(map[string]finding.Finding, len(pairs))
	for i, pair := range pairs {
		issues[i], normalized[i], currentByKey[pair.issue.Key] = pair.issue, pair.finding, pair.finding
	}
	counts := countIssues(issues)

	previous := map[string]Issue{}
	previousID := ""
	if in.Previous != nil {
		previousID = in.Previous.ID
		for _, issue := range in.Previous.InternalIssues {
			previous[issue.Key] = issue
		}
	}
	newIssues := make([]Issue, 0, len(issues))
	newFindings := make([]finding.Finding, 0, len(issues))
	gateFindings := make([]finding.Finding, 0, len(normalized))
	gateNewFindings := make([]finding.Finding, 0, len(normalized))
	introduced := Introduced(in.Previous, in.CI, in.FileChanges)
	for _, issue := range issues {
		current := currentByKey[issue.Key]
		isNew := materiallyNew(issue, previous[issue.Key], previous[issue.Key].Key == "") && introduced(current.SourceLocation, current.DedupKey)
		if isNew {
			newIssues = append(newIssues, issue)
			newFindings = append(newFindings, current)
		}
		if in.GateExempt[issue.Key] {
			continue
		}
		gateFindings = append(gateFindings, current)
		if isNew {
			gateNewFindings = append(gateNewFindings, current)
		}
	}
	newCounts := countIssues(newIssues)
	gateIssues := compactIssuesOnly(gateFindings)
	gateNewIssues := compactIssuesOnly(gateNewFindings)
	overallRating := rating.Compute(normalized, in.LinesOfCode)
	overallRating.Gaps = cloneRatingGaps(in.RatingGaps)
	newRating := rating.Compute(newFindings, 0)
	gateOverallRating := rating.Compute(gateFindings, in.LinesOfCode)
	measures := buildMeasures(countIssues(gateIssues), countIssues(gateNewIssues), gateOverallRating, in.Duplication, in.Coverage, in.Coupling, in.Hotspots, in.NewHotspots, ChangedLineSet(in.FileChanges))
	gateDef := in.Gate
	gateSource := in.GateSource
	if len(gateDef.Conditions) == 0 {
		gateDef = qualitygate.Default()
		gateSource = "default"
	}
	gateName := gateDef.Name
	if gateName == "" {
		if gateSource == "repository" {
			gateName = "Repository gate"
		} else {
			gateName = "Quality gate"
		}
	}
	gate := qualitygate.Evaluate(gateDef, measures)
	// Findings are missing, so the counts and grades are a lower bound. That withholds a pass, but it cannot
	// undo a failure the findings already prove.
	staticAnalysisStopped := slices.ContainsFunc(overallRating.MissingChecks(), func(o rating.CheckOutcome) bool { return o.Check == rating.CheckStaticAnalysis })
	lowerBound := in.AnalysisTruncated || staticAnalysisStopped || gatesUnsupportedRating(gateDef, overallRating)
	gate.Incomplete = lowerBound && !gate.ProvenFailure(in.AnalysisTruncated)
	gate.Passed = gate.Passed && !lowerBound

	origin := in.Origin
	if !origin.Valid() {
		origin = OriginServer
	}
	newCode := NewCode{PreviousID: previousID, Counts: newCounts, Rating: NewCodeRating{Security: newRating.Security, Reliability: newRating.Reliability}}
	if in.Previous != nil {
		now, before := incompleteChecks(overallRating), baselineIncompleteChecks(in.Previous)
		newCode.AddedChecks, newCode.DroppedChecks = without(before, now), without(now, before)
	}
	analysis := Analysis{
		ID: in.ID, TenantID: in.TenantID.String(), ProjectID: in.ProjectID.String(),
		ProjectKey: in.ProjectKey, CreatedAt: in.CreatedAt, Origin: origin, CI: in.CI, SourceRef: in.SourceRef,
		SourceCommit: in.SourceCommit, SourceRevision: in.SourceRevision,
		Capabilities: in.Capabilities, SourceManifest: in.SourceManifest, SourceBackend: in.SourceBackend, Comparison: in.Comparison, FileChanges: in.FileChanges, Annotations: in.Annotations,
		Measures: measures, Gate: gate,
		GateInfo: GateInfo{Key: gateDef.Key, Name: gateName, Source: gateSource}, Issues: counts,
		InternalIssues: issues, NewCode: newCode,
		Delta: buildDelta(counts, measures, overallRating, in.Previous, in.Snapshot, in.ComplexityBaseline, in.ComplexityBaselineReason), Coverage: in.Coverage,
		Duplication: derefDuplication(in.Duplication), Coupling: in.Coupling, BehavioralHotspots: in.BehavioralHotspots, Rating: overallRating,
		Hotspots: in.Hotspots, NewHotspots: in.NewHotspots,
		Snapshot: in.Snapshot, ChecksRecorded: true,
	}
	if analysis.ChangedLinesOnly() {
		// Subtracting the whole Project from a change would read as issues fixed.
		analysis.Delta = nil
	}
	return analysis, nil
}

type issueFinding struct {
	issue   Issue
	finding finding.Finding
}

func compactIssues(in []finding.Finding) ([]issueFinding, error) {
	seen := make(map[string]struct{}, len(in))
	pairs := make([]issueFinding, 0, len(in))
	for _, item := range in {
		key := finding.Identity(item)
		if key == "" {
			return nil, fmt.Errorf("finding lacks a stable identity")
		}
		if _, found := seen[key]; found {
			continue
		}
		seen[key] = struct{}{}
		item.Kind = normalizeKind(item.Kind)
		item.Severity = normalizeSeverity(item.Severity)
		item.Status = normalizeStatus(item.Status)
		pairs = append(pairs, issueFinding{issue: Issue{Key: key, Kind: item.Kind, Severity: item.Severity, Status: item.Status}, finding: item})
	}
	sort.Slice(pairs, func(i, j int) bool { return pairs[i].issue.Key < pairs[j].issue.Key })
	return pairs, nil
}

func compactIssuesOnly(in []finding.Finding) []Issue {
	pairs, err := compactIssues(in)
	if err != nil {
		return nil
	}
	issues := make([]Issue, len(pairs))
	for i, pair := range pairs {
		issues[i] = pair.issue
	}
	return issues
}

// NewIssueKeys returns the keys of the issues that are new in this analysis compared with previous,
// by the same rule that produced the stored new-code counts. A nil previous makes every issue new.
func (a Analysis) NewIssueKeys(previous *Analysis) map[string]bool {
	before := map[string]Issue{}
	if previous != nil {
		for _, item := range previous.InternalIssues {
			before[item.Key] = item
		}
	}
	out := map[string]bool{}
	for _, item := range a.InternalIssues {
		old, found := before[item.Key]
		if materiallyNew(item, old, !found) {
			out[item.Key] = true
		}
	}
	return out
}

func materiallyNew(current, previous Issue, missingPrevious bool) bool {
	if missingPrevious {
		return true
	}
	if current.Kind != previous.Kind || shared.SeverityRank(current.Severity) > shared.SeverityRank(previous.Severity) {
		return true
	}
	return (previous.Status == finding.StatusFalsePos || previous.Status == finding.StatusRemediated) &&
		current.Status != finding.StatusFalsePos && current.Status != finding.StatusRemediated
}

func normalizeKind(kind finding.Kind) finding.Kind {
	if kind == "" {
		return finding.KindSCA
	}
	return kind
}

func normalizeSeverity(severity shared.Severity) shared.Severity {
	if severity.Valid() {
		return severity
	}
	return shared.SeverityUnknown
}

func normalizeStatus(status finding.Status) finding.Status {
	if status.Valid() {
		return status
	}
	return finding.Status("unknown")
}

func countIssues(issues []Issue) Counts {
	counts := Counts{ByKind: map[string]int{}, BySeverity: map[string]int{}, ByStatus: map[string]int{}}
	for _, issue := range issues {
		counts.Total++
		counts.ByKind[string(issue.Kind)]++
		counts.BySeverity[string(issue.Severity)]++
		counts.ByStatus[string(issue.Status)]++
	}
	return counts
}

// maxChangedLines bounds how many changed lines the new-code measurements expand into a set. The file
// changes reach this code from the CI import as JSON, so the ranges are caller-supplied; a diff larger
// than this is not measured (the set is nil, so both new-code metrics report no data) rather than
// allowed to size a map without limit.
const maxChangedLines = 1 << 20

// ChangedLineSet is the new-side changed lines of an analysis as file -> set of line numbers, the shape
// the new-code measurements consume. Only Added ranges count (Modified mirrors them; Removed lines no
// longer exist), a deleted or binary change contributes nothing, and paths are canonicalised so the set
// shares a key space with coverage and duplication data, which are canonicalised the same way.
//
// The ranges are untrusted input. An invalid range, or a diff over maxChangedLines, yields nil: the
// new-code metrics then fail closed as unmeasured, which is the right answer for a diff that cannot be
// trusted to describe itself.
func ChangedLineSet(changes []FileChange) map[string]map[int]bool {
	out := map[string]map[int]bool{}
	total := 0
	for _, c := range changes {
		if c.Binary || c.Status == FileStatusDeleted || len(c.Added) == 0 {
			continue
		}
		path, err := measure.CanonicalPath(c.NewPath)
		if err != nil || path == "" {
			continue
		}
		for _, r := range c.Added {
			if !r.Valid() {
				return nil
			}
			// Valid guarantees Start > 0 and End >= Start, so this cannot overflow.
			if total += r.End - r.Start + 1; total > maxChangedLines {
				return nil
			}
			lines := out[path]
			if lines == nil {
				lines = map[int]bool{}
				out[path] = lines
			}
			// Stop on End before incrementing: a loop of the form `ln <= End` never terminates when End
			// is the maximum int, and End is caller-supplied.
			for ln := r.Start; ; ln++ {
				lines[ln] = true
				if ln == r.End {
					break
				}
			}
		}
	}
	return out
}

// Introduced returns a function that reports whether the change under analysis can have added a finding that
// previous lacks. Only a pull request whose target branch has no analysis yet answers no: with nothing to
// compare with, a finding on a line the pull request did not touch belongs to the backlog. A finding without a
// line, such as a vulnerable dependency, still counts, and so does every finding when the changed lines are
// not known.
func Introduced(previous *Analysis, ci *CIContext, changes []FileChange) func(location *finding.SourceLocation, key string) bool {
	var changed map[string]map[int]bool
	if previous == nil && ci.PullRequestTarget() != "" {
		changed = ChangedLineSet(changes)
	}
	if len(changed) == 0 {
		return func(*finding.SourceLocation, string) bool { return true }
	}
	return func(location *finding.SourceLocation, key string) bool {
		if location != nil && location.Validate() == nil {
			return changed[location.File][location.StartLine]
		}
		file, line, ok := qualitygate.FileLineOf(key)
		return !ok || changed[file][line]
	}
}

// derefDuplication keeps the persisted Analysis shape: a missing walk is stored as the zero report, as it
// always was; only the measurement path distinguishes the two.
func derefDuplication(d *measure.DuplicationReport) measure.DuplicationReport {
	if d == nil {
		return measure.DuplicationReport{}
	}
	return *d
}

// buildMeasures is the gate snapshot. A metric present in the snapshot was measured; one that could not
// be measured is left absent, never written as 0. Coverage has always followed that rule, and overall
// duplication and the two new-code measurements follow it too, so a gate condition on them fails closed with "no data" rather
// than passing on a value nobody computed.
func buildMeasures(all, new Counts, overallRating rating.Report, duplication *measure.DuplicationReport, coverage *measure.CoverageReport, coupling *measure.CouplingReport, hotspots, newHotspots hotspot.Summary, changed map[string]map[int]bool) qualitygate.Snapshot {
	metrics := qualitygate.Snapshot{
		qualitygate.MetricNewIssues:       float64(new.Total),
		qualitygate.MetricNewCritical:     float64(new.BySeverity[string(shared.SeverityCritical)]),
		qualitygate.MetricNewHigh:         float64(new.BySeverity[string(shared.SeverityHigh)]),
		qualitygate.MetricNewMedium:       float64(new.BySeverity[string(shared.SeverityMedium)]),
		qualitygate.MetricTotalCritical:   float64(all.BySeverity[string(shared.SeverityCritical)]),
		qualitygate.MetricSecurityRating:  float64(gradeNumber(overallRating.Security)),
		qualitygate.MetricReliability:     float64(gradeNumber(overallRating.Reliability)),
		qualitygate.MetricMaintainability: float64(gradeNumber(overallRating.Maintainability)),
	}
	if coverage != nil {
		metrics[qualitygate.MetricCoveragePct] = coverage.Percent()
		if pct, ok := coverage.Lines.NewCodePercent(changed); ok {
			metrics[qualitygate.MetricNewCoverage] = pct
		}
	}
	// Overall duplication follows coverage: an analysis that supplied no duplication report has no
	// density, so the key stays absent and a condition on it fails closed as unmeasured. A supplied
	// report with no eligible code lines is a measured 0, the same value the measures snapshot shows.
	if duplication != nil {
		metrics[qualitygate.MetricDuplicationPct] = duplication.Density()
	}
	if pct, ok := measure.NewCodeDuplicationPercent(duplication, changed); ok {
		metrics[qualitygate.MetricNewDuplication] = pct
	}
	if coupling != nil {
		if value, ok := coupling.MaxEfferent(); ok {
			metrics[qualitygate.MetricMaxEfferentCoupling] = float64(value)
		}
		if value, ok := coupling.MaxInstability(); ok {
			metrics[qualitygate.MetricMaxInstability] = value
		}
	}
	metrics[qualitygate.MetricSecurityHotspotsReviewed] = hotspots.ReviewedPct
	metrics[qualitygate.MetricNewSecurityHotspotsReviewed] = newHotspots.ReviewedPct
	metrics[qualitygate.MetricNewSecret] = float64(new.ByKind[string(finding.KindSecret)])
	for _, kind := range []finding.Kind{finding.KindSCA, finding.KindSAST, finding.KindSecret, finding.KindMisconfig, finding.KindExploitation, finding.KindDAST} {
		metrics[qualitygate.MetricNewVulnerability] += float64(new.ByKind[string(kind)])
	}
	return metrics
}

func gradeNumber(grade rating.Grade) int {
	switch grade {
	case rating.GradeA:
		return 1
	case rating.GradeB:
		return 2
	case rating.GradeC:
		return 3
	case rating.GradeD:
		return 4
	case rating.GradeE:
		return 5
	default:
		return 5
	}
}

func buildDelta(current Counts, measures qualitygate.Snapshot, currentRating rating.Report, previous *Analysis, snapshot measure.Snapshot, complexityBaseline *Analysis, complexityReason string) *Delta {
	if previous == nil {
		return nil
	}
	delta := &Delta{Measures: map[string]float64{}, Ratings: map[string]int{
		"security": gradeNumber(currentRating.Security), "reliability": gradeNumber(currentRating.Reliability), "maintainability": gradeNumber(currentRating.Maintainability),
	}}
	delta.Issues = subtractCounts(current, previous.Issues)
	for metric, value := range measures {
		delta.Measures[metric] = value - previous.Measures[metric]
	}
	delta.Ratings["security"] -= gradeNumber(previous.Rating.Security)
	delta.Ratings["reliability"] -= gradeNumber(previous.Rating.Reliability)
	delta.Ratings["maintainability"] -= gradeNumber(previous.Rating.Maintainability)
	if complexityBaseline != nil || complexityReason != "" {
		delta.Complexity = buildComplexityDelta(snapshot, complexityBaseline, complexityReason)
	}
	return delta
}

func buildComplexityDelta(current measure.Snapshot, baseline *Analysis, reason string) *ComplexityDelta {
	delta := &ComplexityDelta{Version: ComplexityDeltaSchemaVersion, Reason: reason, Nodes: map[string]ComplexityNodeDelta{}}
	if baseline != nil {
		delta.BaselineAnalysisID = baseline.ID
		delta.BaselineCreatedAt = baseline.CreatedAt
		delta.BaselineSourceRef = baseline.SourceRef
	}
	baseNodes := make(map[string]measure.Node)
	if baseline != nil {
		for _, node := range baseline.Snapshot.Nodes {
			baseNodes[node.Path] = node
		}
	}
	for _, node := range current.Nodes {
		metric := ComplexityNodeDelta{Kind: node.Kind, Availability: measure.AvailabilityUnavailable}
		if reason != "" {
			metric.Reason = reason
			delta.Nodes[node.Path] = metric
			continue
		}
		previous, ok := baseNodes[node.Path]
		if !ok {
			metric.Reason = "path_not_in_baseline"
		} else if previous.Kind != node.Kind {
			metric.Reason = "path_kind_changed"
		} else if node.ComplexityCoverage.Version != previous.ComplexityCoverage.Version {
			metric.Reason = "incompatible_complexity_version"
		} else if !node.ComplexityAvailable {
			metric.Reason = "current_complexity_unavailable"
			if node.ComplexityCoverage.Reason != "" {
				metric.Reason = node.ComplexityCoverage.Reason
			}
		} else if !previous.ComplexityAvailable {
			metric.Reason = "baseline_complexity_unavailable"
			if previous.ComplexityCoverage.Reason != "" {
				metric.Reason = previous.ComplexityCoverage.Reason
			}
		} else {
			metric.Availability = measure.AvailabilityAvailable
			metric.Cyclomatic = node.Counters.Cyclomatic - previous.Counters.Cyclomatic
			metric.Cognitive = node.Counters.Cognitive - previous.Counters.Cognitive
		}
		delta.Nodes[node.Path] = metric
	}
	return delta
}

func subtractCounts(current, previous Counts) Counts {
	out := Counts{Total: current.Total - previous.Total, ByKind: map[string]int{}, BySeverity: map[string]int{}, ByStatus: map[string]int{}}
	for key, value := range current.ByKind {
		out.ByKind[key] = value - previous.ByKind[key]
	}
	for key, value := range previous.ByKind {
		if _, ok := out.ByKind[key]; !ok {
			out.ByKind[key] = -value
		}
	}
	for key, value := range current.BySeverity {
		out.BySeverity[key] = value - previous.BySeverity[key]
	}
	for key, value := range previous.BySeverity {
		if _, ok := out.BySeverity[key]; !ok {
			out.BySeverity[key] = -value
		}
	}
	for key, value := range current.ByStatus {
		out.ByStatus[key] = value - previous.ByStatus[key]
	}
	for key, value := range previous.ByStatus {
		if _, ok := out.ByStatus[key]; !ok {
			out.ByStatus[key] = -value
		}
	}
	return out
}

// SourceBackendOrLocal is the backend a reader must use for this analysis's source.
func (a Analysis) SourceBackendOrLocal() string {
	if a.SourceBackend == "" {
		return SourceBackendLocal
	}
	return a.SourceBackend
}

// incompleteChecks names the checks behind the grades that did not complete, whatever the reason.
func incompleteChecks(rep rating.Report) []string {
	var out []string
	for _, g := range rep.Gaps {
		for _, o := range g.Missing {
			out = append(out, o.Check)
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// baselineIncompleteChecks is incompleteChecks for a stored baseline. A CLI that pushed before checks were
// recorded never ran the structural and bug checks.
func baselineIncompleteChecks(previous *Analysis) []string {
	if !previous.ChecksRecorded && previous.Origin == OriginCI && len(previous.Rating.Gaps) == 0 {
		return []string{"bugs", "structural"}
	}
	return incompleteChecks(previous.Rating)
}

// without returns the entries of a that b lacks.
func without(a, b []string) []string {
	var out []string
	for _, v := range a {
		if !slices.Contains(b, v) {
			out = append(out, v)
		}
	}
	return out
}

// gateMetricDimensions maps the gate metrics that read one dimension's findings to that dimension. They need
// the checks its grade needs.
var gateMetricDimensions = map[string]rating.Dimension{
	qualitygate.MetricSecurityRating:              rating.Security,
	qualitygate.MetricNewVulnerability:            rating.Security,
	qualitygate.MetricSecurityHotspotsReviewed:    rating.Security,
	qualitygate.MetricNewSecurityHotspotsReviewed: rating.Security,
	qualitygate.MetricReliability:                 rating.Reliability,
	qualitygate.MetricMaintainability:             rating.Maintainability,
}

// severityCountMetrics count findings of every kind, so a missing bug or structural check lowers them.
var severityCountMetrics = map[string]bool{
	qualitygate.MetricNewCritical: true, qualitygate.MetricNewHigh: true, qualitygate.MetricNewMedium: true,
	qualitygate.MetricNewIssues: true, qualitygate.MetricTotalCritical: true,
}

// gatesUnsupportedRating reports whether the gate holds a condition on a grade, a finding count or a hotspot
// review whose check was unavailable or failed. Such a value is a lower bound, so the gate cannot pass on it. A check that
// was not requested leaves the grade qualified in the report but does not block the gate.
func gatesUnsupportedRating(gate qualitygate.Gate, rep rating.Report) bool {
	missing := rep.MissingChecks()
	lacks := func(checks ...string) bool {
		return slices.ContainsFunc(missing, func(o rating.CheckOutcome) bool { return slices.Contains(checks, o.Check) })
	}
	findingsMissing := lacks("bugs", "structural", rating.CheckSecretScan, rating.CheckMisconfigScan)
	for _, c := range gate.Conditions {
		if findingsMissing && severityCountMetrics[c.Metric] {
			return true
		}
		switch c.Metric {
		case qualitygate.MetricNewSecret:
			if lacks(rating.CheckSecretScan) {
				return true
			}
			continue
		case qualitygate.MetricSecurityHotspotsReviewed, qualitygate.MetricNewSecurityHotspotsReviewed:
			// The secret scanner never reports a hotspot, so only the other security checks count here.
			if slices.ContainsFunc(missing, func(o rating.CheckOutcome) bool {
				return o.Check != rating.CheckSecretScan && securityGapHas(rep, o)
			}) {
				return true
			}
			continue
		}
		if dim, ok := gateMetricDimensions[c.Metric]; ok && rep.Unsupported(dim) {
			return true
		}
	}
	return false
}

// securityGapHas reports whether the security grade lacks o.
func securityGapHas(rep rating.Report, o rating.CheckOutcome) bool {
	for _, g := range rep.Gaps {
		if g.Dimension == rating.Security && slices.Contains(g.Missing, o) {
			return true
		}
	}
	return false
}

func cloneRatingGaps(gaps []rating.Gap) []rating.Gap {
	if len(gaps) == 0 {
		return nil
	}
	out := make([]rating.Gap, len(gaps))
	for i, g := range gaps {
		out[i] = rating.Gap{Dimension: g.Dimension, Missing: append([]rating.CheckOutcome(nil), g.Missing...)}
	}
	return out
}
