// Package rating turns findings + size measures into deterministic project health grades (A-E) and a
// technical-debt estimate, the counterpart on the code-quality side to risk priority on the security
// side. LLM-free and reproducible: the same findings + LOC always yield the same report, so it is safe on
// the report path (golden rule 5). Grade bands follow the widely used maintainability/reliability/security
// rating conventions.
package rating

import (
	"slices"

	"github.com/KKloudTarus/synapse-ce/internal/domain/finding"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
)

// Grade is a letter health grade, A (best) to E (worst).
type Grade string

const (
	GradeA Grade = "A"
	GradeB Grade = "B"
	GradeC Grade = "C"
	GradeD Grade = "D"
	GradeE Grade = "E"
)

// Dimension is a rated axis.
type Dimension string

const (
	Security        Dimension = "security"
	Reliability     Dimension = "reliability"
	Maintainability Dimension = "maintainability"
)

// Report is the computed health of a codebase.
type Report struct {
	Security        Grade   `json:"security"`
	Reliability     Grade   `json:"reliability"`
	Maintainability Grade   `json:"maintainability"`
	TechDebtMinutes int     `json:"tech_debt_minutes"` // remediation effort of maintainability issues
	DebtRatioPct    float64 `json:"debt_ratio_pct"`    // tech debt / estimated development cost
	LinesOfCode     int     `json:"lines_of_code"`
	// Gaps lists the grades that rest on checks which did not run. Such a grade is a lower bound on the
	// real issue count, never an unqualified pass. Empty when every required check ran, and on reports
	// produced before check outcomes were recorded.
	Gaps []Gap `json:"gaps,omitempty"`
}

// CheckStatus says whether a check a grade depends on ran.
type CheckStatus string

const (
	CheckCompleted    CheckStatus = "completed"
	CheckUnavailable  CheckStatus = "unavailable"
	CheckFailed       CheckStatus = "failed"
	CheckNotRequested CheckStatus = "not_requested"
)

// Valid reports whether s is a known check status.
func (s CheckStatus) Valid() bool {
	switch s {
	case CheckCompleted, CheckUnavailable, CheckFailed, CheckNotRequested:
		return true
	}
	return false
}

// Checks outside requiredChecks. They run on every analysis, so a grade names them only when one stopped early.
const (
	CheckStaticAnalysis = "static_analysis" // the security rule engine
	CheckCodeQuality    = "code_quality"    // the code-quality rule engine and its measurement walk
	CheckSecretScan     = "secret_scan"     // the secret scanner
	CheckMisconfigScan  = "misconfig_scan"  // the configuration (IaC) scanner
)

// ReasonChangedLines is the reason of a CheckStaticAnalysis outcome whose findings were kept only on the
// lines a change touched. The analysis then describes the change, not the codebase.
const ReasonChangedLines = "changed_lines"

// CheckOutcome records one check's result. Reason is a stable code, never provider text.
type CheckOutcome struct {
	Check  string      `json:"check"`
	Status CheckStatus `json:"status"`
	Reason string      `json:"reason,omitempty"`
}

// Gap names a dimension whose grade lacks one or more required checks.
type Gap struct {
	Dimension Dimension      `json:"dimension"`
	Missing   []CheckOutcome `json:"missing"`
}

// requiredChecks lists the code-quality checks each grade depends on. The structural rules report security
// problems too, next to the rule engines that run on every analysis.
var requiredChecks = map[Dimension][]string{
	Maintainability: {"duplication", "structural"},
	Reliability:     {"bugs", "structural"},
	Security:        {"structural"},
}

// RequiredChecks returns the sorted checks dim's grade depends on.
func RequiredChecks(dim Dimension) []string {
	return append([]string(nil), requiredChecks[dim]...)
}

// Qualify returns rep with a Gap for every dimension that has a required check whose outcome is not
// completed. A required check absent from outcomes counts as not requested, so a caller that ran nothing
// never earns an unqualified grade. Gaps are ordered by dimension, then check.
func Qualify(rep Report, outcomes []CheckOutcome) Report {
	byCheck := make(map[string]CheckOutcome, len(outcomes))
	for _, o := range outcomes {
		byCheck[o.Check] = o
	}
	rep.Gaps = nil
	for _, dim := range []Dimension{Maintainability, Reliability, Security} {
		var missing []CheckOutcome
		for _, check := range requiredChecks[dim] {
			o, ok := byCheck[check]
			if !ok || !o.Status.Valid() {
				o = CheckOutcome{Check: check, Status: CheckNotRequested}
			}
			if o.Status != CheckCompleted {
				missing = append(missing, o)
			}
		}
		if len(missing) > 0 {
			rep.Gaps = append(rep.Gaps, Gap{Dimension: dim, Missing: missing})
		}
	}
	return rep
}

// AddGap returns a copy of gaps in which dim also lacks the check outcome describes. An outcome dim already
// lacks is not added twice.
func AddGap(gaps []Gap, dim Dimension, outcome CheckOutcome) []Gap {
	for _, g := range gaps {
		if g.Dimension == dim && slices.Contains(g.Missing, outcome) {
			return gaps
		}
	}
	out := make([]Gap, 0, len(gaps)+1)
	added := false
	for _, g := range gaps {
		missing := append([]CheckOutcome(nil), g.Missing...)
		if g.Dimension == dim && !added {
			missing, added = append(missing, outcome), true
		}
		out = append(out, Gap{Dimension: g.Dimension, Missing: missing})
	}
	if !added {
		out = append(out, Gap{Dimension: dim, Missing: []CheckOutcome{outcome}})
	}
	return out
}

// Unsupported reports whether dim's grade lacks a required check that was meant to run and could not:
// one that was unavailable or failed. A check nobody requested qualifies the grade without making it
// unsupported, so an intentionally narrower run stays distinguishable from a broken one.
func (r Report) Unsupported(dim Dimension) bool {
	for _, g := range r.Gaps {
		if g.Dimension != dim {
			continue
		}
		for _, o := range g.Missing {
			if o.Status == CheckUnavailable || o.Status == CheckFailed {
				return true
			}
		}
	}
	return false
}

// Undecided reports whether checks that did not run could still change grade, dim's displayed letter. A
// security grade already at E cannot get worse, so it stands on the findings alone.
func (r Report) Undecided(dim Dimension, grade Grade) bool {
	return r.Unsupported(dim) && (dim != Security || grade != GradeE)
}

// ChangedLinesOnly reports whether the findings were kept only on the lines a change touched.
func (r Report) ChangedLinesOnly() bool {
	return slices.ContainsFunc(r.MissingChecks(), func(o CheckOutcome) bool {
		return o.Check == CheckStaticAnalysis && o.Reason == ReasonChangedLines
	})
}

// ChangedLines returns the outcome that marks a result as limited to changed lines.
func ChangedLines() CheckOutcome {
	return CheckOutcome{Check: CheckStaticAnalysis, Status: CheckUnavailable, Reason: ReasonChangedLines}
}

// MissingChecks returns each distinct check that was meant to run and did not complete, in gap order.
func (r Report) MissingChecks() []CheckOutcome {
	var out []CheckOutcome
	for _, g := range r.Gaps {
		for _, o := range g.Missing {
			if (o.Status == CheckUnavailable || o.Status == CheckFailed) && !slices.Contains(out, o) {
				out = append(out, o)
			}
		}
	}
	return out
}

// String renders the outcome as "check status (reason)" for a message.
func (o CheckOutcome) String() string {
	if o.Reason == "" {
		return o.Check + " " + string(o.Status)
	}
	return o.Check + " " + string(o.Status) + " (" + o.Reason + ")"
}

// Qualified reports whether dim's grade rests on every check it requires.
func (r Report) Qualified(dim Dimension) bool {
	for _, g := range r.Gaps {
		if g.Dimension == dim {
			return false
		}
	}
	return true
}

// Tunables (deterministic defaults; documented). effortMinutes is the remediation effort assumed per
// issue by severity; devCostPerLineMinutes is the assumed cost to (re)develop one line of code – together
// they define the debt ratio that grades maintainability.
var effortMinutes = map[shared.Severity]int{
	shared.SeverityCritical: 120,
	shared.SeverityHigh:     60,
	shared.SeverityMedium:   20,
	shared.SeverityLow:      10,
	shared.SeverityInfo:     5,
}

const devCostPerLineMinutes = 30

// dimensionOf maps a finding kind to the axis it counts toward (or "" to ignore for rating).
func dimensionOf(k finding.Kind) Dimension {
	switch k {
	case finding.KindReliability:
		return Reliability
	case finding.KindQuality:
		return Maintainability
	case finding.KindSCA, "", finding.KindSAST, finding.KindSecret, finding.KindMisconfig, finding.KindExploitation, finding.KindDAST:
		// An empty Kind is legacy-SCA per the finding taxonomy (back-compat), so it counts toward security.
		return Security
	default:
		return "" // recon/manual/threat/hypothesis are not rating inputs
	}
}

// Compute grades the findings against the codebase size (loc = code lines). Security and Reliability are
// graded by the worst-severity issue on that axis; Maintainability is graded by the technical-debt ratio
// (remediation effort of maintainability issues vs. estimated development cost).
func Compute(findings []finding.Finding, loc int) Report {
	worst := map[Dimension]int{} // dimension -> worst severity rank seen
	debt := 0
	for _, f := range findings {
		dim := dimensionOf(f.Kind)
		if dim == "" {
			continue
		}
		if r := shared.SeverityRank(f.Severity); r > worst[dim] {
			worst[dim] = r
		}
		if dim == Maintainability {
			debt += effortMinutes[f.Severity]
		}
	}

	rep := Report{
		Security:        gradeBySeverity(worst[Security]),
		Reliability:     gradeBySeverity(worst[Reliability]),
		TechDebtMinutes: debt,
		LinesOfCode:     loc,
	}
	devCost := loc * devCostPerLineMinutes
	switch {
	case devCost > 0:
		rep.DebtRatioPct = 100 * float64(debt) / float64(devCost)
		rep.Maintainability = gradeByDebtRatio(rep.DebtRatioPct)
	case debt > 0:
		// Debt but no measurable code size (loc == 0): the ratio is undefined/infinite, so grade worst
		// rather than letting max debt read as the best grade.
		rep.Maintainability = GradeE
	default:
		rep.Maintainability = GradeA
	}
	return rep
}

// gradeBySeverity maps the worst-issue severity rank on an axis to a grade: none->A, low->B, medium->C,
// high->D, critical->E. info and unknown (rank <= 1) are treated as no material issue (grade A) – an
// unknown-severity finding does not, on its own, degrade a health grade.
func gradeBySeverity(rank int) Grade {
	switch {
	case rank >= shared.SeverityRank(shared.SeverityCritical):
		return GradeE
	case rank >= shared.SeverityRank(shared.SeverityHigh):
		return GradeD
	case rank >= shared.SeverityRank(shared.SeverityMedium):
		return GradeC
	case rank >= shared.SeverityRank(shared.SeverityLow):
		return GradeB
	default:
		return GradeA
	}
}

// gradeByDebtRatio maps a technical-debt ratio (%) to a maintainability grade: <=5 A, <=10 B, <=20 C,
// <=50 D, else E.
func gradeByDebtRatio(pct float64) Grade {
	switch {
	case pct <= 5:
		return GradeA
	case pct <= 10:
		return GradeB
	case pct <= 20:
		return GradeC
	case pct <= 50:
		return GradeD
	default:
		return GradeE
	}
}
