package main

import (
	"fmt"
	"math"
	"strings"

	"github.com/KKloudTarus/synapse-ce/internal/domain/qualitygate"
	"github.com/KKloudTarus/synapse-ce/internal/domain/rating"
)

// cappedSASTNote is the line rating and gate print when static analysis stopped at a safety cap. The
// findings it reported are a lower bound, so every grade and count built on them is a best case.
const cappedSASTNote = "static analysis stopped at a safety cap (finding budget, source budget or walk limit), " +
	"so its findings are a lower bound: the security grade and finding counts can only be this or worse"

// sastRaisedMetrics are the gate metrics a static-analysis finding can raise. Every SAST finding counts
// toward new_issues and its severity bucket, toward new_vulnerability, and toward the security grade; it
// never counts toward secrets, reliability, maintainability, coverage, duplication or coupling. Each of
// these grows (or stays) as findings are added, which is what makes a capped result decidable for some
// conditions.
var sastRaisedMetrics = map[string]bool{
	qualitygate.MetricNewCritical:      true,
	qualitygate.MetricNewHigh:          true,
	qualitygate.MetricNewMedium:        true,
	qualitygate.MetricNewVulnerability: true,
	qualitygate.MetricNewIssues:        true,
	qualitygate.MetricTotalCritical:    true,
	qualitygate.MetricSecurityRating:   true,
}

// worstGradeValue is gradeNum(rating.GradeE): a security rating already at E cannot get worse, and no
// grade lies below E.
const worstGradeValue = 5

// conditionSettledUnderCap reports whether a gate condition's result holds whatever findings a capped
// static analysis did not report. Findings it missed can only raise a SAST-raised metric, so a pass on
// "metric <= threshold" may still flip, while a failure of it cannot; the reverse holds for >= and >.
func conditionSettledUnderCap(cr qualitygate.ConditionResult) bool {
	metric := cr.Condition.Metric
	if cr.Unmeasured || !sastRaisedMetrics[metric] {
		return true
	}
	if metric == qualitygate.MetricSecurityRating {
		return gradeConditionSettled(cr)
	}
	actual, threshold := cr.Actual, cr.Condition.Threshold
	switch cr.Condition.Op {
	case qualitygate.OpGE, qualitygate.OpGT:
		return cr.Passed // a pass stays a pass as the value grows; a failure may become a pass
	case qualitygate.OpLE, qualitygate.OpLT:
		return !cr.Passed // a failure stays a failure as the value grows; a pass may become a failure
	case qualitygate.OpEQ:
		// A count is a whole number, so a fractional threshold is never met; otherwise only a value
		// already past the threshold cannot come back to it.
		return !cr.Passed && (actual > threshold || threshold != math.Trunc(threshold))
	default:
		return true // an unknown operator fails closed whatever the value
	}
}

// scopedTotalNote is the line the gate prints when --new-code-only scoped static analysis to the changed
// lines and the gate has a whole-codebase condition static analysis can raise.
const scopedTotalNote = "--new-code-only limits static analysis to the changed lines, so a whole-codebase " +
	"count such as total_critical misses every finding outside the change and can only be this or higher"

// wholeTreeMetrics are the SAST-raised gate metrics defined over the whole codebase. A new-code-scoped
// analysis reads only the changed lines, so it misses findings elsewhere and these counts are a lower bound,
// the same as under a cap. The new_* metrics are defined over the change and stay exact under the scope.
var wholeTreeMetrics = map[string]bool{
	qualitygate.MetricTotalCritical: true,
}

// conditionOpen reports whether a condition's result could still change with findings the analysis did
// not read: any SAST-raised condition when the analysis was capped, and a whole-codebase one when it was
// scoped to the changed lines.
func (v cappedGateVerdict) conditionOpen(cr qualitygate.ConditionResult) bool {
	if !v.capped && (!v.scoped || !wholeTreeMetrics[cr.Condition.Metric]) {
		return false
	}
	return !conditionSettledUnderCap(cr)
}

// cappedGateVerdict splits a gate result evaluated over a capped or new-code-scoped static analysis into
// the failures that hold whatever it missed and the conditions it could still change.
type cappedGateVerdict struct {
	settledFailures int
	unsettled       []qualitygate.ConditionResult
	capped, scoped  bool
}

func assessCappedGate(result qualitygate.Result) cappedGateVerdict {
	return assessGate(result, true, false)
}

// assessGate classifies each condition: open when findings the analysis did not read could still change
// it (see conditionOpen), otherwise a settled pass or failure.
func assessGate(result qualitygate.Result, capped, scoped bool) cappedGateVerdict {
	v := cappedGateVerdict{capped: capped, scoped: scoped}
	for _, cr := range result.Results {
		switch {
		case v.conditionOpen(cr):
			v.unsettled = append(v.unsettled, cr)
		case !cr.Passed:
			v.settledFailures++
		}
	}
	return v
}

// hasWholeTreeCondition reports whether a gate has a condition on a whole-codebase metric that a
// new-code-scoped analysis cannot measure.
func hasWholeTreeCondition(g qualitygate.Gate) bool {
	for _, c := range g.Conditions {
		if wholeTreeMetrics[c.Metric] {
			return true
		}
	}
	return false
}

// noVerdict reports whether the gate cannot be decided: no failure is settled and at least one condition
// could still change with the findings the capped analysis did not report.
func (v cappedGateVerdict) noVerdict() bool {
	return v.settledFailures == 0 && len(v.unsettled) > 0
}

func (v cappedGateVerdict) conditionMark(cr qualitygate.ConditionResult) string {
	if v.conditionOpen(cr) {
		return "UNRESOLVED"
	}
	if !cr.Passed {
		return "FAIL"
	}
	return "PASS"
}

func (v cappedGateVerdict) failure() error {
	if v.noVerdict() {
		return cappedGateNoVerdict(v)
	}
	return gateFailed("quality gate FAILED: %d condition(s) not met", v.settledFailures)
}

func (v cappedGateVerdict) unsettledConditions() string {
	names := make([]string, 0, len(v.unsettled))
	for _, cr := range v.unsettled {
		names = append(names, cr.Condition.String())
	}
	return strings.Join(names, ", ")
}

// openWholeTreeConditions returns the open conditions on a whole-codebase metric. Under --new-code-only
// only a run without that flag can decide them, whether or not the analysis was also capped.
func (v cappedGateVerdict) openWholeTreeConditions() string {
	var names []string
	for _, cr := range v.unsettled {
		if wholeTreeMetrics[cr.Condition.Metric] {
			names = append(names, cr.Condition.String())
		}
	}
	return strings.Join(names, ", ")
}

// cappedGateNoVerdict is the error a gate returns when a capped or new-code-scoped static analysis leaves
// it undecided. It is a runtime failure (exit 3): the command could not reach a verdict, and a pass would
// be unearned. Each recovery action that applies is named: completing the analysis for a cap, and running
// without --new-code-only for an open whole-codebase condition under the scope.
func cappedGateNoVerdict(v cappedGateVerdict) error {
	if !v.capped {
		return fmt.Errorf("quality gate has no verdict: %s, and %d whole-codebase condition(s) could still change with the findings outside the change (%s); run the gate without --new-code-only to decide them",
			scopedTotalNote, len(v.unsettled), v.unsettledConditions())
	}
	action := "narrow the target or raise SYNAPSE_SAST_SOURCE_BUDGET_BYTES so the analysis completes"
	if wholeTree := v.openWholeTreeConditions(); v.scoped && wholeTree != "" {
		action += fmt.Sprintf(", and run the gate without --new-code-only to decide the whole-codebase condition(s) (%s), because %s",
			wholeTree, scopedTotalNote)
	}
	return fmt.Errorf("quality gate has no verdict: %s, and %d condition(s) could still change with the findings it did not report (%s); %s",
		cappedSASTNote, len(v.unsettled), v.unsettledConditions(), action)
}

// gradeConditionSettled decides a security_rating condition over the grades the missed findings can
// still produce. The grade is a whole number from 1 (A) to worstGradeValue (E), and missed findings can
// only make it worse, so the reachable values are the displayed grade and every whole grade above it up
// to E. The condition is settled when each of them gives the displayed grade's result: with a displayed B,
// "<= 5" always passes and "> 5" or "== 2.5" always fail, while "<= 2" may still fail.
func gradeConditionSettled(cr qualitygate.ConditionResult) bool {
	for grade := math.Floor(cr.Actual) + 1; grade <= worstGradeValue; grade++ {
		if gradeCompare(grade, cr.Condition.Op, cr.Condition.Threshold) != cr.Passed {
			return false
		}
	}
	return true
}

// gradeCompare applies a gate operator to one reachable grade. It matches the gate's own comparison, and
// an unknown operator never passes.
func gradeCompare(grade float64, op qualitygate.Op, threshold float64) bool {
	switch op {
	case qualitygate.OpLE:
		return grade <= threshold
	case qualitygate.OpGE:
		return grade >= threshold
	case qualitygate.OpEQ:
		return grade == threshold
	case qualitygate.OpLT:
		return grade < threshold
	case qualitygate.OpGT:
		return grade > threshold
	default:
		return false
	}
}

// ratingOutput is the rating JSON document. The grades keep their place at the top level; the two fields
// below appear only when static analysis stopped at a cap.
type ratingOutput struct {
	rating.Report
	SecurityBestCase bool   `json:"security_best_case,omitempty"`
	Incomplete       string `json:"incomplete_reason,omitempty"`
}

// securityGradeSettled reports whether the security grade holds whatever a capped analysis missed: only
// the worst grade cannot get worse.
func securityGradeSettled(rep rating.Report) bool {
	return rep.Security == rating.GradeE
}
