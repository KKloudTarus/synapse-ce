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

// cappedGateVerdict splits a gate result evaluated over a capped static analysis into the failures that
// hold whatever it missed and the conditions it could still change.
type cappedGateVerdict struct {
	settledFailures int
	unsettled       []qualitygate.ConditionResult
}

func assessCappedGate(result qualitygate.Result) cappedGateVerdict {
	var v cappedGateVerdict
	for _, cr := range result.Results {
		switch {
		case !conditionSettledUnderCap(cr):
			v.unsettled = append(v.unsettled, cr)
		case !cr.Passed:
			v.settledFailures++
		}
	}
	return v
}

// noVerdict reports whether the gate cannot be decided: no failure is settled and at least one condition
// could still change with the findings the capped analysis did not report.
func (v cappedGateVerdict) noVerdict() bool {
	return v.settledFailures == 0 && len(v.unsettled) > 0
}

func (v cappedGateVerdict) unsettledConditions() string {
	names := make([]string, 0, len(v.unsettled))
	for _, cr := range v.unsettled {
		names = append(names, cr.Condition.String())
	}
	return strings.Join(names, ", ")
}

// cappedGateNoVerdict is the error a gate returns when a capped static analysis leaves it undecided. It is
// a runtime failure (exit 3): the command could not reach a verdict, and a pass would be unearned.
func cappedGateNoVerdict(v cappedGateVerdict) error {
	return fmt.Errorf("quality gate has no verdict: %s, and %d condition(s) could still change with the findings it did not report (%s); narrow the target or raise SYNAPSE_SAST_SOURCE_BUDGET_BYTES so the analysis completes",
		cappedSASTNote, len(v.unsettled), v.unsettledConditions())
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
