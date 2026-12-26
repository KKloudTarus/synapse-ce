package qualitygate

import "math"

// worstGradeValue is the numeric E grade: a rating already at E cannot get worse, and no grade lies below E.
const worstGradeValue = 5

// SettledUnderMoreFindings reports whether a condition on a finding count or a severity grade keeps its
// result whatever findings an incomplete analysis did not report. Missing findings can only raise these
// metrics, so a pass on "metric <= threshold" may still flip, while a failure of it cannot; the reverse
// holds for >= and >. The answer has no meaning for a metric that more findings can lower.
func SettledUnderMoreFindings(cr ConditionResult) bool {
	switch cr.Condition.Metric {
	case MetricSecurityRating, MetricReliability, MetricMaintainability:
		return gradeSettled(cr)
	}
	actual, threshold := cr.Actual, cr.Condition.Threshold
	switch cr.Condition.Op {
	case OpGE, OpGT:
		return cr.Passed // a pass stays a pass as the value grows; a failure may become a pass
	case OpLE, OpLT:
		return !cr.Passed // a failure stays a failure as the value grows; a pass may become a failure
	case OpEQ:
		// A count is a whole number, so a fractional threshold is never met; otherwise only a value
		// already past the threshold cannot come back to it.
		return !cr.Passed && (actual > threshold || threshold != math.Trunc(threshold))
	default:
		return true // an unknown operator fails closed whatever the value
	}
}

// gradeSettled decides a rating condition over the grades the missing findings can still produce. The
// grade is a whole number from 1 (A) to worstGradeValue (E), and missing findings can only make it worse,
// so the reachable values are the displayed grade and every whole grade above it up to E. The condition is
// settled when each of them gives the displayed grade's result: with a displayed B, "<= 5" always passes
// and "> 5" or "== 2.5" always fail, while "<= 2" may still fail.
func gradeSettled(cr ConditionResult) bool {
	for grade := math.Floor(cr.Actual) + 1; grade <= worstGradeValue; grade++ {
		if compare(grade, cr.Condition.Op, cr.Condition.Threshold) != cr.Passed {
			return false
		}
	}
	return true
}

// ProvenFailure reports whether an incomplete analysis already fails the gate: at least one failed
// condition cannot be turned into a pass by what the analysis did not read. truncated says the
// code-quality walk itself stopped early, so its size-relative measures cover only part of the code and
// can move either way.
func (r Result) ProvenFailure(truncated bool) bool {
	for _, cr := range r.Failures() {
		switch cr.Condition.Metric {
		case MetricCoveragePct, MetricNewCoverage:
			return true // read from the supplied coverage report, not from the walk
		case MetricDuplicationPct, MetricNewDuplication, MetricMaxEfferentCoupling, MetricMaxInstability, MetricMaintainability:
			if !truncated && !cr.Unmeasured && (cr.Condition.Metric != MetricMaintainability || SettledUnderMoreFindings(cr)) {
				return true
			}
		case MetricSecurityHotspotsReviewed, MetricNewSecurityHotspotsReviewed:
			// A missing hotspot may already be reviewed or not, so the share can move either way.
		default:
			if SettledUnderMoreFindings(cr) {
				return true
			}
		}
	}
	return false
}
