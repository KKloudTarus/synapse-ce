package qualitygate

import "testing"

func TestProvenFailureNeedsAFailureMissingFindingsCannotUndo(t *testing.T) {
	fail := func(metric string, op Op, threshold, actual float64) ConditionResult {
		return ConditionResult{Condition: Condition{Metric: metric, Op: op, Threshold: threshold}, Actual: actual}
	}
	cases := []struct {
		name      string
		cr        ConditionResult
		truncated bool
		want      bool
	}{
		{name: "count above its limit", cr: fail(MetricNewCritical, OpLE, 0, 1), truncated: true, want: true},
		{name: "count below a required minimum may still reach it", cr: fail(MetricNewIssues, OpGE, 5, 1)},
		{name: "count past an exact value", cr: fail(MetricTotalCritical, OpEQ, 0, 2), want: true},
		{name: "count short of an exact value", cr: fail(MetricTotalCritical, OpEQ, 3, 2)},
		{name: "secret count", cr: fail(MetricNewSecret, OpLE, 0, 1), want: true},
		{name: "security grade", cr: fail(MetricSecurityRating, OpLE, 1, 3), want: true},
		{name: "reliability grade", cr: fail(MetricReliability, OpLE, 1, 4), truncated: true, want: true},
		{name: "grade that must be worse may still get there", cr: fail(MetricSecurityRating, OpGT, 3, 3)},
		{name: "maintainability over the whole tree", cr: fail(MetricMaintainability, OpLE, 1, 2), want: true},
		{name: "maintainability over part of the tree", cr: fail(MetricMaintainability, OpLE, 1, 2), truncated: true},
		{name: "duplication over the whole tree", cr: fail(MetricDuplicationPct, OpLE, 3, 9), want: true},
		{name: "duplication over part of the tree", cr: fail(MetricDuplicationPct, OpLE, 3, 9), truncated: true},
		{name: "duplication without a measurement", cr: ConditionResult{Condition: Condition{Metric: MetricDuplicationPct, Op: OpLE, Threshold: 3}, Unmeasured: true}},
		{name: "supplied coverage", cr: fail(MetricCoveragePct, OpGE, 80, 10), truncated: true, want: true},
		{name: "reviewed hotspots can move either way", cr: fail(MetricSecurityHotspotsReviewed, OpGE, 100, 50)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := (Result{Results: []ConditionResult{tc.cr}}).ProvenFailure(tc.truncated); got != tc.want {
				t.Fatalf("ProvenFailure(%s actual %g, truncated %v) = %v, want %v", tc.cr.Condition, tc.cr.Actual, tc.truncated, got, tc.want)
			}
		})
	}
	if (Result{Results: []ConditionResult{{Condition: Condition{Metric: MetricNewCritical, Op: OpLE}, Passed: true}}}).ProvenFailure(false) {
		t.Fatal("a condition that held proves no failure")
	}
}
