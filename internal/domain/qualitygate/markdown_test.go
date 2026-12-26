package qualitygate

import (
	"strings"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/domain/rating"
)

func TestRenderMarkdownReturnsReusableSummary(t *testing.T) {
	result := Result{
		Passed: false,
		Results: []ConditionResult{
			{Condition: Condition{Metric: MetricNewCritical, Op: OpLE, Threshold: 0}, Actual: 1, Passed: false},
			{Condition: Condition{Metric: MetricCoveragePct, Op: OpGE, Threshold: 80}, Actual: 91.2, Passed: true},
		},
	}
	rep := rating.Report{Security: rating.GradeB, Reliability: rating.GradeA, Maintainability: rating.GradeC}

	got := RenderMarkdown("pull request #42 → main", rep, "3.2%", "91.2%", result)
	for _, want := range []string{
		"## Synapse quality gate",
		"❌ **Quality gate failed** _(pull request #42 → main)_",
		"| Security | B |",
		"| Reliability | A |",
		"| Maintainability | C |",
		"Duplication 3.2% · Coverage 91.2%",
		"| `new_critical <= 0` | actual 1 | ❌ |",
		"| `coverage >= 80` | actual 91.2 | ✅ |",
	} {
		if !strings.Contains(got, want) {
			t.Fatalf("RenderMarkdown() missing %q:\n%s", want, got)
		}
	}
}

func TestRenderMarkdownPassed(t *testing.T) {
	got := RenderMarkdown("whole codebase", rating.Report{Security: rating.GradeA, Reliability: rating.GradeA, Maintainability: rating.GradeA}, "0.0%", "n/a", Result{Passed: true})
	if !strings.Contains(got, "✅ **Quality gate passed**") {
		t.Fatalf("RenderMarkdown() = %q, want passed marker", got)
	}
}

func TestRenderMarkdownShowsNoDataForUnmeasuredCondition(t *testing.T) {
	result := Result{Passed: false, Results: []ConditionResult{{Condition: Condition{Metric: MetricCoveragePct, Op: OpGE, Threshold: 80}, Passed: false, Unmeasured: true}}}
	got := RenderMarkdown("whole codebase", rating.Report{}, "0.0%", "n/a", result)
	if !strings.Contains(got, "| `coverage >= 80` | no data | ❌ |") {
		t.Fatalf("RenderMarkdown() = %q, want no-data condition", got)
	}
}

func TestRenderMarkdownWithUnresolvedPreservesRowOrder(t *testing.T) {
	result := Result{Results: []ConditionResult{
		{Condition: Condition{Metric: MetricNewCritical, Op: OpLE}, Passed: true},
		{Condition: Condition{Metric: MetricTotalCritical, Op: OpGE, Threshold: 1}},
		{Condition: Condition{Metric: MetricCoveragePct, Op: OpGE, Threshold: 80}, Unmeasured: true},
	}}
	got := RenderMarkdownWithUnresolved("changed lines", rating.Report{}, "0.0%", "n/a", result, DecisionNoVerdict, func(cr ConditionResult) bool {
		return cr.Condition.Metric == MetricTotalCritical
	})
	want := "| `new_critical <= 0` | actual 0 | ✅ |\n" +
		"| `total_critical >= 1` | actual 0 | UNRESOLVED |\n" +
		"| `coverage >= 80` | no data | ❌ |\n"
	if !strings.Contains(got, want) {
		t.Errorf("expected rows in input order:\n%s\ngot:\n%s", want, got)
	}
}

func TestRenderMarkdownWithDecisionHeadingsAndRowOrder(t *testing.T) {
	cases := []struct {
		name        string
		result      Result
		decision    Decision
		wantHeading string
		forbid      []string
		wantRows    string
	}{
		{
			name: "no verdict with zero measured count against upper limit zero",
			result: Result{
				Passed:     false,
				Incomplete: true,
				Results: []ConditionResult{
					{Condition: Condition{Metric: MetricNewIssues, Op: OpLE, Threshold: 0}, Actual: 0, Passed: true},
				},
			},
			decision:    DecisionNoVerdict,
			wantHeading: "❌ **Quality gate has no verdict** _(whole codebase)_",
			forbid:      []string{"Quality gate failed", "Quality gate passed"},
			wantRows:    "| `new_issues <= 0` | actual 0 | ✅ |\n",
		},
		{
			name: "no verdict with zero measured count against minimum one",
			result: Result{
				Passed:     false,
				Incomplete: true,
				Results: []ConditionResult{
					{Condition: Condition{Metric: MetricNewIssues, Op: OpGE, Threshold: 1}, Actual: 0, Passed: false},
				},
			},
			decision:    DecisionNoVerdict,
			wantHeading: "❌ **Quality gate has no verdict** _(whole codebase)_",
			forbid:      []string{"Quality gate failed", "Quality gate passed"},
			wantRows:    "| `new_issues >= 1` | actual 0 | ❌ |\n",
		},
		{
			name: "settled failure takes precedence even when incomplete is true",
			result: Result{
				Passed:     false,
				Incomplete: true,
				Results: []ConditionResult{
					{Condition: Condition{Metric: MetricCoveragePct, Op: OpGE, Threshold: 80}, Passed: false, Unmeasured: true},
					{Condition: Condition{Metric: MetricNewIssues, Op: OpGE, Threshold: 1}, Actual: 0, Passed: false},
				},
			},
			decision:    DecisionFailed,
			wantHeading: "❌ **Quality gate failed** _(whole codebase)_",
			forbid:      []string{"Quality gate has no verdict", "Quality gate passed"},
			wantRows:    "| `coverage >= 80` | no data | ❌ |\n| `new_issues >= 1` | actual 0 | ❌ |\n",
		},
		{
			name: "definitive pass keeps passing heading and row order",
			result: Result{
				Passed: true,
				Results: []ConditionResult{
					{Condition: Condition{Metric: MetricNewIssues, Op: OpLE, Threshold: 0}, Actual: 0, Passed: true},
					{Condition: Condition{Metric: MetricReliability, Op: OpLE, Threshold: 1}, Actual: 1, Passed: true},
				},
			},
			decision:    DecisionPassed,
			wantHeading: "✅ **Quality gate passed** _(whole codebase)_",
			forbid:      []string{"Quality gate failed", "Quality gate has no verdict"},
			wantRows:    "| `new_issues <= 0` | actual 0 | ✅ |\n| `reliability_rating <= 1` | actual 1 | ✅ |\n",
		},
		{
			name:        "passed decision with non-passing result fails closed",
			result:      Result{Passed: false},
			decision:    DecisionPassed,
			wantHeading: "❌ **Quality gate failed** _(whole codebase)_",
			forbid:      []string{"Quality gate passed", "Quality gate has no verdict"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := RenderMarkdownWithDecision("whole codebase", rating.Report{Security: rating.GradeA, Reliability: rating.GradeA, Maintainability: rating.GradeA}, "0.0%", "n/a", tc.result, tc.decision)
			if !strings.Contains(got, tc.wantHeading) {
				t.Fatalf("RenderMarkdownWithDecision() missing heading %q:\n%s", tc.wantHeading, got)
			}
			for _, bad := range tc.forbid {
				if strings.Contains(got, bad) {
					t.Fatalf("RenderMarkdownWithDecision() must not contain %q:\n%s", bad, got)
				}
			}
			if tc.wantRows != "" && !strings.Contains(got, tc.wantRows) {
				t.Fatalf("RenderMarkdownWithDecision() missing rows in order %q:\n%s", tc.wantRows, got)
			}
		})
	}
}

func TestRenderMarkdownKeepsFailedHeadingForIncompleteResults(t *testing.T) {
	cases := []struct {
		name   string
		result Result
	}{
		{
			name: "incomplete with definitive coverage failure",
			result: Result{
				Passed:     false,
				Incomplete: true,
				Results: []ConditionResult{
					{Condition: Condition{Metric: MetricCoveragePct, Op: OpGE, Threshold: 80}, Actual: 50, Passed: false},
				},
			},
		},
		{
			name: "incomplete with passing conditions keeps default failed heading",
			result: Result{
				Passed:     false,
				Incomplete: true,
				Results: []ConditionResult{
					{Condition: Condition{Metric: MetricNewIssues, Op: OpLE, Threshold: 0}, Actual: 0, Passed: true},
				},
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := RenderMarkdown("pull request #42 → main", rating.Report{}, "0.0%", "n/a", tc.result)
			if !strings.Contains(got, "❌ **Quality gate failed** _(pull request #42 → main)_") {
				t.Fatalf("RenderMarkdown() must keep failed heading:\n%s", got)
			}
			if strings.Contains(got, "Quality gate has no verdict") {
				t.Fatalf("RenderMarkdown() must not render no-verdict without explicit decision:\n%s", got)
			}
		})
	}
}
