package main

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/domain/finding"
	"github.com/KKloudTarus/synapse-ce/internal/domain/qualitygate"
	"github.com/KKloudTarus/synapse-ce/internal/domain/rating"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
)

func TestConditionSettledUnderCap(t *testing.T) {
	cond := func(metric string, op qualitygate.Op, threshold, actual float64, passed bool) qualitygate.ConditionResult {
		return qualitygate.ConditionResult{Condition: qualitygate.Condition{Metric: metric, Op: op, Threshold: threshold}, Actual: actual, Passed: passed}
	}
	cases := []struct {
		name string
		cr   qualitygate.ConditionResult
		want bool
	}{
		{"pass on <= can still flip", cond(qualitygate.MetricNewCritical, qualitygate.OpLE, 0, 0, true), false},
		{"failure on <= stands", cond(qualitygate.MetricNewCritical, qualitygate.OpLE, 0, 2, false), true},
		{"pass on < can still flip", cond(qualitygate.MetricNewIssues, qualitygate.OpLT, 10, 3, true), false},
		{"failure on < stands", cond(qualitygate.MetricNewIssues, qualitygate.OpLT, 10, 10, false), true},
		{"pass on >= stands", cond(qualitygate.MetricNewIssues, qualitygate.OpGE, 1, 4, true), true},
		{"failure on >= can still flip", cond(qualitygate.MetricNewIssues, qualitygate.OpGE, 5, 4, false), false},
		{"pass on > stands", cond(qualitygate.MetricNewHigh, qualitygate.OpGT, 0, 1, true), true},
		{"failure on > can still flip", cond(qualitygate.MetricNewHigh, qualitygate.OpGT, 3, 1, false), false},
		{"pass on == can still flip", cond(qualitygate.MetricNewMedium, qualitygate.OpEQ, 2, 2, true), false},
		{"failure on == below the threshold can still flip", cond(qualitygate.MetricNewMedium, qualitygate.OpEQ, 2, 1, false), false},
		{"failure on == past the threshold stands", cond(qualitygate.MetricNewMedium, qualitygate.OpEQ, 2, 3, false), true},
		{"security rating at E cannot get worse", cond(qualitygate.MetricSecurityRating, qualitygate.OpLE, 5, 5, true), true},
		{"security rating below E can still get worse", cond(qualitygate.MetricSecurityRating, qualitygate.OpLE, 1, 1, true), false},
		{"security rating B passes <= 5 for every reachable grade", cond(qualitygate.MetricSecurityRating, qualitygate.OpLE, 5, 2, true), true},
		{"security rating B fails > 5 for every reachable grade", cond(qualitygate.MetricSecurityRating, qualitygate.OpGT, 5, 2, false), true},
		{"security rating B fails == 2.5 for every reachable grade", cond(qualitygate.MetricSecurityRating, qualitygate.OpEQ, 2.5, 2, false), true},
		{"security rating B on <= 2 can still get worse", cond(qualitygate.MetricSecurityRating, qualitygate.OpLE, 2, 2, true), false},
		{"security rating B on <= 4 can still reach E", cond(qualitygate.MetricSecurityRating, qualitygate.OpLE, 4, 2, true), false},
		{"security rating B failing >= 3 may still reach it", cond(qualitygate.MetricSecurityRating, qualitygate.OpGE, 3, 2, false), false},
		{"security rating B passing >= 2 stays a pass", cond(qualitygate.MetricSecurityRating, qualitygate.OpGE, 2, 2, true), true},
		{"security rating B passing == 2 can still move", cond(qualitygate.MetricSecurityRating, qualitygate.OpEQ, 2, 2, true), false},
		{"security rating D failing == 3 stays failed", cond(qualitygate.MetricSecurityRating, qualitygate.OpEQ, 3, 4, false), true},
		{"a fractional count threshold is never met", cond(qualitygate.MetricNewIssues, qualitygate.OpEQ, 2.5, 2, false), true},
		{"reliability is not raised by static analysis", cond(qualitygate.MetricReliability, qualitygate.OpLE, 1, 1, true), true},
		{"secrets are not raised by static analysis", cond(qualitygate.MetricNewSecret, qualitygate.OpLE, 0, 0, true), true},
		{"coverage is not raised by static analysis", cond(qualitygate.MetricCoveragePct, qualitygate.OpGE, 80, 90, true), true},
		{"an unmeasured condition does not depend on findings", qualitygate.ConditionResult{Condition: qualitygate.Condition{Metric: qualitygate.MetricNewIssues, Op: qualitygate.OpLE}, Unmeasured: true}, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := conditionSettledUnderCap(tc.cr); got != tc.want {
				t.Errorf("conditionSettledUnderCap(%s actual %g passed %v) = %v, want %v", tc.cr.Condition, tc.cr.Actual, tc.cr.Passed, got, tc.want)
			}
		})
	}
}

func TestAssessCappedGate(t *testing.T) {
	passOpen := qualitygate.ConditionResult{Condition: qualitygate.Condition{Metric: qualitygate.MetricNewCritical, Op: qualitygate.OpLE}, Passed: true}
	failSettled := qualitygate.ConditionResult{Condition: qualitygate.Condition{Metric: qualitygate.MetricNewHigh, Op: qualitygate.OpLE}, Actual: 1}
	passIndependent := qualitygate.ConditionResult{Condition: qualitygate.Condition{Metric: qualitygate.MetricReliability, Op: qualitygate.OpLE, Threshold: 1}, Actual: 1, Passed: true}
	cases := []struct {
		name      string
		results   []qualitygate.ConditionResult
		noVerdict bool
		settled   int
	}{
		{"an open pass leaves no verdict", []qualitygate.ConditionResult{passOpen, passIndependent}, true, 0},
		{"a settled failure decides it", []qualitygate.ConditionResult{passOpen, failSettled}, false, 1},
		{"conditions static analysis cannot raise decide it", []qualitygate.ConditionResult{passIndependent}, false, 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			v := assessCappedGate(qualitygate.Result{Results: tc.results})
			if v.noVerdict() != tc.noVerdict || v.settledFailures != tc.settled {
				t.Errorf("noVerdict=%v settled=%d, want %v and %d", v.noVerdict(), v.settledFailures, tc.noVerdict, tc.settled)
			}
		})
	}
}

// writeCappedTree writes a Go file whose weak-hash calls fill the static analyzer's per-file finding share,
// with a hardcoded AWS key id (critical) below them. The analysis stops at the share, so the key is never
// reported: without the cap check the gate passed `new_critical <= 0` and rating graded security C over this tree.
func writeCappedTree(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	var src strings.Builder
	src.WriteString("package x\n\nimport \"crypto/md5\"\n\n")
	for i := 0; i < 60; i++ {
		src.WriteString("var _ = md5.New()\n")
	}
	src.WriteString("const key = \"AKIA" + strings.Repeat("Q", 16) + "\"\n") // fake AKIA-format id, not a credential
	if err := os.WriteFile(filepath.Join(dir, "a.go"), []byte(src.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	return dir
}

func writeGate(t *testing.T, body string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "gate.yaml")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// captureStdout runs fn with os.Stdout redirected and returns what it printed.
func captureStdout(t *testing.T, fn func() error) (string, error) {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	orig := os.Stdout
	os.Stdout = w
	done := make(chan string)
	go func() {
		var buf bytes.Buffer
		_, _ = io.Copy(&buf, r)
		done <- buf.String()
	}()
	runErr := fn()
	os.Stdout = orig
	_ = w.Close()
	return <-done, runErr
}

func TestGateOverCappedStaticAnalysis(t *testing.T) {
	dir := writeCappedTree(t)
	cases := []struct {
		name     string
		gate     string
		wantCode int // 0 for a pass
		wantErr  string
	}{
		{
			name:     "a pass the missed findings could undo has no verdict",
			gate:     "conditions:\n  - metric: new_critical\n    op: \"<=\"\n    threshold: 0\n",
			wantCode: exitRuntime,
			wantErr:  "quality gate has no verdict",
		},
		{
			name:     "a failure the missed findings cannot undo still fails",
			gate:     "conditions:\n  - metric: new_critical\n    op: \"<=\"\n    threshold: 0\n  - metric: new_medium\n    op: \"<=\"\n    threshold: 0\n",
			wantCode: exitGate,
			wantErr:  "quality gate FAILED",
		},
		{
			name:     "conditions static analysis cannot raise keep their verdict",
			gate:     "conditions:\n  - metric: reliability_rating\n    op: \"<=\"\n    threshold: 1\n",
			wantCode: 0,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			gatePath := writeGate(t, tc.gate)
			out, err := captureStdout(t, func() error { return runGate([]string{dir, "--gate", gatePath}) })
			if tc.wantCode == 0 {
				if err != nil {
					t.Fatalf("gate: %v", err)
				}
			} else {
				if err == nil || exitCodeFor(err) != tc.wantCode || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("gate err=%v (exit %d), want exit %d containing %q", err, exitCodeFor(err), tc.wantCode, tc.wantErr)
				}
			}
			if !strings.Contains(out, "static analysis stopped at a safety cap") {
				t.Errorf("gate output does not say the analysis was capped:\n%s", out)
			}
			if strings.Contains(out, "quality gate PASSED") && tc.wantCode != 0 {
				t.Errorf("gate printed PASSED without a verdict:\n%s", out)
			}
		})
	}
}

func TestGateMarkdownOverCappedStaticAnalysisDoesNotReadPassed(t *testing.T) {
	dir := writeCappedTree(t)
	gatePath := writeGate(t, "conditions:\n  - metric: new_critical\n    op: \"<=\"\n    threshold: 0\n")
	out, err := captureStdout(t, func() error { return runGate([]string{dir, "--gate", gatePath, "--format", "markdown"}) })
	if err == nil || exitCodeFor(err) != exitRuntime {
		t.Fatalf("gate err=%v, want a runtime failure", err)
	}
	if !strings.Contains(out, "❌ **Quality gate has no verdict**") || strings.Contains(out, "Quality gate passed") || strings.Contains(out, "Quality gate failed") || !strings.Contains(out, "**Incomplete:**") {
		t.Errorf("markdown summary must show no-verdict heading with incomplete notice:\n%s", out)
	}
}

// writeTwoCleanGoFiles writes two clean Go files totaling > 64 bytes so a 64-byte source budget
// admits one file and truncates before the second with zero measured findings, while a 4096-byte
// budget admits both completely.
func writeTwoCleanGoFiles(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	files := map[string]string{
		"a.go": "package clean\n\nfunc Alpha() int { return 1 }\n",
		"b.go": "package clean\n\nfunc Beta() int { return 2 }\n",
	}
	for name, src := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(src), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func TestGateDecisionHeadingsAndTextParity(t *testing.T) {
	dir := writeTwoCleanGoFiles(t)
	cases := []struct {
		name           string
		budgetBytes    string
		gate           string
		wantCode       int
		wantErr        string
		wantMDHeading  string
		forbidMD       []string
		wantMDRows     string
		wantTextRows   string
		wantIncomplete bool
		wantDecorGate  string
	}{
		{
			name:           "incomplete zero measured count against max zero has no verdict",
			budgetBytes:    "64",
			gate:           "conditions:\n  - metric: new_issues\n    op: \"<=\"\n    threshold: 0\n",
			wantCode:       exitRuntime,
			wantErr:        "quality gate has no verdict",
			wantMDHeading:  "❌ **Quality gate has no verdict** _(whole codebase)_",
			forbidMD:       []string{"Quality gate failed", "Quality gate passed"},
			wantMDRows:     "| `new_issues <= 0` | actual 0 | UNRESOLVED |\n",
			wantTextRows:   "  [UNRESOLVED] new_issues <= 0 (actual 0)\n",
			wantIncomplete: true,
			wantDecorGate:  "gate=FAILED",
		},
		{
			name:           "incomplete zero measured count against min one has no verdict",
			budgetBytes:    "64",
			gate:           "conditions:\n  - metric: new_issues\n    op: \">=\"\n    threshold: 1\n",
			wantCode:       exitRuntime,
			wantErr:        "quality gate has no verdict",
			wantMDHeading:  "❌ **Quality gate has no verdict** _(whole codebase)_",
			forbidMD:       []string{"Quality gate failed", "Quality gate passed"},
			wantMDRows:     "| `new_issues >= 1` | actual 0 | UNRESOLVED |\n",
			wantTextRows:   "  [UNRESOLVED] new_issues >= 1 (actual 0)\n",
			wantIncomplete: true,
			wantDecorGate:  "gate=FAILED",
		},
		{
			name:           "mixed settled failure and unresolved min one fails with one settled failure",
			budgetBytes:    "64",
			gate:           "conditions:\n  - metric: coverage\n    op: \">=\"\n    threshold: 80\n  - metric: new_issues\n    op: \">=\"\n    threshold: 1\n",
			wantCode:       exitGate,
			wantErr:        "quality gate FAILED: 1 condition(s) not met",
			wantMDHeading:  "❌ **Quality gate failed** _(whole codebase)_",
			forbidMD:       []string{"Quality gate has no verdict", "Quality gate passed"},
			wantMDRows:     "| `coverage >= 80` | no data | ❌ |\n| `new_issues >= 1` | actual 0 | UNRESOLVED |\n",
			wantTextRows:   "  [FAIL] coverage >= 80 (no data)\n  [UNRESOLVED] new_issues >= 1 (actual 0)\n",
			wantIncomplete: true,
			wantDecorGate:  "gate=FAILED",
		},
		{
			name:           "mixed unresolved max zero and settled failure fails with one settled failure",
			budgetBytes:    "64",
			gate:           "conditions:\n  - metric: new_issues\n    op: \"<=\"\n    threshold: 0\n  - metric: coverage\n    op: \">=\"\n    threshold: 80\n",
			wantCode:       exitGate,
			wantErr:        "quality gate FAILED: 1 condition(s) not met",
			wantMDHeading:  "❌ **Quality gate failed** _(whole codebase)_",
			forbidMD:       []string{"Quality gate has no verdict", "Quality gate passed"},
			wantMDRows:     "| `new_issues <= 0` | actual 0 | UNRESOLVED |\n| `coverage >= 80` | no data | ❌ |\n",
			wantTextRows:   "  [UNRESOLVED] new_issues <= 0 (actual 0)\n  [FAIL] coverage >= 80 (no data)\n",
			wantIncomplete: true,
			wantDecorGate:  "gate=FAILED",
		},
		{
			name:           "definitive pass on complete input",
			budgetBytes:    "4096",
			gate:           "conditions:\n  - metric: new_issues\n    op: \"<=\"\n    threshold: 0\n  - metric: reliability_rating\n    op: \"<=\"\n    threshold: 1\n",
			wantCode:       0,
			wantMDHeading:  "✅ **Quality gate passed** _(whole codebase)_",
			forbidMD:       []string{"Quality gate failed", "Quality gate has no verdict", "**Incomplete:**"},
			wantMDRows:     "| `new_issues <= 0` | actual 0 | ✅ |\n| `reliability_rating <= 1` | actual 1 | ✅ |\n",
			wantTextRows:   "  [PASS] new_issues <= 0 (actual 0)\n  [PASS] reliability_rating <= 1 (actual 1)\n",
			wantIncomplete: false,
			wantDecorGate:  "gate=PASSED",
		},
		{
			name:           "definitive pass on capped input when unaffected by static analysis",
			budgetBytes:    "64",
			gate:           "conditions:\n  - metric: reliability_rating\n    op: \"<=\"\n    threshold: 1\n",
			wantCode:       0,
			wantMDHeading:  "✅ **Quality gate passed** _(whole codebase)_",
			forbidMD:       []string{"Quality gate failed", "Quality gate has no verdict"},
			wantMDRows:     "| `reliability_rating <= 1` | actual 1 | ✅ |\n",
			wantTextRows:   "  [PASS] reliability_rating <= 1 (actual 1)\n",
			wantIncomplete: true,
			wantDecorGate:  "gate=PASSED",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			clearPRDecorationCIEnv(t)
			t.Setenv("SYNAPSE_SAST_SOURCE_BUDGET_BYTES", tc.budgetBytes)
			t.Setenv("GITLAB_CI", "true")
			t.Setenv("CI_MERGE_REQUEST_IID", "17")
			t.Setenv("CI_MERGE_REQUEST_TARGET_BRANCH_NAME", "main")
			t.Setenv("CI_PROJECT_PATH", "acme/widget")
			t.Setenv("CI_MERGE_REQUEST_SOURCE_BRANCH_SHA", "head-sha")

			gatePath := writeGate(t, tc.gate)
			for _, format := range []string{"markdown", "text"} {
				t.Run(format, func(t *testing.T) {
					out, err := captureStdout(t, func() error {
						return runGate([]string{dir, "--gate", gatePath, "--format", format, "--decorate", "--dry-run"})
					})
					if tc.wantCode == 0 {
						if err != nil {
							t.Fatalf("gate (%s): unexpected err=%v", format, err)
						}
					} else {
						if err == nil || exitCodeFor(err) != tc.wantCode || !strings.Contains(err.Error(), tc.wantErr) {
							t.Fatalf("gate (%s) err=%v (exit %d), want exit %d containing %q", format, err, exitCodeFor(err), tc.wantCode, tc.wantErr)
						}
					}
					if !strings.Contains(out, "[decorate dry-run]") || !strings.Contains(out, tc.wantDecorGate) {
						t.Errorf("gate (%s) decoration output missing %q:\n%s", format, tc.wantDecorGate, out)
					}
					if format == "markdown" {
						if !strings.Contains(out, tc.wantMDHeading) {
							t.Errorf("markdown missing heading %q:\n%s", tc.wantMDHeading, out)
						}
						for _, bad := range tc.forbidMD {
							if strings.Contains(out, bad) {
								t.Errorf("markdown must not contain %q:\n%s", bad, out)
							}
						}
						if !strings.Contains(out, tc.wantMDRows) {
							t.Errorf("markdown missing rows in order %q:\n%s", tc.wantMDRows, out)
						}
						if tc.wantIncomplete != strings.Contains(out, "**Incomplete:**") {
							t.Errorf("markdown incomplete notice=%v, want %v:\n%s", strings.Contains(out, "**Incomplete:**"), tc.wantIncomplete, out)
						}
					} else {
						if !strings.Contains(out, tc.wantTextRows) {
							t.Errorf("text missing rows in order %q:\n%s", tc.wantTextRows, out)
						}
						hasCapNote := strings.Contains(out, "  ! static analysis stopped at a safety cap")
						if tc.wantIncomplete != hasCapNote {
							t.Errorf("text incomplete notice=%v, want %v:\n%s", hasCapNote, tc.wantIncomplete, out)
						}
						hasPassedLine := strings.Contains(out, "  quality gate PASSED")
						if (tc.wantCode == 0) != hasPassedLine {
							t.Errorf("text PASSED line=%v, want %v:\n%s", hasPassedLine, tc.wantCode == 0, out)
						}
					}
				})
			}
		})
	}
}

func TestRatingOverCappedStaticAnalysis(t *testing.T) {
	dir := writeCappedTree(t)
	cases := []struct {
		name     string
		args     []string
		wantCode int
		wantErr  string
	}{
		{"a grade the missed findings could lower has no verdict", []string{"--fail-below", "C"}, exitRuntime, "no verdict for --fail-below C"},
		{"a grade already below the bar fails", []string{"--fail-below", "B"}, exitGate, "a health grade is below B"},
		{"no grade lies below E, so --fail-below E passes on a best case", []string{"--fail-below", "E"}, 0, ""},
		{"without a bar the grade is printed as a best case", nil, 0, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			out, err := captureStdout(t, func() error { return runRating(append([]string{dir}, tc.args...)) })
			if tc.wantCode == 0 {
				if err != nil {
					t.Fatalf("rating: %v", err)
				}
			} else if err == nil || exitCodeFor(err) != tc.wantCode || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("rating err=%v (exit %d), want exit %d containing %q", err, exitCodeFor(err), tc.wantCode, tc.wantErr)
			}
			if !strings.Contains(out, "security:        C or worse") {
				t.Errorf("rating does not mark the security grade as a best case:\n%s", out)
			}
		})
	}
}

func TestRatingJSONOverCappedStaticAnalysis(t *testing.T) {
	dir := writeCappedTree(t)
	out, err := captureStdout(t, func() error { return runRating([]string{dir, "--json"}) })
	if err != nil {
		t.Fatalf("rating: %v", err)
	}
	var doc map[string]any
	if err := json.Unmarshal([]byte(out), &doc); err != nil {
		t.Fatalf("decode %q: %v", out, err)
	}
	if doc["security"] != "C" || doc["security_best_case"] != true || doc["incomplete_reason"] != "static_analysis_capped" {
		t.Errorf("rating JSON = %v, want security C marked as a best case", doc)
	}
}

func TestRatingJSONOverCompleteStaticAnalysisHasNoIncompleteFields(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "a.go"), []byte("package x\n\nimport \"crypto/md5\"\n\nvar _ = md5.New()\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	out, err := captureStdout(t, func() error { return runRating([]string{dir, "--json"}) })
	if err != nil {
		t.Fatalf("rating: %v", err)
	}
	if strings.Contains(out, "security_best_case") || strings.Contains(out, "incomplete_reason") {
		t.Errorf("a complete analysis must not carry the incomplete fields:\n%s", out)
	}
}

// total_critical is whole-codebase. The snapshot must carry it even at zero, and a critical finding outside
// the new-code scope still counts, so `total_critical <= 0` cannot pass on an absent counter. Its failure is
// settled under a cap, because findings the capped analysis missed can only raise the count.
func TestSnapshotCountsWholeTreeCriticals(t *testing.T) {
	critical := finding.Finding{Kind: finding.KindSAST, Severity: shared.SeverityCritical, RuleKey: "c"}
	medium := finding.Finding{Kind: finding.KindSAST, Severity: shared.SeverityMedium, RuleKey: "m"}
	gate := qualitygate.Gate{Conditions: []qualitygate.Condition{{Metric: qualitygate.MetricTotalCritical, Op: qualitygate.OpLE, Threshold: 0}}}
	cases := []struct {
		name        string
		all, scoped []finding.Finding
		wantTotal   float64
		wantNew     float64
		wantPassed  bool
	}{
		{name: "clean tree", wantPassed: true},
		{name: "one critical in scope", all: []finding.Finding{critical}, scoped: []finding.Finding{critical},
			wantTotal: 1, wantNew: 1},
		{name: "critical outside the new-code scope", all: []finding.Finding{critical, medium}, scoped: []finding.Finding{medium},
			wantTotal: 1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			snap := buildSnapshot(tc.all, tc.scoped, rating.Report{}, 0)
			total, present := snap[qualitygate.MetricTotalCritical]
			if !present || total != tc.wantTotal {
				t.Fatalf("total_critical = %v (present %v), want %v", total, present, tc.wantTotal)
			}
			if got := snap[qualitygate.MetricNewCritical]; got != tc.wantNew {
				t.Fatalf("new_critical = %v, want %v from the scoped findings", got, tc.wantNew)
			}
			result := qualitygate.Evaluate(gate, snap)
			if result.Passed != tc.wantPassed {
				t.Fatalf("complete analysis: gate passed = %v, want %v", result.Passed, tc.wantPassed)
			}
			capped := assessCappedGate(result)
			switch {
			case !tc.wantPassed && (capped.noVerdict() || capped.settledFailures != 1):
				t.Fatalf("capped analysis: verdict %+v, want one settled failure", capped)
			case tc.wantPassed && !capped.noVerdict():
				t.Fatalf("capped analysis: a pass the missed findings could undo must have no verdict, got %+v", capped)
			}
		})
	}
}

// A new-code-scoped analysis without a cap leaves only whole-codebase conditions open: the new_* counts
// are defined over the change and exact, while total_critical misses everything outside it.
func TestAssessGateScopedToNewCode(t *testing.T) {
	cond := func(metric string, actual float64, passed bool) qualitygate.ConditionResult {
		return qualitygate.ConditionResult{Condition: qualitygate.Condition{Metric: metric, Op: qualitygate.OpLE, Threshold: 0}, Actual: actual, Passed: passed}
	}
	cases := []struct {
		name        string
		results     []qualitygate.ConditionResult
		wantOpen    int
		wantSettled int
		wantNoVerd  bool
	}{
		{name: "a passed new_critical is settled", results: []qualitygate.ConditionResult{cond(qualitygate.MetricNewCritical, 0, true)}},
		{name: "a passed total_critical is open", results: []qualitygate.ConditionResult{cond(qualitygate.MetricTotalCritical, 0, true)},
			wantOpen: 1, wantNoVerd: true},
		{name: "a failed total_critical is settled", results: []qualitygate.ConditionResult{cond(qualitygate.MetricTotalCritical, 1, false)},
			wantSettled: 1},
		{name: "a failed new_critical decides over an open total", results: []qualitygate.ConditionResult{
			cond(qualitygate.MetricNewCritical, 1, false), cond(qualitygate.MetricTotalCritical, 0, true)}, wantOpen: 1, wantSettled: 1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			v := assessGate(qualitygate.Result{Results: tc.results}, false, true)
			if len(v.unsettled) != tc.wantOpen || v.settledFailures != tc.wantSettled || v.noVerdict() != tc.wantNoVerd {
				t.Fatalf("verdict %+v, want %d open, %d settled failures, no verdict %v", v, tc.wantOpen, tc.wantSettled, tc.wantNoVerd)
			}
			if v.noVerdict() && !strings.Contains(cappedGateNoVerdict(v).Error(), "without --new-code-only") {
				t.Fatalf("no-verdict error does not point at the scope: %v", cappedGateNoVerdict(v))
			}
		})
	}
}

// A capped and new-code-scoped analysis with an open whole-codebase condition needs both recovery actions:
// completing the analysis decides the capped new_* conditions, and only a run without --new-code-only
// decides total_critical. Without an open whole-codebase condition, the scope action is not offered.
func TestCappedScopedNoVerdictNamesBothActions(t *testing.T) {
	cond := func(metric string) qualitygate.ConditionResult {
		return qualitygate.ConditionResult{Condition: qualitygate.Condition{Metric: metric, Op: qualitygate.OpLE, Threshold: 0}, Passed: true}
	}
	cases := []struct {
		name      string
		results   []qualitygate.ConditionResult
		wantScope bool
	}{
		{name: "open total_critical", results: []qualitygate.ConditionResult{
			cond(qualitygate.MetricNewCritical), cond(qualitygate.MetricTotalCritical)}, wantScope: true},
		{name: "only new-code conditions open", results: []qualitygate.ConditionResult{cond(qualitygate.MetricNewCritical)}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			v := assessGate(qualitygate.Result{Results: tc.results}, true, true)
			if !v.noVerdict() {
				t.Fatalf("verdict %+v, want no verdict", v)
			}
			msg := cappedGateNoVerdict(v).Error()
			if !strings.Contains(msg, "SYNAPSE_SAST_SOURCE_BUDGET_BYTES") {
				t.Fatalf("no-verdict error lacks the cap action: %s", msg)
			}
			if got := strings.Contains(msg, "without --new-code-only"); got != tc.wantScope {
				t.Fatalf("scope action offered = %v, want %v: %s", got, tc.wantScope, msg)
			}
			if tc.wantScope && !strings.Contains(msg, "(total_critical <= 0)") {
				t.Fatalf("no-verdict error does not name the whole-codebase condition: %s", msg)
			}
		})
	}
}

func TestGateReportUnresolvedConditions(t *testing.T) {
	openFail := qualitygate.ConditionResult{Condition: qualitygate.Condition{Metric: qualitygate.MetricTotalCritical, Op: qualitygate.OpGE, Threshold: 1}}
	openPass := qualitygate.ConditionResult{Condition: qualitygate.Condition{Metric: qualitygate.MetricTotalCritical, Op: qualitygate.OpLE}, Passed: true}
	settled := qualitygate.ConditionResult{Condition: qualitygate.Condition{Metric: qualitygate.MetricNewCritical, Op: qualitygate.OpLE}, Actual: 1}
	for _, tc := range []struct {
		name         string
		rows         []qualitygate.ConditionResult
		wantFailures int
	}{
		{"provisional failure", []qualitygate.ConditionResult{openFail}, 0},
		{"provisional pass", []qualitygate.ConditionResult{openPass}, 0},
		{"one conclusive failure", []qualitygate.ConditionResult{openFail, settled}, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			result := qualitygate.Result{Results: tc.rows}
			v := assessGate(result, false, true)
			if got := v.conditionMark(tc.rows[0]); got != "UNRESOLVED" {
				t.Errorf("condition mark = %q, want UNRESOLVED", got)
			}
			md := qualitygate.RenderMarkdownWithUnresolved("changed lines", rating.Report{}, "0.0%", "n/a", result, qualitygate.DecisionNoVerdict, v.conditionOpen)
			if got := strings.Count(md, "| ❌ |"); got != tc.wantFailures || !strings.Contains(md, "| `"+tc.rows[0].Condition.String()+"` | actual 0 | UNRESOLVED |") {
				t.Errorf("want the open condition unresolved and %d failed rows, got %s", tc.wantFailures, md)
			}
			err := v.failure()
			if tc.wantFailures == 0 {
				if exitCodeFor(err) != exitRuntime || !strings.Contains(err.Error(), "no verdict") {
					t.Errorf("want no verdict with exit 3, got %v", err)
				}
			} else if exitCodeFor(err) != exitGate || err.Error() != "quality gate FAILED: 1 condition(s) not met" {
				t.Errorf("want one failure with exit 1, got %v", err)
			}
		})
	}
}
