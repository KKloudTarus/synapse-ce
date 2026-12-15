package main

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/domain/qualitygate"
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
	if strings.Contains(out, "Quality gate passed") || !strings.Contains(out, "**Incomplete:**") {
		t.Errorf("markdown summary reads as passed or omits the cap:\n%s", out)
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
