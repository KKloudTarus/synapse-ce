package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// newCodeBacklogRepo commits a file whose weak-hash calls fill the static analyzer's per-file finding share,
// then commits a change that touches only other lines. The backlog is not new code, so a Clean-as-You-Code
// gate must judge the change alone. changedSrc is the content of the changed file in the second commit; a
// non-empty appendToBacklog is added to the end of the backlog file in the same commit.
func newCodeBacklogRepo(t *testing.T, changedSrc, appendToBacklog string) string {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not available")
	}
	root := t.TempDir()
	write := func(name, content string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(root, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	git := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", root}, args...)...)
		cmd.Env = append(os.Environ(), "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_SYSTEM=/dev/null", "GIT_CONFIG_NOSYSTEM=1",
			"GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@example.com", "GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@example.com")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %s: %v\n%s", strings.Join(args, " "), err, out)
		}
	}
	var backlog strings.Builder
	backlog.WriteString("package app\n\nimport \"crypto/md5\"\n\n")
	for i := 0; i < 60; i++ {
		backlog.WriteString("var _ = md5.New()\n")
	}
	write("go.mod", "module example.com/acme/app\n\ngo 1.27\n")
	write("legacy.go", backlog.String())
	write("calc.go", "package app\n\nfunc Add(a, b int) int {\n\treturn a + b\n}\n")
	git("init", "-q", "-b", "main")
	git("add", ".")
	git("commit", "-q", "-m", "base")
	write("calc.go", changedSrc)
	if appendToBacklog != "" {
		write("legacy.go", backlog.String()+appendToBacklog)
	}
	git("add", ".")
	git("commit", "-q", "-m", "change")
	return root
}

const cleanChange = "package app\n\nfunc Add(a, b int) int {\n\treturn a + b\n}\n\nfunc Sub(a, b int) int {\n\treturn a - b\n}\n"

// TestNewCodeGateIgnoresBacklogOverTheFindingBudget is #2101: the backlog file alone overflows the per-file
// share, and before the fix the whole-tree analysis was capped before the new-code filter ran, so a clean
// change got "no verdict" (exit 3) on every run. Scoping the analysis to the changed lines first gives the
// change a real verdict, and a weakness the change itself introduces still fails it.
func TestNewCodeGateIgnoresBacklogOverTheFindingBudget(t *testing.T) {
	gate := "conditions:\n  - metric: new_critical\n    op: \"<=\"\n    threshold: 0\n  - metric: new_high\n    op: \"<=\"\n    threshold: 0\n  - metric: new_medium\n    op: \"<=\"\n    threshold: 0\n"
	cases := []struct {
		name     string
		change   string
		backlog  string // appended to the backlog file by the change
		wantCode int    // 0 for a pass
		wantErr  string
	}{
		{"a clean change passes", cleanChange, "", 0, ""},
		// The change edits the backlog file, so only the changed lines can be judged.
		{"a clean edit to the backlog file passes", cleanChange, "\nfunc Mul(a, b int) int { return a * b }\n", 0, ""},
		{
			name:     "a weakness in the change still fails",
			change:   "package app\n\nimport \"crypto/md5\"\n\nfunc Add(a, b int) int {\n\treturn a + b\n}\n\nvar _ = md5.New()\n",
			wantCode: exitGate,
			wantErr:  "quality gate FAILED",
		},
		{
			name:     "a weakness added to the backlog file still fails",
			change:   cleanChange,
			backlog:  "\nvar _ = md5.Sum(nil)\n",
			wantCode: exitGate,
			wantErr:  "quality gate FAILED",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			root := newCodeBacklogRepo(t, tc.change, tc.backlog)
			gatePath := writeGate(t, gate)
			out, err := captureStdout(t, func() error {
				return runGate([]string{root, "--new-code-only", "--base", "HEAD~1", "--gate", gatePath})
			})
			if strings.Contains(out, "static analysis stopped at a safety cap") {
				t.Errorf("the backlog outside the change capped the new-code analysis:\n%s", out)
			}
			if tc.wantCode == 0 {
				if err != nil {
					t.Fatalf("gate on a clean change over a backlog: %v\n%s", err, out)
				}
				return
			}
			if err == nil || exitCodeFor(err) != tc.wantCode || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("gate err=%v (exit %d), want exit %d containing %q\n%s", err, exitCodeFor(err), tc.wantCode, tc.wantErr, out)
			}
		})
	}
}

// TestWholeCodebaseGateStillReportsTheCap keeps the #2091 behaviour for an unscoped run: without
// --new-code-only every finding can move the verdict, so the capped backlog still leaves no verdict.
func TestWholeCodebaseGateStillReportsTheCap(t *testing.T) {
	root := newCodeBacklogRepo(t, cleanChange, "")
	gatePath := writeGate(t, "conditions:\n  - metric: new_critical\n    op: \"<=\"\n    threshold: 0\n")
	_, err := captureStdout(t, func() error { return runGate([]string{root, "--gate", gatePath}) })
	if err == nil || exitCodeFor(err) != exitRuntime {
		t.Fatalf("whole-codebase gate over a capped backlog: err=%v (exit %d), want no verdict", err, exitCodeFor(err))
	}
}

// TestSASTFindingBudgetSettings covers SYNAPSE_SAST_MAX_FINDINGS[_PER_FILE] on the CLI: a tighter budget
// binds the analysis, and an out-of-range one is an invalid invocation that analyzes nothing.
func TestSASTFindingBudgetSettings(t *testing.T) {
	gate := "conditions:\n  - metric: new_critical\n    op: \"<=\"\n    threshold: 0\n"
	cases := []struct {
		name     string
		total    string
		perFile  string
		wantCode int // 0 for a pass
		wantErr  string
	}{
		{"defaults hold the small tree", "", "", 0, ""},
		{"zero keeps the defaults", "0", "0", 0, ""},
		{"a per-file share of 2 caps it", "", "2", exitRuntime, "quality gate has no verdict"},
		{"a whole-report budget past the bound is refused", "2001", "", exitUsage, "SYNAPSE_SAST_MAX_FINDINGS"},
		{"a per-file share past the whole-report budget is refused", "10", "11", exitUsage, "per-file finding budget"},
		{"a negative budget is refused", "-1", "", exitUsage, "whole-report finding budget"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("SYNAPSE_SAST_MAX_FINDINGS", tc.total)
			t.Setenv("SYNAPSE_SAST_MAX_FINDINGS_PER_FILE", tc.perFile)
			dir := t.TempDir()
			src := "package x\n\nimport \"crypto/md5\"\n\nvar _ = md5.New()\nvar _ = md5.New()\n"
			if err := os.WriteFile(filepath.Join(dir, "a.go"), []byte(src), 0o600); err != nil {
				t.Fatal(err)
			}
			gatePath := writeGate(t, gate)
			_, err := captureStdout(t, func() error { return runGate([]string{dir, "--gate", gatePath}) })
			if tc.wantCode == 0 {
				if err != nil {
					t.Fatalf("gate: %v", err)
				}
				return
			}
			if err == nil || exitCodeFor(err) != tc.wantCode || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("gate err=%v (exit %d), want exit %d containing %q", err, exitCodeFor(err), tc.wantCode, tc.wantErr)
			}
		})
	}
}
