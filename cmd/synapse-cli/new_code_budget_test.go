package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
	scauc "github.com/KKloudTarus/synapse-ce/internal/usecase/sca"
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

// TestNewCodeGateIgnoresBacklogOverTheFindingBudget: the backlog file alone overflows the per-file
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

// TestWholeCodebaseGateStillReportsTheCap keeps the capped-analysis verdict for an unscoped run: without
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

// newCodeRepo commits base, then commits change on top of it, with the same isolated git identity as
// newCodeBacklogRepo. A file only in base is outside the change.
func newCodeRepo(t *testing.T, base, change map[string]string) string {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not available")
	}
	root := t.TempDir()
	commit := func(msg string, files map[string]string) {
		t.Helper()
		for name, content := range files {
			full := filepath.Join(root, filepath.FromSlash(name))
			if err := os.MkdirAll(filepath.Dir(full), 0o750); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(full, []byte(content), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		for _, args := range [][]string{{"add", "."}, {"commit", "-q", "-m", msg}} {
			cmd := exec.Command("git", append([]string{"-C", root}, args...)...)
			cmd.Env = append(os.Environ(), "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_SYSTEM=/dev/null", "GIT_CONFIG_NOSYSTEM=1",
				"GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@example.com", "GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@example.com")
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("git %s: %v\n%s", strings.Join(args, " "), err, out)
			}
		}
	}
	cmd := exec.Command("git", "-C", root, "init", "-q", "-b", "main")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git init: %v\n%s", err, out)
	}
	commit("base", base)
	commit("change", change)
	return root
}

// TestNewCodeGateWithholdsWholeTreeTotals: total_critical is defined over the whole codebase, and a
// --new-code-only run reads only the changed lines, so it cannot see a critical finding outside the change.
// A pass on `total_critical <= 0` is then unearned and the gate has no verdict; a failure still stands. The
// same tree without --new-code-only counts the finding outside the change and fails.
func TestNewCodeGateWithholdsWholeTreeTotals(t *testing.T) {
	const gate = "conditions:\n  - metric: total_critical\n    op: \"<=\"\n    threshold: 0\n"
	keyFile := "package app\n\nconst key = \"AKIA" + strings.Repeat("Q", 16) + "\"\n" // fake AKIA-format id, not a credential
	base := map[string]string{
		"go.mod":  "module example.com/acme/app\n\ngo 1.27\n",
		"calc.go": "package app\n\nfunc Add(a, b int) int {\n\treturn a + b\n}\n",
	}
	withKey := map[string]string{"key.go": keyFile}
	for name, content := range base {
		withKey[name] = content
	}
	cases := []struct {
		name     string
		base     map[string]string
		change   map[string]string
		newCode  bool
		wantCode int // 0 for a pass
		wantErr  string
	}{
		{
			name:     "a clean change over a critical outside it has no verdict",
			base:     withKey,
			change:   map[string]string{"calc.go": cleanChange},
			newCode:  true,
			wantCode: exitRuntime,
			wantErr:  "quality gate has no verdict",
		},
		{
			name:     "a clean change over a clean tree still has no verdict",
			base:     base,
			change:   map[string]string{"calc.go": cleanChange},
			newCode:  true,
			wantCode: exitRuntime,
			wantErr:  "quality gate has no verdict",
		},
		{
			name:     "a change that adds a critical fails",
			base:     base,
			change:   map[string]string{"key.go": keyFile},
			newCode:  true,
			wantCode: exitGate,
			wantErr:  "quality gate FAILED",
		},
		{
			name:     "the whole tree counts the critical outside the change",
			base:     withKey,
			change:   map[string]string{"calc.go": cleanChange},
			wantCode: exitGate,
			wantErr:  "quality gate FAILED",
		},
		{
			name:   "the whole tree passes when it is clean",
			base:   base,
			change: map[string]string{"calc.go": cleanChange},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			root := newCodeRepo(t, tc.base, tc.change)
			args := []string{root, "--gate", writeGate(t, gate)}
			if tc.newCode {
				args = append(args, "--new-code-only", "--base", "HEAD~1")
			}
			out, err := captureStdout(t, func() error { return runGate(args) })
			if tc.newCode != strings.Contains(out, "--new-code-only limits static analysis to the changed lines") {
				t.Errorf("scoped run %v, but the whole-codebase note printed %v:\n%s", tc.newCode, !tc.newCode, out)
			}
			if tc.wantCode == 0 {
				if err != nil {
					t.Fatalf("gate: %v\n%s", err, out)
				}
				return
			}
			if err == nil || exitCodeFor(err) != tc.wantCode || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("gate err=%v (exit %d), want exit %d containing %q\n%s", err, exitCodeFor(err), tc.wantCode, tc.wantErr, out)
			}
			if strings.Contains(out, "quality gate PASSED") {
				t.Errorf("gate printed PASSED without a verdict:\n%s", out)
			}
		})
	}
}

// TestInvalidFindingBudgetIsUsageBeforeTheTarget: an out-of-range finding budget and a malformed typed
// setting are invalid invocations (exit 2) even when the target does not exist, because both are checked
// before the target is read. Each case sets only one invalid value, so the two checks are exercised
// separately; a malformed budget would otherwise run on the default.
func TestInvalidFindingBudgetIsUsageBeforeTheTarget(t *testing.T) {
	cases := []struct {
		name, budget, leaderTerm string
		want                     []string
	}{
		{name: "out-of-range finding budget", budget: "-1", want: []string{"whole-report finding budget"}},
		{name: "malformed finding budget", budget: "lots", want: []string{"malformed setting", "SYNAPSE_SAST_MAX_FINDINGS"}},
		{name: "malformed typed setting", leaderTerm: "soon", want: []string{"malformed setting", "SYNAPSE_LEADER_TERM"}},
	}
	missing := filepath.Join(t.TempDir(), "does-not-exist")
	for _, tc := range cases {
		for name, cmd := range map[string]func() error{
			"gate":   func() error { return runGate([]string{missing}) },
			"rating": func() error { return runRating([]string{missing}) },
		} {
			t.Run(tc.name+"/"+name, func(t *testing.T) {
				t.Setenv("SYNAPSE_SAST_MAX_FINDINGS", tc.budget)
				t.Setenv("SYNAPSE_SAST_MAX_FINDINGS_PER_FILE", "")
				t.Setenv("SYNAPSE_LEADER_TERM", tc.leaderTerm)
				_, err := captureStdout(t, cmd)
				if err == nil || exitCodeFor(err) != exitUsage {
					t.Fatalf("%s err=%v (exit %d), want usage exit %d", name, err, exitCodeFor(err), exitUsage)
				}
				for _, w := range tc.want {
					if !strings.Contains(err.Error(), w) {
						t.Errorf("%s err=%q, want it to mention %q", name, err, w)
					}
				}
			})
		}
	}
}

// TestScanRejectsInvalidSettingsBeforeSetup: scan checks a malformed typed setting and an out-of-range
// finding budget at startup, before it connects to the configured database or reads the target. Each case
// sets only one invalid value, so the two checks are exercised separately. The DSN points at a closed local
// port, so a check that ran after the database connection would surface as that runtime failure (exit 3).
// The typed-setting check is unconditional, so it also fires with static analysis disabled.
func TestScanRejectsInvalidSettingsBeforeSetup(t *testing.T) {
	cases := []struct {
		name       string
		sast       string
		budget     string
		leaderTerm string
		want       []string
	}{
		{
			name:   "out-of-range finding budget",
			sast:   "true",
			budget: "-1",
			want:   []string{"SYNAPSE_SAST_MAX_FINDINGS"},
		},
		{
			name:       "malformed typed setting",
			sast:       "true",
			leaderTerm: "soon",
			want:       []string{"malformed setting", "SYNAPSE_LEADER_TERM"},
		},
		{
			name:       "malformed typed setting with static analysis disabled",
			sast:       "false",
			leaderTerm: "soon",
			want:       []string{"malformed setting", "SYNAPSE_LEADER_TERM"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("SYNAPSE_SAST_ENABLED", tc.sast)
			t.Setenv("SYNAPSE_SAST_MAX_FINDINGS", tc.budget)
			t.Setenv("SYNAPSE_SAST_MAX_FINDINGS_PER_FILE", "")
			t.Setenv("SYNAPSE_LEADER_TERM", tc.leaderTerm)
			t.Setenv("SYNAPSE_DB_DSN", "postgres://synapse@127.0.0.1:1/none?sslmode=disable&connect_timeout=1")
			missing := filepath.Join(t.TempDir(), "does-not-exist")
			_, err := captureStdout(t, func() error {
				return run(missing, shared.SeverityHigh, scauc.ScanModeFull, "", "", "", false, false, false, "", ports.ImagePin{}, true, false, false, "", false, false, false, false, false, pushTarget{})
			})
			if err == nil || exitCodeFor(err) != exitUsage {
				t.Fatalf("scan err=%v (exit %d), want usage exit %d", err, exitCodeFor(err), exitUsage)
			}
			for _, w := range tc.want {
				if !strings.Contains(err.Error(), w) {
					t.Errorf("scan err=%q, want it to mention %q", err, w)
				}
			}
		})
	}
}
