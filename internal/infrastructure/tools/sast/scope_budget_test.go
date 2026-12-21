package sast

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

// lineScope is a FindingScope over explicit file:line pairs.
type lineScope map[string]map[int]bool

func (s lineScope) IncludesFile(rel string) bool { _, ok := s[rel]; return ok }

func (s lineScope) IncludesLine(rel string, line int) bool { return s[rel][line] }

// writeWeakHashFile writes a Go file with n weak-hash calls on lines 5..4+n.
func writeWeakHashFile(t *testing.T, dir, name string, n int) {
	t.Helper()
	var src strings.Builder
	src.WriteString("package x\n\nimport \"crypto/md5\"\n\n")
	for i := 0; i < n; i++ {
		src.WriteString("var _ = md5.New()\n")
	}
	if err := os.WriteFile(filepath.Join(dir, name), []byte(src.String()), 0o600); err != nil {
		t.Fatal(err)
	}
}

// countRule counts findings in file. Each weak-hash call matches two rules and the import one, so the
// scope tests count lines: distinctLines.
func countRule(findings []ports.SASTRawFinding, file string) int {
	n := 0
	for _, f := range findings {
		if f.File == file {
			n++
		}
	}
	return n
}

// distinctLines counts the lines of file that hold a finding.
func distinctLines(findings []ports.SASTRawFinding, file string) int {
	lines := map[int]bool{}
	for _, f := range findings {
		if f.File == file {
			lines[f.Line] = true
		}
	}
	return len(lines)
}

func TestScopedAnalysisCountsOnlyInScopeFindings(t *testing.T) {
	dir := t.TempDir()
	writeWeakHashFile(t, dir, "backlog.go", 80) // overflows the per-file share on its own
	writeWeakHashFile(t, dir, "change.go", 3)   // lines 5..7

	whole, err := New().AnalyzeSourceReport(context.Background(), dir)
	if err != nil {
		t.Fatal(err)
	}
	if !whole.Truncated {
		t.Fatalf("precondition: the unscoped analysis must hit the per-file cap on the backlog")
	}

	cases := []struct {
		name          string
		scope         lineScope
		wantChange    int
		wantBacklog   int
		wantTruncated bool
	}{
		{"change only", lineScope{"change.go": {5: true, 6: true, 7: true}}, 3, 0, false},
		{"one changed line", lineScope{"change.go": {6: true}}, 1, 0, false},
		{"a changed line in the backlog is kept", lineScope{"backlog.go": {10: true}, "change.go": {5: true}}, 1, 1, false},
		{"no changed line holds a finding", lineScope{"change.go": {1: true}}, 0, 0, false},
		// Two rules match each call, so the per-file security share of 50 holds 25 lines.
		{"a scope wider than the share still reports the cap", lineScope{"backlog.go": allLines(5, 84)}, 0, maxFindingsPerFile / 2, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rep, err := New().WithScope(tc.scope).AnalyzeSourceReport(context.Background(), dir)
			if err != nil {
				t.Fatal(err)
			}
			if got := distinctLines(rep.Findings, "change.go"); got != tc.wantChange {
				t.Errorf("change.go lines with findings = %d, want %d", got, tc.wantChange)
			}
			if got := distinctLines(rep.Findings, "backlog.go"); got != tc.wantBacklog {
				t.Errorf("backlog.go lines with findings = %d, want %d", got, tc.wantBacklog)
			}
			if rep.Truncated != tc.wantTruncated {
				t.Errorf("Truncated = %v, want %v", rep.Truncated, tc.wantTruncated)
			}
		})
	}
}

func allLines(from, to int) map[int]bool {
	m := make(map[int]bool, to-from+1)
	for l := from; l <= to; l++ {
		m[l] = true
	}
	return m
}

func TestWithScopeLeavesTheReceiverUnscoped(t *testing.T) {
	dir := t.TempDir()
	writeWeakHashFile(t, dir, "a.go", 2)
	base := New()
	_ = base.WithScope(lineScope{})
	rep, err := base.AnalyzeSourceReport(context.Background(), dir)
	if err != nil {
		t.Fatal(err)
	}
	// The import line and both calls.
	if got := distinctLines(rep.Findings, "a.go"); got != 3 {
		t.Fatalf("WithScope changed the receiver: got %d lines with findings, want 3", got)
	}
}

// A long line is skipped; it can only hide a finding on itself, so outside the scope it does not make the
// scoped result a lower bound.
func TestScopedAnalysisIgnoresSkippedLinesOutsideScope(t *testing.T) {
	dir := t.TempDir()
	src := "package x\n\nimport \"crypto/md5\"\n\nvar _ = md5.New()\nvar long = \"" + strings.Repeat("a", maxLineBytes+10) + "\"\n"
	if err := os.WriteFile(filepath.Join(dir, "a.go"), []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name          string
		scope         lineScope
		wantTruncated bool
	}{
		{"skipped line outside the scope", lineScope{"a.go": {5: true}}, false},
		{"skipped line inside the scope", lineScope{"a.go": {5: true, 6: true}}, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rep, err := New().WithScope(tc.scope).AnalyzeSourceReport(context.Background(), dir)
			if err != nil {
				t.Fatal(err)
			}
			if rep.Truncated != tc.wantTruncated {
				t.Errorf("Truncated = %v, want %v", rep.Truncated, tc.wantTruncated)
			}
		})
	}
}

// A file the source budget could not retain is a gap only when it is inside the scope.
func TestScopedAnalysisIgnoresUnretainedFilesOutsideScope(t *testing.T) {
	dir := t.TempDir()
	writeWeakHashFile(t, dir, "a.go", 1)
	writeWeakHashFile(t, dir, "b.go", 1)
	info, err := os.Stat(filepath.Join(dir, "a.go"))
	if err != nil {
		t.Fatal(err)
	}
	// Room for one file only: a.go is walked first and retained, b.go is not.
	budget := info.Size() + 8
	cases := []struct {
		name          string
		scope         lineScope
		wantTruncated bool
	}{
		{"unretained file outside the scope", lineScope{"a.go": {5: true}}, false},
		{"unretained file inside the scope", lineScope{"a.go": {5: true}, "b.go": {5: true}}, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rep, err := New().WithSourceBudget(budget).WithScope(tc.scope).AnalyzeSourceReport(context.Background(), dir)
			if err != nil {
				t.Fatal(err)
			}
			if rep.UnscannedFiles != 1 {
				t.Fatalf("precondition: UnscannedFiles = %d, want 1", rep.UnscannedFiles)
			}
			if rep.Truncated != tc.wantTruncated {
				t.Errorf("Truncated = %v, want %v", rep.Truncated, tc.wantTruncated)
			}
		})
	}
}

func TestWithFindingBudget(t *testing.T) {
	cases := []struct {
		name    string
		budget  ports.SASTFindingBudget
		wantErr bool
	}{
		{"defaults", ports.DefaultSASTFindingBudget(), false},
		{"smallest", ports.SASTFindingBudget{Total: 1, PerFile: 1}, false},
		{"largest", ports.SASTFindingBudget{Total: ports.MaxSASTFindings, PerFile: ports.MaxSASTFindings}, false},
		{"zero total", ports.SASTFindingBudget{Total: 0, PerFile: 1}, true},
		{"total past the bound", ports.SASTFindingBudget{Total: ports.MaxSASTFindings + 1, PerFile: 50}, true},
		{"zero per file", ports.SASTFindingBudget{Total: 500, PerFile: 0}, true},
		{"per file past the total", ports.SASTFindingBudget{Total: 100, PerFile: 101}, true},
		{"negative", ports.SASTFindingBudget{Total: -1, PerFile: -1}, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			a, err := New().WithFindingBudget(tc.budget)
			if (err != nil) != tc.wantErr {
				t.Fatalf("WithFindingBudget(%+v) err = %v, wantErr %v", tc.budget, err, tc.wantErr)
			}
			if err == nil && a.findings() != tc.budget {
				t.Errorf("budget = %+v, want %+v", a.findings(), tc.budget)
			}
		})
	}
}

func TestConfiguredFindingBudgetBindsTheAnalysis(t *testing.T) {
	dir := t.TempDir()
	writeWeakHashFile(t, dir, "a.go", 20) // 41 security findings: two per call plus the import
	cases := []struct {
		name          string
		budget        ports.SASTFindingBudget
		want          int
		wantTruncated bool
	}{
		{"default share holds all 41", ports.DefaultSASTFindingBudget(), 41, false},
		{"per-file share of 10", ports.SASTFindingBudget{Total: 500, PerFile: 10}, 10, true},
		{"whole-report cap of 5", ports.SASTFindingBudget{Total: 5, PerFile: 5}, 5, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			a, err := New().WithFindingBudget(tc.budget)
			if err != nil {
				t.Fatal(err)
			}
			rep, err := a.AnalyzeSourceReport(context.Background(), dir)
			if err != nil {
				t.Fatal(err)
			}
			if got := countRule(rep.Findings, "a.go"); got != tc.want || rep.Truncated != tc.wantTruncated {
				t.Errorf("findings = %d truncated = %v, want %d and %v", got, rep.Truncated, tc.want, tc.wantTruncated)
			}
		})
	}
}
