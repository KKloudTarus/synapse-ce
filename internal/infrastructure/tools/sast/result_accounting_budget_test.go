package sast

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

func writeCleanGoFile(t *testing.T, dir, name string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, name), []byte("package x\n"), 0o600); err != nil {
		t.Fatal(err)
	}
}

// A configured finding budget is the limit a report must disclose; the default cap was always reported.
func TestResultAccountingReportsConfiguredBudgetLimit(t *testing.T) {
	t.Run("smaller budget zero results", func(t *testing.T) {
		dir := t.TempDir()
		writeCleanGoFile(t, dir, "clean.go")
		a, err := New().WithFindingBudget(ports.SASTFindingBudget{Total: 5, PerFile: 5})
		if err != nil {
			t.Fatal(err)
		}
		rep, err := a.AnalyzeSourceReport(context.Background(), dir)
		if err != nil {
			t.Fatal(err)
		}
		if rep.FindingLimit != 5 || len(rep.Findings) != 0 || rep.OmittedFindings != 0 || !rep.OmissionsExact || rep.Truncated {
			t.Fatalf("zero result accounting = %+v, want limit 5 exact complete and no truncation", rep)
		}
	})

	t.Run("smaller budget exact limit", func(t *testing.T) {
		dir := t.TempDir()
		writeWeakHashFile(t, dir, "exact.go", 2) // import plus two calls: 5 findings
		a, err := New().WithFindingBudget(ports.SASTFindingBudget{Total: 5, PerFile: 5})
		if err != nil {
			t.Fatal(err)
		}
		rep, err := a.AnalyzeSourceReport(context.Background(), dir)
		if err != nil {
			t.Fatal(err)
		}
		if rep.FindingLimit != 5 || len(rep.Findings) != 5 || rep.OmittedFindings != 0 || !rep.OmissionsExact || rep.Truncated {
			t.Fatalf("exact limit accounting = %+v, want limit 5 with 5 findings exact and complete", rep)
		}
	})

	t.Run("smaller budget over limit", func(t *testing.T) {
		dir := t.TempDir()
		writeWeakHashFile(t, dir, "a.go", 2)
		writeWeakHashFile(t, dir, "b.go", 2)
		a, err := New().WithFindingBudget(ports.SASTFindingBudget{Total: 5, PerFile: 5})
		if err != nil {
			t.Fatal(err)
		}
		rep, err := a.AnalyzeSourceReport(context.Background(), dir)
		if err != nil {
			t.Fatal(err)
		}
		if rep.FindingLimit != 5 || len(rep.Findings) != 5 || rep.NotEvaluatedFiles == 0 || !rep.Truncated || rep.OmissionsExact {
			t.Fatalf("over limit accounting = %+v, want limit 5 truncated with unevaluated files and inexact omissions", rep)
		}
		again, err := a.AnalyzeSourceReport(context.Background(), dir)
		if err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(rep.Findings, again.Findings) {
			t.Fatal("repeated over-limit scan changed finding ordering")
		}
	})

	t.Run("larger budget under limit", func(t *testing.T) {
		dir := t.TempDir()
		for _, name := range []string{"a.go", "b.go", "c.go", "d.go", "e.go", "f.go", "g.go", "h.go", "i.go", "j.go"} {
			writeWeakHashFile(t, dir, name, 27) // 55 findings each, 550 total
		}
		a, err := New().WithFindingBudget(ports.SASTFindingBudget{Total: 600, PerFile: 60})
		if err != nil {
			t.Fatal(err)
		}
		rep, err := a.AnalyzeSourceReport(context.Background(), dir)
		if err != nil {
			t.Fatal(err)
		}
		if rep.FindingLimit != 600 || len(rep.Findings) != 550 || rep.Truncated || !rep.OmissionsExact {
			t.Fatalf("larger budget accounting = %+v, want limit 600 with 550 findings complete", rep)
		}
	})
}

// Out-of-scope files retained for cross-file context are not evaluated inputs and must not be counted
// as unevaluated files.
func TestScopedResultAccountingCountsOnlyInScopeFiles(t *testing.T) {
	t.Run("zero findings with out-of-scope context", func(t *testing.T) {
		dir := t.TempDir()
		writeCleanGoFile(t, dir, "a.go")
		writeWeakHashFile(t, dir, "b.go", 2)
		writeWeakHashFile(t, dir, "c.go", 2)
		rep, err := New().WithScope(lineScope{"a.go": {5: true}}).AnalyzeSourceReport(context.Background(), dir)
		if err != nil {
			t.Fatal(err)
		}
		if rep.RetainedFiles != 1 || rep.EvaluatedFiles != 1 || rep.NotEvaluatedFiles != 0 || !rep.OmissionsExact || rep.Truncated {
			t.Fatalf("scoped accounting = %+v, want one edge retained and evaluated, none unevaluated", rep)
		}
	})

	t.Run("exact limit with out-of-scope context", func(t *testing.T) {
		dir := t.TempDir()
		writeWeakHashFile(t, dir, "a.go", 2)
		writeWeakHashFile(t, dir, "b.go", 2)
		writeWeakHashFile(t, dir, "c.go", 2)
		a, err := New().WithFindingBudget(ports.SASTFindingBudget{Total: 5, PerFile: 5})
		if err != nil {
			t.Fatal(err)
		}
		rep, err := a.WithScope(lineScope{"a.go": allLines(1, 20)}).AnalyzeSourceReport(context.Background(), dir)
		if err != nil {
			t.Fatal(err)
		}
		if rep.FindingLimit != 5 || rep.RetainedFiles != 1 || rep.EvaluatedFiles != 1 || rep.NotEvaluatedFiles != 0 || !rep.OmissionsExact || rep.Truncated {
			t.Fatalf("scoped exact limit accounting = %+v, want one in-scope file evaluated and complete", rep)
		}
	})

	t.Run("second in-scope file stopped by whole-report limit", func(t *testing.T) {
		dir := t.TempDir()
		writeWeakHashFile(t, dir, "a.go", 2)
		writeWeakHashFile(t, dir, "b.go", 2)
		writeWeakHashFile(t, dir, "c.go", 2)
		a, err := New().WithFindingBudget(ports.SASTFindingBudget{Total: 5, PerFile: 5})
		if err != nil {
			t.Fatal(err)
		}
		scope := lineScope{
			"a.go": allLines(1, 20),
			"b.go": allLines(1, 20),
		}
		rep, err := a.WithScope(scope).AnalyzeSourceReport(context.Background(), dir)
		if err != nil {
			t.Fatal(err)
		}
		if rep.FindingLimit != 5 || rep.RetainedFiles != 2 || rep.EvaluatedFiles != 1 || rep.NotEvaluatedFiles != 1 || rep.OmissionsExact || !rep.Truncated {
			t.Fatalf("scoped over limit accounting = %+v, want two in-scope retained, one evaluated, one not evaluated", rep)
		}
	})
}
