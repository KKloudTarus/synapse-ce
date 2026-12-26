package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/tools/sast"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
	scauc "github.com/KKloudTarus/synapse-ce/internal/usecase/sca"
)

// scopeFunc is a changed-lines scope for one file that runs a hook when the second pass starts to use it.
type scopeFunc struct {
	file string
	hook func()
}

func (s scopeFunc) IncludesFile(rel string) bool {
	if s.hook != nil {
		s.hook()
	}
	return rel == s.file
}
func (s scopeFunc) IncludesLine(rel string, _ int) bool { return rel == s.file }

func weakHashes(n int) string {
	return "package app\n\nimport \"crypto/md5\"\n\n" + strings.Repeat("var _ = md5.New()\n", n)
}

func bzeroCalls(prefix string, n int) string {
	var b strings.Builder
	for i := range n {
		fmt.Fprintf(&b, "void %s%d(char *p) { bzero(p, %d); }\n", prefix, i, i+1)
	}
	return b.String()
}

func newCodeAnalyzer(t *testing.T, limit int, files map[string]string, scope scopeFunc) (*newCodeSAST, string) {
	t.Helper()
	root := t.TempDir()
	for name, content := range files {
		if err := os.WriteFile(filepath.Join(root, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	analyzer, err := sast.New().WithFindingBudget(ports.SASTFindingBudget{Total: limit, PerFile: limit})
	if err != nil {
		t.Fatal(err)
	}
	return &newCodeSAST{Analyzer: analyzer, scope: scope}, root
}

func TestNewCodeSASTBoundsTheSecondPass(t *testing.T) {
	files := map[string]string{"a.go": weakHashes(30), "z.go": weakHashes(1)}

	t.Run("time share", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
		defer cancel()
		// The hook runs for both files, which takes longer than a quarter of the scan time.
		a, root := newCodeAnalyzer(t, 10, files, scopeFunc{file: "z.go", hook: func() { time.Sleep(1500 * time.Millisecond) }})
		report, err := a.AnalyzeSourceReport(ctx, root)
		if err != nil || ctx.Err() != nil {
			t.Fatalf("err = %v, scan context = %v, want the first report and time left", err, ctx.Err())
		}
		if len(report.Findings) != 10 || !report.Truncated || a.changedLinesChecked {
			t.Errorf("%d findings, truncated %v, changed lines checked %v, want the 10 of the first pass, true and false", len(report.Findings), report.Truncated, a.changedLinesChecked)
		}
	})
	t.Run("cancelled scan", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
		defer cancel()
		a, root := newCodeAnalyzer(t, 10, files, scopeFunc{file: "z.go", hook: cancel})
		if _, err := a.AnalyzeSourceReport(ctx, root); !errors.Is(err, context.Canceled) {
			t.Errorf("err = %v, want context.Canceled", err)
		}
	})
}

func TestNewCodeSASTAccounting(t *testing.T) {
	for name, tc := range map[string]struct {
		limit         int
		files         map[string]string
		scope         string
		retained      int
		omitted       int
		exact         bool
		truncated     bool
		changedCut    bool
		omittedAsSeen bool // the count of the whole-tree pass stays
	}{
		"every match was recovered":      {limit: 25, files: map[string]string{"a.c": bzeroCalls("f", 25), "z.c": bzeroCalls("g", 5)}, scope: "z.c", retained: 30, exact: true},
		"exact count, some still absent": {limit: 25, files: map[string]string{"a.c": bzeroCalls("f", 25), "b.c": bzeroCalls("h", 3), "z.c": bzeroCalls("g", 5)}, scope: "z.c", retained: 30, omitted: 3, exact: true, truncated: true},
		"second pass is cut":             {limit: 10, files: map[string]string{"a.go": weakHashes(12), "z.go": weakHashes(12)}, scope: "z.go", retained: 20, truncated: true, changedCut: true, omittedAsSeen: true},
		"inexact count is not reduced":   {limit: 10, files: map[string]string{"a.go": weakHashes(12), "z.go": weakHashes(1)}, scope: "z.go", truncated: true, omittedAsSeen: true},
	} {
		t.Run(name, func(t *testing.T) {
			a, root := newCodeAnalyzer(t, tc.limit, tc.files, scopeFunc{file: tc.scope})
			first, err := a.Analyzer.AnalyzeSourceReport(t.Context(), root)
			if err != nil || !first.Truncated {
				t.Fatalf("first pass: truncated %v, err %v, want a cut pass", first.Truncated, err)
			}
			got, err := a.AnalyzeSourceReport(t.Context(), root)
			if err != nil {
				t.Fatal(err)
			}
			if tc.omittedAsSeen {
				tc.omitted = first.OmittedFindings
				if tc.omitted == 0 {
					t.Fatal("the first pass counted no omission, so the case shows nothing")
				}
			}
			if tc.retained != 0 && len(got.Findings) != tc.retained || len(got.Findings) <= len(first.Findings) {
				t.Errorf("%d findings after %d in the first pass, want %d", len(got.Findings), len(first.Findings), tc.retained)
			}
			if got.OmittedFindings != tc.omitted || got.OmissionsExact != tc.exact || got.Truncated != tc.truncated || a.changedLinesChecked == tc.changedCut {
				t.Errorf("omitted %d exact %v truncated %v changed lines checked %v, want %d %v %v %v",
					got.OmittedFindings, got.OmissionsExact, got.Truncated, a.changedLinesChecked, tc.omitted, tc.exact, tc.truncated, !tc.changedCut)
			}
		})
	}
}

// The first pass can end without looking at the changed file. The result then still says so.
func TestNewCodeSASTChangedFileNotAnalyzed(t *testing.T) {
	// The first file reaches the finding limit with an exact count, and the second one does not fit the budget.
	files := map[string]string{"a.c": bzeroCalls("f", 12), "z.c": bzeroCalls("g", 40)}

	t.Run("source budget", func(t *testing.T) {
		a, root := newCodeAnalyzer(t, 10, files, scopeFunc{file: "z.c"})
		a.Analyzer = a.WithSourceBudget(int64(len(files["a.c"])) + 64)
		report, err := a.AnalyzeSourceReport(t.Context(), root)
		if err != nil || report.UnscannedFiles != 1 || !report.Truncated || a.changedLinesChecked {
			t.Errorf("unscanned %d, truncated %v, checked %v, err %v", report.UnscannedFiles, report.Truncated, a.changedLinesChecked, err)
		}
	})
	t.Run("every match of the retained files recovered", func(t *testing.T) {
		a, root := newCodeAnalyzer(t, 10, files, scopeFunc{file: "a.c"})
		a.Analyzer = a.WithSourceBudget(int64(len(files["a.c"])) + 64)
		report, err := a.AnalyzeSourceReport(t.Context(), root)
		if err != nil || !report.Truncated {
			t.Errorf("truncated %v, err %v, want a lower bound while a file was not retained", report.Truncated, err)
		}
	})
	t.Run("unreadable file", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			t.Skip("mode 000 does not block reads on Windows")
		}
		if os.Geteuid() == 0 {
			t.Skip("root reads every file")
		}
		a, root := newCodeAnalyzer(t, 100, files, scopeFunc{file: "z.c"})
		if err := os.Chmod(filepath.Join(root, "z.c"), 0); err != nil {
			t.Fatal(err)
		}
		report, err := a.AnalyzeSourceReport(t.Context(), root)
		if err != nil || report.Unreadable.Total != 1 || a.changedLinesChecked {
			t.Errorf("unreadable %d, checked %v, err %v", report.Unreadable.Total, a.changedLinesChecked, err)
		}
	})
	t.Run("first pass out of time", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(t.Context(), 0)
		defer cancel()
		a, root := newCodeAnalyzer(t, 100, files, scopeFunc{file: "z.c"})
		if _, err := a.AnalyzeSourceReport(ctx, root); !errors.Is(err, context.DeadlineExceeded) || a.changedLinesChecked {
			t.Errorf("err %v, checked %v, want the deadline and false", err, a.changedLinesChecked)
		}
	})
	t.Run("complete", func(t *testing.T) {
		a, root := newCodeAnalyzer(t, 100, files, scopeFunc{file: "z.c"})
		if _, err := a.AnalyzeSourceReport(t.Context(), root); err != nil || !a.changedLinesChecked {
			t.Errorf("checked %v, err %v, want a full check", a.changedLinesChecked, err)
		}
	})
}

// The change alone has more matches than the limit, so each output has to say that it can lack new findings.
func TestScanBaseSaysWhenTheChangeIsCut(t *testing.T) {
	if testing.Short() {
		t.Skip("builds the CLI")
	}
	root := newCodeRepo(t, map[string]string{"go.mod": "module example.com/acme/app\n\ngo 1.27\n", "a.go": weakHashes(30)}, map[string]string{"z.go": weakHashes(30)})
	bin, work, osv := buildCLI(t), t.TempDir(), fakeUnratedOSV(t)
	t.Setenv("SYNAPSE_SAST_MAX_FINDINGS", "10")
	t.Setenv("SYNAPSE_SAST_MAX_FINDINGS_PER_FILE", "10")
	sarifPath := filepath.Join(work, "out.sarif")
	r := runUnratedScan(t, bin, work, root, osv.URL, "--base", "HEAD~1", "--json", "--sarif-out", sarifPath)
	var doc struct {
		Filters    resultFilters            `json:"filters"`
		Accounting []scauc.ResultAccounting `json:"result_accounting"`
	}
	if err := json.Unmarshal(r.stdout, &doc); err != nil {
		t.Fatalf("exit %d: %v\n%s", r.code, err, r.stderr)
	}
	if !doc.Filters.ChangedLinesIncomplete || len(doc.Accounting) != 1 || doc.Accounting[0].Complete {
		t.Errorf("json filters %+v, accounting %+v", doc.Filters, doc.Accounting)
	}
	sarif, err := os.ReadFile(sarifPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(sarif), changedLinesIncompleteNote) || !strings.Contains(r.stderr, "WARNING "+changedLinesIncompleteNote) {
		t.Errorf("SARIF or stderr does not say that the changed lines were cut short\n%s", r.stderr)
	}
}
