package sca

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

// A completed evaluation with zero output and an evaluation that never happened must stay distinct in the
// native result and in the operator summary. Both reports below contain zero findings.
func TestSASTLanguageCoverageReachesResultAndWarnings(t *testing.T) {
	evaluated := ports.SASTLanguageCoverage{Language: "dart", Status: ports.SASTLanguageEvaluated, FilesAdmitted: 2, FilesEvaluated: 2, LanguageRules: 3, GenericRules: 37, Properties: []string{"CWE-295", "CWE-319"}}
	unsupported := ports.SASTLanguageCoverage{Language: "swift", Status: ports.SASTLanguageUnsupported, Reason: ports.SASTLanguageReasonNoRules, FilesAdmitted: 3, FilesEvaluated: 3, FilesUnsupported: 3, GenericRules: 37}
	partial := ports.SASTLanguageCoverage{Language: "go", Status: ports.SASTLanguagePartial, Reason: ports.SASTLanguageReasonSourceBudget, FilesAdmitted: 5, FilesEvaluated: 4, FilesMissing: 1, LanguageRules: 40, GenericRules: 37}
	notEvaluated := ports.SASTLanguageCoverage{Language: "java", Status: ports.SASTLanguageNotEvaluated, Reason: ports.SASTLanguageReasonFindingBudget, FilesAdmitted: 2, FilesMissing: 2, LanguageRules: 400, GenericRules: 37}
	tests := []struct {
		name     string
		rows     []ports.SASTLanguageCoverage
		warnings []string
	}{
		{name: "evaluated with zero output warns nothing", rows: []ports.SASTLanguageCoverage{evaluated}},
		{name: "unsupported names the language", rows: []ports.SASTLanguageCoverage{evaluated, unsupported},
			warnings: []string{"admitted 3 swift file(s) but has no swift-specific security rule; language-agnostic rules evaluated all 3"}},
		{name: "missing files are a lower bound", rows: []ports.SASTLanguageCoverage{partial, notEvaluated},
			warnings: []string{"evaluated 4 of 5 admitted go file(s) (source_budget)", "evaluated 0 of 2 admitted java file(s) (finding_budget)"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			svc := newSvc(&fakeEngRepo{eng: engagementWithScope(t, "myrepo")}, fakeClock{t: time.Unix(0, 0).UTC()}, &fakeAcquirer{dir: t.TempDir()}, &fakeAudit{}, &fakeDetector{})
			svc.SetSASTAnalyzer(&reportingSAST{report: ports.SASTSourceReport{SourceBudget: 64 << 20, Languages: tc.rows}})
			result, err := svc.Scan(context.Background(), "operator", "e1", ports.AcquireRequest{Kind: ports.TargetLocal, Value: "myrepo"})
			if err != nil {
				t.Fatal(err)
			}
			if len(result.SASTLanguageCoverage) != len(tc.rows) {
				t.Fatalf("result carries %d language rows, want %d", len(result.SASTLanguageCoverage), len(tc.rows))
			}
			for i, row := range tc.rows {
				if got := result.SASTLanguageCoverage[i]; got.Language != row.Language || got.Status != row.Status {
					t.Fatalf("row %d = %+v, want %+v", i, got, row)
				}
			}
			var langWarnings []string
			for _, w := range result.SourceWarnings {
				if strings.HasPrefix(w, "static analysis admitted") || strings.Contains(w, "admitted") && strings.Contains(w, "file(s) (") {
					langWarnings = append(langWarnings, w)
				}
			}
			if len(langWarnings) != len(tc.warnings) {
				t.Fatalf("language warnings %q, want %d matching %q", langWarnings, len(tc.warnings), tc.warnings)
			}
			for i, want := range tc.warnings {
				if !strings.Contains(langWarnings[i], want) {
					t.Fatalf("warning %q must contain %q", langWarnings[i], want)
				}
			}
		})
	}
}

// An unsupported language whose files were never evaluated must not read as a completed language-agnostic
// evaluation, and a partly evaluated one must report its counts.
func TestUnsupportedLanguageWarningReflectsEvaluatedCounts(t *testing.T) {
	row := func(admitted, evaluated int) ports.SASTLanguageCoverage {
		return ports.SASTLanguageCoverage{Language: "swift", Status: ports.SASTLanguageUnsupported, Reason: ports.SASTLanguageReasonNoRules,
			FilesAdmitted: admitted, FilesEvaluated: evaluated, FilesMissing: admitted - evaluated, FilesUnsupported: evaluated, GenericRules: 37}
	}
	partial := row(1, 1)
	partial.FilesPartial = 1
	tests := []struct {
		name    string
		row     ports.SASTLanguageCoverage
		want    []string
		notWant []string
	}{
		{name: "generic evaluation stopped", row: partial,
			want:    []string{"no swift-specific security rule", "completed 0, 1 partial, 0 missing"},
			notWant: []string{"evaluated all"}},
		{name: "none evaluated", row: row(2, 0),
			want:    []string{"admitted 2 swift file(s) but evaluated none of them (2 missing)", "no rule inspected swift"},
			notWant: []string{"language-agnostic rules evaluated", "rules ran"}},
		{name: "partly evaluated", row: row(5, 3),
			want:    []string{"admitted 5 swift file(s)", "language-agnostic rules evaluated 3 of them (2 missing)"},
			notWant: []string{"evaluated all", "evaluated none"}},
		{name: "completed generic evaluation", row: row(3, 3),
			want:    []string{"admitted 3 swift file(s)", "language-agnostic rules evaluated all 3"},
			notWant: []string{"missing", "evaluated none"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := sastLanguageWarnings([]ports.SASTLanguageCoverage{tc.row})
			if len(got) != 1 {
				t.Fatalf("warnings = %q, want one", got)
			}
			for _, w := range tc.want {
				if !strings.Contains(got[0], w) {
					t.Errorf("warning %q must contain %q", got[0], w)
				}
			}
			for _, w := range tc.notWant {
				if strings.Contains(got[0], w) {
					t.Errorf("warning %q must not contain %q", got[0], w)
				}
			}
		})
	}
}
