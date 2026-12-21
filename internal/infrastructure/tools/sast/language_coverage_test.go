package sast

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

func writeSources(t *testing.T, files map[string]string) string {
	t.Helper()
	root := t.TempDir()
	for name, body := range files {
		path := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

func languageRow(t *testing.T, rows []ports.SASTLanguageCoverage, lang string) ports.SASTLanguageCoverage {
	t.Helper()
	for _, r := range rows {
		if r.Language == lang {
			return r
		}
	}
	t.Fatalf("no coverage row for %s in %+v", lang, rows)
	return ports.SASTLanguageCoverage{}
}

// Admission must not establish property coverage. Sanitized fixtures in the three languages from the
// assessment: a Swift query bound with a placeholder, a Dart MD5 digest and an Objective-C format-string
// query. None produces a finding, and only the per-language row tells a reviewer which result was a
// completed evaluation and which properties it covered.
func TestLanguageCoverageSeparatesAdmissionFromEvaluation(t *testing.T) {
	root := writeSources(t, map[string]string{
		"ios/Query.swift": "import SQLite3\nfunc find(db: OpaquePointer?, stmt: inout OpaquePointer?, name: String) {\n    sqlite3_prepare_v2(db, \"SELECT * FROM users WHERE name = ?\", -1, &stmt, nil)\n    sqlite3_bind_text(stmt, 1, name, -1, nil)\n}\n",
		"lib/crypto.dart": "import 'package:crypto/crypto.dart';\nString digest(List<int> data) => md5.convert(data).toString();\n",
		"ios/Store.m":     "#import <Foundation/Foundation.h>\nNSString *query(NSString *name) {\n    return [NSString stringWithFormat:@\"SELECT * FROM t WHERE n = '%@'\", name];\n}\n",
		"cmd/main.go":     "package main\n\nfunc main() {}\n",
		"README.md":       "# fixture\n",
	})
	report, err := New().AnalyzeSourceReport(context.Background(), root)
	if err != nil {
		t.Fatal(err)
	}
	if len(report.Findings) != 0 {
		t.Fatalf("fixture must produce zero findings so only coverage separates the states, got %+v", report.Findings)
	}
	tests := []struct {
		lang            string
		status          ports.SASTLanguageStatus
		reason          ports.SASTLanguageReason
		unsupported     int
		wantProperty    string
		notWantProperty string
	}{
		{lang: "swift", status: ports.SASTLanguageEvaluated, wantProperty: "CWE-89", notWantProperty: "CWE-918"},
		{lang: "dart", status: ports.SASTLanguageEvaluated, wantProperty: "CWE-319", notWantProperty: "CWE-327"},
		{lang: "objective-c", status: ports.SASTLanguageEvaluated, wantProperty: "CWE-676", notWantProperty: "CWE-89"},
		{lang: "go", status: ports.SASTLanguageEvaluated},
	}
	for _, tc := range tests {
		t.Run(tc.lang, func(t *testing.T) {
			row := languageRow(t, report.Languages, tc.lang)
			if row.Status != tc.status || row.Reason != tc.reason {
				t.Fatalf("status %s/%q, want %s/%q: %+v", row.Status, row.Reason, tc.status, tc.reason, row)
			}
			if row.FilesAdmitted != 1 || row.FilesEvaluated != 1 || row.FilesMissing != 0 || row.FilesUnsupported != tc.unsupported {
				t.Fatalf("counts %+v, want 1 admitted, 1 evaluated, 0 missing, %d unsupported", row, tc.unsupported)
			}
			if row.GenericRules == 0 {
				t.Fatalf("generic rules must be counted for every language: %+v", row)
			}
			if tc.status == ports.SASTLanguageUnsupported && (row.LanguageRules != 0 || len(row.Properties) != 0) {
				t.Fatalf("an unsupported language cannot claim evaluated properties: %+v", row)
			}
			if tc.status == ports.SASTLanguageEvaluated && row.LanguageRules == 0 {
				t.Fatalf("an evaluated language needs language rules: %+v", row)
			}
			if tc.wantProperty != "" && !slices.Contains(row.Properties, tc.wantProperty) {
				t.Fatalf("properties %v must include %s", row.Properties, tc.wantProperty)
			}
			if tc.notWantProperty != "" && slices.Contains(row.Properties, tc.notWantProperty) {
				t.Fatalf("properties %v must not claim %s", row.Properties, tc.notWantProperty)
			}
		})
	}
	for _, r := range report.Languages {
		if r.Language == "markdown" || r.Language == "" {
			t.Fatalf("a non-source file must not get a language row: %+v", r)
		}
	}
	again, err := New().AnalyzeSourceReport(context.Background(), root)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.EqualFunc(report.Languages, again.Languages, func(a, b ports.SASTLanguageCoverage) bool {
		return a.Language == b.Language && a.Status == b.Status && a.FilesAdmitted == b.FilesAdmitted && slices.Equal(a.Properties, b.Properties)
	}) {
		t.Fatalf("language coverage must be deterministic:\n%+v\n%+v", report.Languages, again.Languages)
	}
}

// The injectable Swift query from the assessment is reported by the Swift pack, and its row reads
// evaluated with the injection property. The same file under an analyzer without that pack is the
// state a language with no security rule reports: unsupported, with no property claimed.
func TestLanguageCoverageSwiftPackTurnsUnsupportedIntoEvaluated(t *testing.T) {
	root := writeSources(t, map[string]string{
		"ios/Query.swift": "import SQLite3\nfunc find(db: OpaquePointer?, name: String) {\n    let sql = \"SELECT * FROM users WHERE name = '\\(name)'\"\n    sqlite3_exec(db, sql, nil, nil, nil)\n}\n",
	})
	report, err := New().AnalyzeSourceReport(context.Background(), root)
	if err != nil {
		t.Fatal(err)
	}
	if !hasSASTRule(report.Findings, "swift-sql-interpolation") {
		t.Fatalf("injectable Swift query must be reported by swift-sql-interpolation, got %+v", report.Findings)
	}
	row := languageRow(t, report.Languages, "swift")
	if row.Status != ports.SASTLanguageEvaluated || row.FilesUnsupported != 0 || !slices.Contains(row.Properties, "CWE-89") {
		t.Fatalf("swift row %+v, want evaluated with CWE-89 and no unsupported file", row)
	}

	without := New()
	kept := make([]rule, 0, len(without.rules))
	for _, r := range without.rules {
		if !strings.HasPrefix(r.id, "swift-") {
			kept = append(kept, r)
		}
	}
	without.rules = kept
	without.byID = make(map[string]*rule, len(kept))
	for i := range without.rules {
		without.byID[without.rules[i].id] = &without.rules[i]
	}
	report, err = without.AnalyzeSourceReport(context.Background(), root)
	if err != nil {
		t.Fatal(err)
	}
	if len(report.Findings) != 0 {
		t.Fatalf("without the Swift pack the fixture must produce no finding, got %+v", report.Findings)
	}
	row = languageRow(t, report.Languages, "swift")
	if row.Status != ports.SASTLanguageUnsupported || row.Reason != ports.SASTLanguageReasonNoRules ||
		row.FilesUnsupported != 1 || row.LanguageRules != 0 || len(row.Properties) != 0 || row.GenericRules == 0 {
		t.Fatalf("swift row without the pack %+v, want unsupported/no_language_rules with one unsupported file", row)
	}
}

// A file the walk admitted but could not retain is missing, never evaluated. With room for one file, the
// second Go file is admitted and dropped, so Go reads partial with the source-budget reason, and a
// language whose only file was dropped reads not_evaluated.
func TestLanguageCoverageCountsBudgetMissedFiles(t *testing.T) {
	root := writeSources(t, map[string]string{
		"a.go":   "package a\n",
		"b.go":   "package a\n",
		"c.dart": "void main() {}\n",
	})
	report, err := New().analyzeSource(context.Background(), root, 1, maxWalkEntries, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	total := 0
	for _, r := range report.Languages {
		total += r.FilesAdmitted
		if r.FilesAdmitted != r.FilesEvaluated+r.FilesMissing {
			t.Fatalf("admitted must equal evaluated plus missing: %+v", r)
		}
		if r.Status == ports.SASTLanguageEvaluated && r.FilesMissing != 0 {
			t.Fatalf("a language with missing files cannot read evaluated: %+v", r)
		}
		if r.FilesMissing > 0 && r.Reason != ports.SASTLanguageReasonSourceBudget {
			t.Fatalf("missing files dropped by the source budget need that reason: %+v", r)
		}
	}
	if total != 3 || report.UnscannedFiles != 2 {
		t.Fatalf("admitted %d files with %d unscanned, want 3 and 2: %+v", total, report.UnscannedFiles, report.Languages)
	}
	goRow, dartRow := languageRow(t, report.Languages, "go"), languageRow(t, report.Languages, "dart")
	evaluated := goRow.FilesEvaluated + dartRow.FilesEvaluated
	if evaluated != 1 {
		t.Fatalf("exactly one retained file is evaluated, got %d: %+v", evaluated, report.Languages)
	}
	for _, r := range []ports.SASTLanguageCoverage{goRow, dartRow} {
		switch {
		case r.FilesEvaluated == 0 && r.Status != ports.SASTLanguageNotEvaluated:
			t.Fatalf("a language with no evaluated file must read not_evaluated: %+v", r)
		case r.FilesEvaluated > 0 && r.FilesMissing > 0 && r.Status != ports.SASTLanguagePartial:
			t.Fatalf("a language with evaluated and missing files must read partial: %+v", r)
		}
	}
}

// The tally keeps a notebook's cells as one admitted file and reports a retained file the scan loop never
// reached as missing with the finding-budget reason.
func TestLanguageTallyReport(t *testing.T) {
	a := New()
	tally := newLanguageTally()
	tally.admit(".py", "/w/n.ipynb", true)
	tally.admit(".py", "/w/n.ipynb", true)
	tally.evaluate(".py", "/w/n.ipynb", scanStatus{})
	tally.admit(".go", "/w/a.go", true)
	tally.admit(".txt", "/w/notes.txt", true)
	rows := tally.report(a)
	if len(rows) != 2 {
		t.Fatalf("want python and go rows only, got %+v", rows)
	}
	py, goRow := languageRow(t, rows, "python"), languageRow(t, rows, "go")
	if py.FilesAdmitted != 1 || py.Status != ports.SASTLanguageEvaluated {
		t.Fatalf("notebook cells count as one evaluated file: %+v", py)
	}
	if goRow.Status != ports.SASTLanguageNotEvaluated || goRow.Reason != ports.SASTLanguageReasonFindingBudget || goRow.FilesMissing != 1 {
		t.Fatalf("a retained file the loop never reached is missing on the finding budget: %+v", goRow)
	}
	// Catalogue availability stays apart from evaluation: the go rules exist, but none ran, so the
	// serialized row offers the catalogue properties and lists no evaluated property.
	if len(goRow.AvailableProperties) == 0 || len(goRow.Properties) != 0 {
		t.Fatalf("zero evaluated files: want catalogue properties and no evaluated ones: %+v", goRow)
	}
	raw, err := json.Marshal(goRow)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), `"properties"`) || !strings.Contains(string(raw), `"available_properties"`) {
		t.Fatalf("serialized zero-evaluated row lists evaluated properties or omits the catalogue: %s", raw)
	}
	if len(py.Properties) == 0 || !slices.Equal(py.Properties, py.AvailableProperties) {
		t.Fatalf("an evaluated language lists the catalogue properties as evaluated: %+v", py)
	}
	pyRaw, err := json.Marshal(py)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(pyRaw), `"properties"`) {
		t.Fatalf("serialized evaluated row omits its evaluated properties: %s", pyRaw)
	}
	if newLanguageTally().report(a) != nil {
		t.Fatal("an empty walk reports no language rows")
	}
}

func TestLanguageTallyPartialFiles(t *testing.T) {
	a := &Analyzer{rules: []rule{{exts: map[string]bool{".go": true, ".py": true}, cwe: "stored"}}}
	for _, tc := range []struct {
		name   string
		status scanStatus
		reason ports.SASTLanguageReason
		mixed  bool
	}{
		{"stopped early", scanStatus{stoppedEarly: true}, ports.SASTLanguageReasonFindingBudget, false},
		{"stopped and complete", scanStatus{stoppedEarly: true}, ports.SASTLanguageReasonFindingBudget, true},
		{"line limit", scanStatus{lineLimitReached: true}, ports.SASTLanguageReasonSourceBudget, false},
		{"statement limit", scanStatus{statementLimitReached: true}, ports.SASTLanguageReasonSourceBudget, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tally := newLanguageTally()
			tally.admit(".go", "first", true)
			tally.evaluate(".go", "first", tc.status)
			// A later cell cannot erase the partial count for this path.
			tally.evaluate(".go", "first", scanStatus{})
			want := 1
			if tc.mixed {
				tally.admit(".go", "second", true)
				tally.evaluate(".go", "second", scanStatus{})
				want++
			}
			tally.admit(".py", "other", true)
			tally.evaluate(".py", "other", scanStatus{findingsTruncated: true, droppedQuality: 1})
			rows := tally.report(a)
			row := languageRow(t, rows, "go")
			if row.Status != ports.SASTLanguagePartial || row.Reason != tc.reason || row.FilesEvaluated != want || row.FilesAdmitted != want || row.FilesPartial != 1 || row.FilesMissing != 0 {
				t.Fatalf("partial file reported as complete or missing: %+v", row)
			}
			var properties []string
			if tc.mixed {
				properties = []string{"stored"}
			}
			if !slices.Equal(row.AvailableProperties, []string{"stored"}) || !slices.Equal(row.Properties, properties) {
				t.Fatalf("catalogue and completed evaluation disagree: %+v", row)
			}
			other := languageRow(t, rows, "python")
			if other.Status != ports.SASTLanguageEvaluated || other.FilesPartial != 0 || !slices.Equal(other.Properties, []string{"stored"}) {
				t.Fatalf("another language's completed file changed: %+v", other)
			}
		})
	}
}
