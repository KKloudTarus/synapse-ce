package sca

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/scanrun"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

func sastFindings(n int) []ports.SASTRawFinding {
	out := make([]ports.SASTRawFinding, n)
	for i := range out {
		out[i] = ports.SASTRawFinding{File: "m.py", Line: i + 1, RuleID: "generic-command-injection-sink"}
	}
	return out
}

// A bounded SAST result must carry its input, evaluation, retained and omitted counts in the serialized
// result, the engine counts and the human warning, and completeness must follow the scan rather than
// the number of results shown.
func TestScanResultAccountingForBoundedSAST(t *testing.T) {
	tests := []struct {
		name         string
		report       ports.SASTSourceReport
		want         ResultAccounting
		wantCoverage scanrun.CoverageStatus
		wantSummary  string
		// wantPath is an unreadable path that must still get its own warning beside the summary.
		wantPath string
	}{
		{
			name:   "zero results",
			report: ports.SASTSourceReport{RetainedFiles: 3, EvaluatedFiles: 3, FindingLimit: 500, OmissionsExact: true},
			want: ResultAccounting{Engine: "sast", InputsRetained: 3, InputsEvaluated: 3, ResultLimit: 500,
				OmissionsExact: true, Complete: true},
			wantCoverage: scanrun.CoverageComplete,
		},
		{
			name: "exact limit is complete",
			report: ports.SASTSourceReport{Findings: sastFindings(500), RetainedFiles: 10, EvaluatedFiles: 10,
				FindingLimit: 500, OmissionsExact: true},
			want: ResultAccounting{Engine: "sast", InputsRetained: 10, InputsEvaluated: 10, ResultsRetained: 500,
				ResultLimit: 500, ResultLimitReached: true, OmissionsExact: true, Complete: true},
			// No warning: a source warning would mark the run partial. The CLI prints the reached limit as a
			// note from the accounting row.
			wantCoverage: scanrun.CoverageComplete,
		},
		{
			name: "over the limit",
			report: ports.SASTSourceReport{Findings: sastFindings(500), Truncated: true, RetainedFiles: 15, EvaluatedFiles: 10,
				NotEvaluatedFiles: 5, FileLimitFiles: 10, StoppedEarlyFiles: 10, FindingLimit: 500, OmittedFindings: 250},
			want: ResultAccounting{Engine: "sast", InputsRetained: 15, InputsEvaluated: 10, InputsNotEvaluated: 5,
				InputsAtInputLimit: 10, InputsStoppedEarly: 10, ResultsRetained: 500, ResultLimit: 500, ResultLimitReached: true,
				ResultsOmitted: 250},
			wantCoverage: scanrun.CoveragePartial,
			wantSummary: "static analysis results incomplete: 500 retained (limit 500, reached), at least 250 omitted; " +
				"rules evaluated 10 of 15 retained file(s), 5 not evaluated, 10 refused a match at a per-file class share (10 stopped early, 0 kept evaluating), 0 not retained",
		},
		{
			// A file whose security share refused a match is abandoned, so its omissions are a lower bound.
			name: "under the limit with a file stopped early",
			report: ports.SASTSourceReport{Findings: sastFindings(50), Truncated: true, RetainedFiles: 1, EvaluatedFiles: 1,
				FileLimitFiles: 1, StoppedEarlyFiles: 1, FindingLimit: 500, OmittedFindings: 1},
			want: ResultAccounting{Engine: "sast", InputsRetained: 1, InputsEvaluated: 1, InputsAtInputLimit: 1,
				InputsStoppedEarly: 1, ResultsRetained: 50, ResultLimit: 500, ResultsOmitted: 1},
			wantCoverage: scanrun.CoveragePartial,
			wantSummary: "static analysis results incomplete: 50 retained (limit 500, within), at least 1 omitted; " +
				"rules evaluated 1 of 1 retained file(s), 0 not evaluated, 1 refused a match at a per-file class share (1 stopped early, 0 kept evaluating), 0 not retained",
		},
		{
			// 57 quality results in one file: the quality share drops 7 and the file keeps being evaluated,
			// so the omissions are exact and the line must not say the file stopped.
			name: "quality share refused matches and evaluation continued",
			report: ports.SASTSourceReport{Findings: sastFindings(50), Truncated: true, RetainedFiles: 1, EvaluatedFiles: 1,
				FileLimitFiles: 1, FindingLimit: 500, OmittedFindings: 7, OmissionsExact: true},
			want: ResultAccounting{Engine: "sast", InputsRetained: 1, InputsEvaluated: 1, InputsAtInputLimit: 1,
				ResultsRetained: 50, ResultLimit: 500, ResultsOmitted: 7, OmissionsExact: true},
			wantCoverage: scanrun.CoveragePartial,
			wantSummary: "static analysis results incomplete: 50 retained (limit 500, within), 7 omitted; " +
				"rules evaluated 1 of 1 retained file(s), 0 not evaluated, 1 refused a match at a per-file class share (0 stopped early, 1 kept evaluating), 0 not retained",
		},
		{
			name: "unreadable path without truncation",
			report: ports.SASTSourceReport{RetainedFiles: 3, EvaluatedFiles: 3, FindingLimit: 500, OmissionsExact: true,
				Unreadable: ports.UnreadablePaths{Paths: []string{"locked.py"}, Total: 1}},
			want: ResultAccounting{Engine: "sast", InputsRetained: 3, InputsEvaluated: 3, ResultLimit: 500,
				OmissionsExact: true},
			wantCoverage: scanrun.CoveragePartial,
			wantSummary: "static analysis results incomplete: 0 retained (limit 500, within), 0 omitted; " +
				"rules evaluated 3 of 3 retained file(s), 0 not evaluated, 0 refused a match at a per-file class share (0 stopped early, 0 kept evaluating), 0 not retained",
			wantPath: "locked.py",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			svc := newSvc(&fakeEngRepo{eng: engagementWithScope(t, "myrepo")}, fakeClock{t: time.Unix(0, 0).UTC()}, &fakeAcquirer{dir: t.TempDir()}, &fakeAudit{}, &fakeDetector{})
			svc.SetSASTAnalyzer(&reportingSAST{report: tc.report})
			result, err := svc.Scan(context.Background(), "operator", "e1", ports.AcquireRequest{Kind: ports.TargetLocal, Value: "myrepo"})
			if err != nil {
				t.Fatal(err)
			}
			if len(result.ResultAccounting) != 1 || result.ResultAccounting[0] != tc.want {
				t.Fatalf("result accounting = %+v, want [%+v]", result.ResultAccounting, tc.want)
			}
			outcome, ok := result.engineOutcome("sast")
			if !ok || outcome.Coverage != tc.wantCoverage {
				t.Fatalf("sast outcome %+v, want coverage %s", outcome, tc.wantCoverage)
			}
			if outcome.Counts[scanrun.MeasureFilesSeen] != int64(tc.report.RetainedFiles) ||
				outcome.Counts[scanrun.MeasureFilesParsed] != int64(tc.report.EvaluatedFiles) {
				t.Fatalf("sast counts %v do not carry retained %d and evaluated %d files", outcome.Counts, tc.report.RetainedFiles, tc.report.EvaluatedFiles)
			}
			if err := outcome.Validate(); err != nil {
				t.Fatalf("sast outcome does not validate: %v", err)
			}
			var summaries []string
			for _, w := range result.SourceWarnings {
				if strings.HasPrefix(w, "static analysis results ") {
					summaries = append(summaries, w)
				}
			}
			switch {
			case tc.wantSummary == "" && len(summaries) != 0:
				t.Fatalf("a complete result must not carry an accounting warning, got %q", summaries)
			case tc.wantSummary != "" && (len(summaries) != 1 || summaries[0] != tc.wantSummary):
				t.Fatalf("accounting warning = %q, want %q", summaries, tc.wantSummary)
			}
			if tc.wantPath != "" && !slices.ContainsFunc(result.SourceWarnings, func(w string) bool {
				return !strings.HasPrefix(w, "static analysis results ") && strings.Contains(w, tc.wantPath)
			}) {
				t.Fatalf("source warnings %q lack the separate warning naming %s", result.SourceWarnings, tc.wantPath)
			}
		})
	}
}

// The serialized field names are the CI contract for reading a bounded result.
func TestResultAccountingJSONFields(t *testing.T) {
	raw, err := json.Marshal(ScanResult{ResultAccounting: []ResultAccounting{{Engine: "sast", ResultLimit: 500}}})
	if err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{`"result_accounting":[{`, `"engine":"sast"`, `"inputs_retained":0`, `"inputs_evaluated":0`,
		`"inputs_not_evaluated":0`, `"inputs_at_input_limit":0`, `"inputs_stopped_early":0`, `"inputs_unscanned":0`,
		`"results_retained":0`,
		`"result_limit":500`, `"result_limit_reached":false`, `"results_omitted":0`, `"omissions_exact":false`, `"complete":false`} {
		if !strings.Contains(string(raw), field) {
			t.Fatalf("serialized result lacks %s: %s", field, raw)
		}
	}
	empty, err := json.Marshal(ScanResult{})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(empty), "result_accounting") {
		t.Fatal("a scan with no bounded engine must omit result_accounting")
	}
}
