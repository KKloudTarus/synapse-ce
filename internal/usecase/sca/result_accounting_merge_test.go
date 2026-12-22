package sca

import (
	"encoding/json"
	"reflect"
	"slices"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/domain/finding"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

func TestResultAccountingUsesConfiguredFindingLimit(t *testing.T) {
	tests := []struct {
		name   string
		report ports.SASTSourceReport
		done   bool
		want   ResultAccounting
	}{
		{
			name:   "smaller budget exact limit is complete",
			report: ports.SASTSourceReport{Findings: sastFindings(5), RetainedFiles: 3, EvaluatedFiles: 3, FindingLimit: 5, OmissionsExact: true},
			done:   true,
			want:   ResultAccounting{Engine: "sast", InputsRetained: 3, InputsEvaluated: 3, ResultsRetained: 5, ResultLimit: 5, ResultLimitReached: true, OmissionsExact: true, Complete: true},
		},
		{
			name: "smaller budget over limit",
			report: ports.SASTSourceReport{Findings: sastFindings(5), Truncated: true, RetainedFiles: 5, EvaluatedFiles: 3,
				NotEvaluatedFiles: 2, FileLimitFiles: 3, StoppedEarlyFiles: 3, FindingLimit: 5, OmittedFindings: 10},
			want: ResultAccounting{Engine: "sast", InputsRetained: 5, InputsEvaluated: 3, InputsNotEvaluated: 2,
				InputsAtInputLimit: 3, InputsStoppedEarly: 3, ResultsRetained: 5, ResultLimit: 5, ResultLimitReached: true,
				ResultsOmitted: 10, OmissionsExact: false, Complete: false},
		},
		{
			name:   "larger budget under limit is complete",
			report: ports.SASTSourceReport{Findings: sastFindings(550), RetainedFiles: 10, EvaluatedFiles: 10, FindingLimit: 600, OmissionsExact: true},
			done:   true,
			want:   ResultAccounting{Engine: "sast", InputsRetained: 10, InputsEvaluated: 10, ResultsRetained: 550, ResultLimit: 600, ResultLimitReached: false, OmissionsExact: true, Complete: true},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := sastResultAccounting(tc.report, tc.done); got != tc.want {
				t.Fatalf("accounting = %+v, want %+v", got, tc.want)
			}
		})
	}
}

func TestLicensesOnlyMergeKeepsResultAccounting(t *testing.T) {
	completeNoFindings := ResultAccounting{Engine: "sast", InputsRetained: 1, InputsEvaluated: 1, ResultLimit: 5, OmissionsExact: true, Complete: true}
	exactLimitComplete := ResultAccounting{Engine: "sast", InputsRetained: 10, InputsEvaluated: 10, ResultsRetained: 500,
		ResultLimit: 500, ResultLimitReached: true, OmissionsExact: true, Complete: true}
	overLimitIncomplete := ResultAccounting{Engine: "sast", InputsRetained: 15, InputsEvaluated: 10, InputsNotEvaluated: 5,
		InputsAtInputLimit: 10, InputsStoppedEarly: 10, ResultsRetained: 500, ResultLimit: 500, ResultLimitReached: true,
		ResultsOmitted: 250, OmissionsExact: false, Complete: false}

	cases := []struct {
		name     string
		previous ScanResult
		want     ResultAccounting
	}{
		{
			name:     "zero findings complete",
			previous: ScanResult{ScanMode: ScanModeVulnerabilities, ResultAccounting: []ResultAccounting{completeNoFindings}},
			want:     completeNoFindings,
		},
		{
			name: "exact limit complete",
			previous: ScanResult{ScanMode: ScanModeVulnerabilities,
				Findings:         []finding.Finding{{DedupKey: "sast:go:weak-hash:a.go"}},
				ResultAccounting: []ResultAccounting{exactLimitComplete}},
			want: exactLimitComplete,
		},
		{
			name: "over limit incomplete",
			previous: ScanResult{ScanMode: ScanModeVulnerabilities,
				Findings:         []finding.Finding{{DedupKey: "sast:go:weak-hash:a.go"}},
				SourceWarnings:   []string{"static analysis " + overLimitIncomplete.Summary()},
				ResultAccounting: []ResultAccounting{overLimitIncomplete}},
			want: overLimitIncomplete,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			previous := tc.previous
			current := &ScanResult{ScanMode: ScanModeLicenses, ExecutionMode: ScanModeLicenses}
			mergeCachedScanResult(current, previous, ScanOptions{Mode: ScanModeLicenses})

			if len(current.ResultAccounting) != 1 || current.ResultAccounting[0] != tc.want {
				t.Fatalf("merged accounting = %+v, want [%+v]", current.ResultAccounting, tc.want)
			}
			raw, err := json.Marshal(current)
			if err != nil {
				t.Fatal(err)
			}
			var saved ScanResult
			if err := json.Unmarshal(raw, &saved); err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(saved.ResultAccounting, tc.previous.ResultAccounting) {
				t.Fatalf("saved accounting = %+v, want %+v", saved.ResultAccounting, tc.previous.ResultAccounting)
			}
			if saved.ResultAccounting[0].Complete != tc.want.Complete || saved.ResultAccounting[0].ResultLimitReached != tc.want.ResultLimitReached {
				t.Fatalf("saved completeness or limit flag changed: %+v", saved.ResultAccounting[0])
			}
			// A copy must survive mutation of the merged slice.
			current.ResultAccounting[0].ResultLimit = 999
			if previous.ResultAccounting[0].ResultLimit == 999 {
				t.Fatal("merged accounting aliases the previous record")
			}
		})
	}

	t.Run("incomplete warning carried without findings", func(t *testing.T) {
		row := overLimitIncomplete
		warning := "static analysis " + row.Summary()
		previous := ScanResult{
			ScanMode:         ScanModeVulnerabilities,
			SourceWarnings:   []string{"unrelated warning", warning},
			ResultAccounting: []ResultAccounting{row},
		}
		current := &ScanResult{ScanMode: ScanModeLicenses, ExecutionMode: ScanModeLicenses, SourceWarnings: []string{"current warning"}}
		mergeCachedScanResult(current, previous, ScanOptions{Mode: ScanModeLicenses})
		if !slices.Equal(current.SourceWarnings, []string{"current warning", warning}) {
			t.Fatalf("merged warnings = %v, want only the matching accounting warning carried", current.SourceWarnings)
		}
		if len(current.ResultAccounting) != 1 || current.ResultAccounting[0] != row {
			t.Fatalf("merged accounting = %+v, want [%+v]", current.ResultAccounting, row)
		}
	})

	t.Run("incomplete warning not stored is not carried", func(t *testing.T) {
		previous := ScanResult{
			ScanMode:         ScanModeVulnerabilities,
			SourceWarnings:   []string{"static analysis results incomplete: a different summary"},
			ResultAccounting: []ResultAccounting{overLimitIncomplete},
		}
		current := &ScanResult{ScanMode: ScanModeLicenses, ExecutionMode: ScanModeLicenses}
		mergeCachedScanResult(current, previous, ScanOptions{Mode: ScanModeLicenses})
		if len(current.SourceWarnings) != 0 {
			t.Fatalf("merged warnings = %v, want none: the stored scan never warned with this summary", current.SourceWarnings)
		}
	})
}
