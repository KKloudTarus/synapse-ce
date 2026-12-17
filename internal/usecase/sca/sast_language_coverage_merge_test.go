package sca

import (
	"encoding/json"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/domain/finding"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

// A licenses-only refresh keeps the earlier vulnerability-pass findings and their language warnings.
// The per-language row behind each warning must survive with them, so a retained warning never loses
// its denominator. The current invocation stays a licenses-only execution, and a legacy record that
// never stored a row gains neither a row nor counts.
func TestLicensesOnlyMergeKeepsSASTLanguageCoverage(t *testing.T) {
	swift := ports.SASTLanguageCoverage{
		Language: "swift", Status: ports.SASTLanguageUnsupported, Reason: ports.SASTLanguageReasonNoRules,
		FilesAdmitted: 2, FilesEvaluated: 1, FilesUnsupported: 1, FilesMissing: 1, GenericRules: 3,
	}
	swiftWarnings := sastLanguageWarnings([]ports.SASTLanguageCoverage{swift})
	if len(swiftWarnings) != 1 {
		t.Fatalf("fixture warnings = %v, want one Swift warning", swiftWarnings)
	}

	t.Run("coverage without findings", func(t *testing.T) {
		other := swift
		other.Language = "kotlin"
		previous := ScanResult{
			ScanMode:             ScanModeVulnerabilities,
			SASTLanguageCoverage: []ports.SASTLanguageCoverage{swift, other},
			SourceWarnings:       []string{"unrelated warning", "static analysis admitted 2 swift files (legacy)", swiftWarnings[0]},
		}
		current := &ScanResult{
			ScanMode:       ScanModeLicenses,
			ExecutionMode:  ScanModeLicenses,
			SourceWarnings: []string{"current warning"},
		}

		mergeCachedScanResult(current, previous, ScanOptions{Mode: ScanModeLicenses})

		encoded, err := json.Marshal(current)
		if err != nil {
			t.Fatal(err)
		}
		var saved ScanResult
		if err := json.Unmarshal(encoded, &saved); err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(saved.SASTLanguageCoverage, previous.SASTLanguageCoverage) {
			t.Errorf("saved coverage = %+v, want %+v", saved.SASTLanguageCoverage, previous.SASTLanguageCoverage)
		}
		if want := []string{"current warning", swiftWarnings[0]}; !slices.Equal(saved.SourceWarnings, want) {
			t.Errorf("saved warnings = %v, want %v", saved.SourceWarnings, want)
		}
		if saved.ScanMode != ScanModeLicenses || saved.ExecutionMode != ScanModeLicenses || saved.IncludesPreviousResults {
			t.Errorf("changed scan mode %q, execution mode %q or includes_previous_results %t", saved.ScanMode, saved.ExecutionMode, saved.IncludesPreviousResults)
		}
	})

	for _, tc := range []struct {
		name         string
		rows         []ports.SASTLanguageCoverage
		warnings     []string
		wantRows     []ports.SASTLanguageCoverage
		wantWarnings []string
	}{
		{name: "historical row", rows: []ports.SASTLanguageCoverage{swift}, warnings: swiftWarnings,
			wantRows: []ports.SASTLanguageCoverage{swift}, wantWarnings: swiftWarnings},
		{name: "legacy record without a row"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			previous := ScanResult{
				ScanMode:             ScanModeVulnerabilities,
				ExecutionMode:        ScanModeVulnerabilities,
				Findings:             []finding.Finding{{DedupKey: "sast:swift:weak-hash:App.swift"}},
				SASTLanguageCoverage: tc.rows,
				SourceWarnings:       tc.warnings,
			}
			current := &ScanResult{
				ScanMode:      ScanModeLicenses,
				ExecutionMode: ScanModeLicenses,
				Findings:      []finding.Finding{{DedupKey: "license:MIT:pkg"}},
			}

			mergeCachedScanResult(current, previous, ScanOptions{Mode: ScanModeLicenses})

			if !current.IncludesPreviousResults {
				t.Fatal("includes_previous_results = false, want true after retaining vulnerability-pass findings")
			}
			if current.ExecutionMode != ScanModeLicenses {
				t.Fatalf("execution_mode = %q, want the licenses-only invocation kept distinct", current.ExecutionMode)
			}
			if !reflect.DeepEqual(current.SASTLanguageCoverage, tc.wantRows) {
				t.Fatalf("sast_language_coverage = %+v, want %+v", current.SASTLanguageCoverage, tc.wantRows)
			}
			for _, w := range tc.wantWarnings {
				if !slices.Contains(current.SourceWarnings, w) {
					t.Fatalf("source_warnings = %v, want the retained %q", current.SourceWarnings, w)
				}
			}
			for _, w := range current.SourceWarnings {
				if strings.Contains(w, "swift") && len(tc.wantRows) == 0 {
					t.Fatalf("legacy record gained a language warning %q", w)
				}
			}

			encoded, err := json.Marshal(current)
			if err != nil {
				t.Fatal(err)
			}
			var serialized struct {
				Rows []ports.SASTLanguageCoverage `json:"sast_language_coverage"`
			}
			if err := json.Unmarshal(encoded, &serialized); err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(serialized.Rows, tc.wantRows) {
				t.Fatalf("serialized sast_language_coverage = %+v, want %+v", serialized.Rows, tc.wantRows)
			}
			if len(tc.wantRows) == 0 && strings.Contains(string(encoded), `"sast_language_coverage"`) {
				t.Fatal("legacy record serialized an invented sast_language_coverage field")
			}

			// The merged rows are a copy: changing them leaves the stored record untouched.
			if len(current.SASTLanguageCoverage) > 0 {
				current.SASTLanguageCoverage[0].FilesEvaluated = 99
				if previous.SASTLanguageCoverage[0].FilesEvaluated != swift.FilesEvaluated {
					t.Fatal("merged rows alias the previous record")
				}
			}
		})
	}
}
