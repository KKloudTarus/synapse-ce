package main

import (
	"encoding/json"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/domain/finding"
	"github.com/KKloudTarus/synapse-ce/internal/domain/sbom"
	exportuc "github.com/KKloudTarus/synapse-ce/internal/usecase/export"
	scauc "github.com/KKloudTarus/synapse-ce/internal/usecase/sca"
)

func TestSavedResultExports(t *testing.T) {
	rows := []finding.Finding{{Title: "case-B", DedupKey: "case-B"}, {Title: "case-A", DedupKey: "case-A"}}
	empty := scauc.ResultAccounting{Engine: "sast", InputsRetained: 3, InputsEvaluated: 3, ResultLimit: 2, OmissionsExact: true, Complete: true}
	exact := empty
	exact.ResultsRetained, exact.ResultLimitReached = 2, true
	over := exact
	over.Complete, over.OmissionsExact, over.ResultsOmitted = false, false, 1
	over.InputsEvaluated, over.InputsNotEvaluated = 2, 1
	for _, tc := range []struct {
		name         string
		row          scauc.ResultAccounting
		shown        int
		warningSaved bool
	}{
		{"zero", empty, 0, false},
		{"exact", exact, 2, false},
		{"over", over, 2, false},
		{"over filtered to zero", over, 0, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			res := &scauc.ScanResult{SBOM: &sbom.SBOM{}, Findings: rows[:tc.shown], ResultAccounting: []scauc.ResultAccounting{tc.row}}
			summary := "static analysis " + tc.row.Summary()
			if tc.warningSaved {
				res.SourceWarnings = []string{summary}
			}
			filters := resultFilters{FindingsBefore: tc.row.ResultsRetained, FindingsReported: tc.shown, Synapseignore: tc.row.ResultsRetained - tc.shown}
			raw, err := json.Marshal(scanJSONDocument{ScanResult: res, Filters: filters})
			if err != nil {
				t.Fatal(err)
			}
			var saved scanJSONDocument
			if err := json.Unmarshal(raw, &saved); err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(saved.ResultAccounting, res.ResultAccounting) || saved.Filters != filters || len(saved.Findings) != tc.shown {
				t.Fatalf("JSON lost counts: %s", raw)
			}
			raw, err = exportuc.MarshalSARIF(saved.Findings, "v1", exportuc.SARIFOptions{
				RunProperties: scanSARIFProperties(saved.ScanResult, saved.Gate, saved.Filters),
				Notifications: sarifNotifications(saved.ScanResult, saved.Filters),
			})
			if err != nil {
				t.Fatal(err)
			}
			var log struct {
				Runs []struct {
					Results    []exportuc.SARIFResult
					Properties struct {
						Accounting []scauc.ResultAccounting `json:"synapse.resultAccounting"`
						Filters    resultFilters            `json:"synapse.filters"`
					}
					Invocations []exportuc.SARIFInvocation
				}
			}
			if err := json.Unmarshal(raw, &log); err != nil || len(log.Runs) != 1 {
				t.Fatalf("SARIF: %v %s", err, raw)
			}
			run := log.Runs[0]
			if !slices.Equal(run.Properties.Accounting, res.ResultAccounting) || run.Properties.Filters != filters || len(run.Results) != tc.shown {
				t.Fatalf("SARIF lost counts: %s", raw)
			}
			if !tc.row.Complete && (len(run.Invocations) != 1 || !strings.Contains(notificationTexts(run.Invocations[0].ToolExecutionNotifications), "warning: "+summary)) {
				t.Errorf("missing SARIF warning: %s", raw)
			}
			report, stderr, err := captureOutput(t, func() error {
				printReport("saved", saved.ScanResult, false)
				writeScanCompletionSummary(os.Stderr, saved.ScanResult)
				return nil
			})
			if err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(saved.SourceWarnings, res.SourceWarnings) {
				t.Error("rendering modified saved warnings")
			}
			if tc.row.ResultLimitReached && (strings.Count(report, summary) != 1 || strings.Count(stderr, summary) != 1) {
				t.Errorf("want one %q in each summary, got %q and %q", summary, report, stderr)
			}
			for i, f := range rows[:tc.shown] {
				if saved.Findings[i].Title != f.Title || run.Results[i].Message.Text != f.Title {
					t.Errorf("result %d: want %s in JSON and SARIF", i, f.Title)
				}
			}
			if tc.shown == 2 && (!strings.Contains(report, "case-B") || strings.Index(report, "case-B") >= strings.Index(report, "case-A")) {
				t.Errorf("human order: %s", report)
			}
		})
	}
}
