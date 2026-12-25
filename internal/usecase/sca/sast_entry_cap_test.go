package sca

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/scanrun"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

type reportingSAST struct{ report ports.SASTSourceReport }

func (*reportingSAST) Name() string { return "reporting-sast" }
func (s *reportingSAST) AnalyzeSource(context.Context, string) ([]ports.SASTRawFinding, error) {
	return s.report.Findings, nil
}
func (s *reportingSAST) AnalyzeSourceReport(context.Context, string) (ports.SASTSourceReport, error) {
	return s.report, nil
}

// A SAST walk stopped at its entry cap must read as partial coverage with a warning that names the cap and
// says the unscanned count is a lower bound. A walk under the cap must not carry that warning.
func TestSASTEntryCapReportsPartialCoverage(t *testing.T) {
	const capWarning = "static analysis stopped walking the tree after 1000000 entries"
	tests := []struct {
		name        string
		report      ports.SASTSourceReport
		wantCovered scanrun.CoverageStatus
		wantWarning bool
	}{
		{
			name:        "capped",
			report:      ports.SASTSourceReport{Truncated: true, EntryCapReached: true, EntryCap: 1_000_000, UnscannedFiles: 7, SourceBudget: 64 << 20},
			wantCovered: scanrun.CoveragePartial,
			wantWarning: true,
		},
		{
			name:        "source budget",
			report:      ports.SASTSourceReport{UnscannedFiles: 7, SourceBudget: 64 << 20},
			wantCovered: scanrun.CoveragePartial,
		},
		{
			name:        "finding limit",
			report:      ports.SASTSourceReport{Truncated: true, FindingLimit: 500, OmittedFindings: 1},
			wantCovered: scanrun.CoveragePartial,
		},
		{
			name:        "under the cap",
			report:      ports.SASTSourceReport{EntryCap: 1_000_000, SourceBudget: 64 << 20},
			wantCovered: scanrun.CoverageComplete,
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
			outcome, ok := result.engineOutcome("sast")
			if !ok || outcome.Coverage != tc.wantCovered {
				t.Fatalf("sast outcome %+v, want coverage %s", outcome, tc.wantCovered)
			}
			found := false
			for _, w := range result.SourceWarnings {
				if strings.Contains(w, capWarning) && strings.Contains(w, "lower bound") {
					found = true
				}
			}
			if found != tc.wantWarning {
				t.Fatalf("entry-cap warning present = %v, want %v; warnings %q", found, tc.wantWarning, result.SourceWarnings)
			}
		})
	}
}

// A file over the size limit is not a source-budget problem, so the two get separate advice.
func TestSASTOversizedFileWarning(t *testing.T) {
	var big ports.UnreadablePaths
	for range ports.MaxUnreadablePaths + 1 {
		big.Add("big.go")
	}
	for name, tc := range map[string]struct {
		unscanned int
		budget    bool
	}{"only over the size limit": {big.Total, false}, "with a full source budget": {big.Total + 7, true}} {
		t.Run(name, func(t *testing.T) {
			svc := newSvc(&fakeEngRepo{eng: engagementWithScope(t, "myrepo")}, fakeClock{t: time.Unix(0, 0).UTC()}, &fakeAcquirer{dir: t.TempDir()}, &fakeAudit{}, &fakeDetector{})
			svc.SetSASTAnalyzer(&reportingSAST{report: ports.SASTSourceReport{Truncated: true, UnscannedFiles: tc.unscanned, OversizedFiles: big, SourceBudget: 64 << 20}})
			result, err := svc.Scan(context.Background(), "operator", "e1", ports.AcquireRequest{Kind: ports.TargetLocal, Value: "myrepo"})
			if err != nil {
				t.Fatal(err)
			}
			if outcome, ok := result.engineOutcome("sast"); !ok || outcome.Coverage != scanrun.CoveragePartial {
				t.Errorf("sast outcome %+v, want partial coverage", outcome)
			}
			warnings := strings.Join(result.SourceWarnings, "\n")
			if !strings.Contains(warnings, "did not scan 21 file(s) over its size limit") || !strings.Contains(warnings, "big.go, and 1 more") {
				t.Errorf("no size warning in %q", warnings)
			}
			if strings.Contains(warnings, "did not scan 7 file(s): the retained-source budget") != tc.budget || strings.Contains(warnings, "SYNAPSE_SAST_SOURCE_BUDGET_BYTES") != tc.budget {
				t.Errorf("source-budget warning, want %v, in %q", tc.budget, warnings)
			}
		})
	}
}
