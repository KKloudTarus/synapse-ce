package codequality

import (
	"context"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

type unreadableAnalyzer struct{ gap ports.UnreadablePaths }

func (a unreadableAnalyzer) Analyze(context.Context, string) (ports.CodeAnalysisReport, error) {
	return ports.CodeAnalysisReport{
		Findings:   []ports.CodeAnalysisRawFinding{{Kind: "reliability", RuleID: "reliability-empty-catch", Severity: shared.SeverityMedium, Title: "Empty handler", File: "src/app.py", Line: 4}},
		Unreadable: a.gap,
	}, nil
}

// The paths the rule engine could not read reach the report, which is then a lower bound (Truncated), and the
// findings it did produce are kept. A report with nothing unreadable is neither.
func TestBuildReportCarriesUnreadablePaths(t *testing.T) {
	for _, gap := range []ports.UnreadablePaths{{}, {Paths: []string{"src/private"}, Total: 1}} {
		rep, err := New(unreadableAnalyzer{gap: gap}).BuildReport(context.Background(), t.TempDir())
		if err != nil {
			t.Fatalf("build report: %v", err)
		}
		if len(rep.Findings) != 1 {
			t.Fatalf("the finding that was read must be kept: %+v", rep.Findings)
		}
		if rep.Unreadable.Total != gap.Total || len(rep.Unreadable.Paths) != len(gap.Paths) || rep.Truncated != (gap.Total > 0) {
			t.Fatalf("gap %+v: report truncated=%v unreadable=%+v", gap, rep.Truncated, rep.Unreadable)
		}
	}
}
