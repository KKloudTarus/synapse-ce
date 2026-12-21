package codequality

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/domain/measure"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

type qualityBackend struct {
	structural ports.CodeAnalysisReport
	structErr  error
	metricsErr error
	bugErr     error
}

func (b *qualityBackend) Analyze(context.Context, string) (ports.CodeAnalysisReport, error) {
	return b.structural, b.structErr
}

func (b *qualityBackend) Complexity(context.Context, string) (measure.ComplexityReport, bool, error) {
	return measure.ComplexityReport{}, true, b.metricsErr
}

func (b *qualityBackend) Bugs(context.Context, string) (ports.BugReport, bool, error) {
	return ports.BugReport{Findings: []ports.BugFinding{{Rule: "reliability-unreachable-code", File: "app.py", Line: 8}}}, true, b.bugErr
}

func TestASTCoveragePerRun(t *testing.T) {
	root := t.TempDir()
	base := unreadableAnalyzer{gap: ports.UnreadablePaths{Total: 1, Paths: []string{"private"}}}
	ordinary, err := New(base).BuildReport(t.Context(), root)
	if err != nil || len(ordinary.ASTCoverage) != 0 || len(ordinary.Findings) != 1 {
		t.Fatalf("unrequested dimensions: %+v, %v", ordinary, err)
	}
	backend := &qualityBackend{structural: ports.CodeAnalysisReport{Unavailable: true}}
	svc := New(base, WithStructuralAnalyzer(backend), WithComplexityMetricsOnly(backend), WithBugs(backend))
	mixed, err := svc.BuildReport(t.Context(), root)
	if err != nil || !mixed.Truncated || mixed.Unreadable.Total != 1 || mixed.Complexity == nil || len(mixed.Findings) != 2 {
		t.Fatalf("mixed report: %+v, %v", mixed, err)
	}
	if f := byRule(mixed.Findings, "reliability-empty-catch"); f == nil || f.DedupKey != ordinary.Findings[0].DedupKey {
		t.Fatal("ordinary finding identity changed")
	}
	want := []ASTOutcome{{"structural", "unavailable", "backend_unavailable"}, {"complexity", "completed", ""}, {"bugs", "completed", ""}}
	if !slices.Equal(mixed.ASTCoverage, want) {
		t.Fatalf("mixed outcomes: %+v", mixed.ASTCoverage)
	}
	backend.structural = ports.CodeAnalysisReport{Findings: []ports.CodeAnalysisRawFinding{{Kind: "quality", RuleID: "python-star-import", File: "app.py", Line: 1}}}
	recovered, err := svc.BuildReport(t.Context(), root)
	want[0] = ASTOutcome{"structural", "completed", ""}
	if err != nil || !slices.Equal(recovered.ASTCoverage, want) || len(recovered.Findings) != 3 || mixed.ASTCoverage[0].Status != "unavailable" {
		t.Fatalf("second report: %+v, %v", recovered, err)
	}
	metrics, err := New(base, WithComplexityMetricsOnly(fakeMetrics{})).BuildReport(t.Context(), root)
	if err != nil || !slices.Equal(metrics.ASTCoverage, []ASTOutcome{{"complexity", "unavailable", "backend_unavailable"}}) {
		t.Fatalf("metrics-only outcomes: %+v, %v", metrics.ASTCoverage, err)
	}
}

func TestASTFailurePreservesIndependentFindings(t *testing.T) {
	failure := errors.New("private parser output")
	for i, backend := range []*qualityBackend{{structErr: failure}, {metricsErr: failure}, {bugErr: failure}} {
		svc := New(unreadableAnalyzer{}, WithStructuralAnalyzer(backend), WithComplexity(backend, 15), WithBugs(backend))
		rep, err := svc.BuildReport(t.Context(), t.TempDir())
		if !errors.Is(err, failure) || len(rep.ASTCoverage) != 3 || byRule(rep.Findings, "reliability-empty-catch") == nil {
			t.Fatalf("dimension %d: %+v, %v", i, rep, err)
		}
		if strings.Contains(err.Error(), failure.Error()) {
			t.Fatal("raw provider diagnostics reached the caller")
		}
		for j, o := range rep.ASTCoverage {
			if j == i && (o.Status != "failed" || o.Reason != "analysis_failed") || j != i && o.Status != "completed" {
				t.Fatalf("dimension %d: %+v", i, rep.ASTCoverage)
			}
		}
		if (rep.Complexity == nil) != (i == 1) || (byRule(rep.Findings, "reliability-unreachable-code") == nil) != (i == 2) {
			t.Fatalf("failed dimension %d affected independent results", i)
		}
		b, marshalErr := json.Marshal(rep)
		if marshalErr != nil || strings.Contains(string(b), failure.Error()) || !strings.Contains(string(b), "ast_coverage") {
			t.Fatalf("coverage diagnostics leaked or missing: %v", marshalErr)
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := New(fakeAnalyzer{}, WithStructuralAnalyzer(fakeAnalyzer{})).BuildReport(ctx, t.TempDir()); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled report: %v", err)
	}
}
