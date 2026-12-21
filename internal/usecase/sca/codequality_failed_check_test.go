package sca

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/rating"
	"github.com/KKloudTarus/synapse-ce/internal/domain/scanrun"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/persistence/memory"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/codequality"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

type ruleEngineFake struct{}

func (ruleEngineFake) Analyze(context.Context, string) (ports.CodeAnalysisReport, error) {
	return ports.CodeAnalysisReport{Findings: []ports.CodeAnalysisRawFinding{{
		Kind: "quality", RuleID: "quality-todo", Severity: shared.SeverityLow, Title: "TODO left in code", Description: "Resolve it.", File: "app.py", Line: 3,
	}}}, nil
}

type astCheckFake struct {
	structErr error
	bugErr    error
}

func (a astCheckFake) Analyze(context.Context, string) (ports.CodeAnalysisReport, error) {
	return ports.CodeAnalysisReport{Findings: []ports.CodeAnalysisRawFinding{{
		Kind: "quality", RuleID: "python-duplicate-dict-key", Severity: shared.SeverityMedium, Title: "Duplicate key", Description: "Remove it.", File: "app.py", Line: 9,
	}}}, a.structErr
}

func (a astCheckFake) Bugs(context.Context, string) (ports.BugReport, bool, error) {
	return ports.BugReport{Findings: []ports.BugFinding{{Rule: "reliability-unreachable-code", File: "app.py", Line: 12, Message: "Unreachable statement"}}}, true, a.bugErr
}

func codeQualityEngine(t *testing.T, result *ScanResult) scanrun.EngineOutcome {
	t.Helper()
	for _, o := range result.EngineOutcomes {
		if o.Engine == "code_quality" {
			return o
		}
	}
	t.Fatalf("no code_quality engine outcome in %+v", result.EngineOutcomes)
	return scanrun.EngineOutcome{}
}

func TestProjectScanKeepsCodeQualityWhenARequiredCheckFails(t *testing.T) {
	failure := errors.New("helper exited 2")
	cases := []struct {
		name          string
		checks        astCheckFake
		wantUnsupport []rating.Dimension
		wantSupported []rating.Dimension
		wantWarning   string
		wantFindings  int
	}{
		{
			name:          "bug check fails",
			checks:        astCheckFake{bugErr: failure},
			wantUnsupport: []rating.Dimension{rating.Reliability},
			wantSupported: []rating.Dimension{rating.Security},
			wantWarning:   "code-quality bugs check failed",
			wantFindings:  2, // rule engine + structural; the failed bug check contributes none
		},
		{
			name:          "structural and bug checks fail",
			checks:        astCheckFake{structErr: failure, bugErr: failure},
			wantUnsupport: []rating.Dimension{rating.Maintainability, rating.Reliability},
			wantSupported: []rating.Dimension{rating.Security},
			wantWarning:   "code-quality structural, bugs check failed",
			wantFindings:  1,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ctx := shared.WithTenant(context.Background(), shared.DefaultTenant)
			findings := memory.NewFindingRepository()
			runs := memory.NewScanRunStore()
			results := memory.NewScanResultStore()
			svc := NewService(
				&fakeEngRepo{eng: engagementWithScope(t, "myrepo")}, findings, nil, results, nil, runs, nil, fakeIDs{},
				ports.Provenance{}, fakeClock{t: time.Unix(100, 0).UTC()}, &fakeAudit{}, shared.SeverityHigh, 0,
				&fakeAcquirer{dir: t.TempDir()}, &fakeDetector{}, fakeSBOM{}, []ports.DetectionSource{fakeVuln{}}, nil, fakeLic{}, nil,
			)
			svc.SetCodeQuality(codequality.New(ruleEngineFake{}, codequality.WithStructuralAnalyzer(tc.checks), codequality.WithBugs(tc.checks)))

			result, err := svc.ScanWithOptions(ctx, "operator", "e1", ports.AcquireRequest{Kind: "local", Value: "myrepo"}, ScanOptions{Mode: ScanModeFull, CodeQuality: true})
			if err != nil {
				t.Fatalf("a failed check must not fail the scan: %v", err)
			}
			if result.CodeQuality == nil {
				t.Fatal("the code-quality report was dropped")
			}
			rep := result.CodeQuality.Rating
			for _, dim := range tc.wantUnsupport {
				if !rep.Unsupported(dim) {
					t.Fatalf("%s grade must be unsupported, gaps=%+v", dim, rep.Gaps)
				}
			}
			for _, dim := range tc.wantSupported {
				if !rep.Qualified(dim) {
					t.Fatalf("%s grade must stay qualified, gaps=%+v", dim, rep.Gaps)
				}
			}
			engine := codeQualityEngine(t, result)
			if engine.Execution != scanrun.EngineCompleted || engine.Coverage != scanrun.CoveragePartial || engine.Reason != scanrun.ReasonEngineError {
				t.Fatalf("code_quality engine = %+v, want completed/partial/engine_error", engine)
			}
			warned := false
			for _, w := range result.SourceWarnings {
				if strings.Contains(w, tc.wantWarning) {
					warned = true
				}
				if strings.Contains(w, failure.Error()) {
					t.Fatalf("provider text leaked into a warning: %q", w)
				}
			}
			if !warned {
				t.Fatalf("warnings %q do not name the failed checks %q", result.SourceWarnings, tc.wantWarning)
			}
			stored, err := findings.ListByEngagement(ctx, "e1")
			if err != nil || len(stored) != tc.wantFindings {
				t.Fatalf("persisted findings = %d (%v), want %d", len(stored), err, tc.wantFindings)
			}
			history, err := runs.List(ctx, "e1")
			if err != nil || len(history) != 1 {
				t.Fatalf("scan history = %+v, err=%v", history, err)
			}
		})
	}
}

func TestProjectScanStillFailsWhenCodeQualityItselfFails(t *testing.T) {
	ctx := shared.WithTenant(context.Background(), shared.DefaultTenant)
	runs := memory.NewScanRunStore()
	svc := NewService(
		&fakeEngRepo{eng: engagementWithScope(t, "myrepo")}, memory.NewFindingRepository(), nil, memory.NewScanResultStore(), nil, runs, nil, fakeIDs{},
		ports.Provenance{}, fakeClock{t: time.Unix(100, 0).UTC()}, &fakeAudit{}, shared.SeverityHigh, 0,
		&fakeAcquirer{dir: t.TempDir()}, &fakeDetector{}, fakeSBOM{}, []ports.DetectionSource{fakeVuln{}}, nil, fakeLic{}, nil,
	)
	svc.SetCodeQuality(&countingCodeQuality{err: errors.Join(errors.New("inventory failed"))})
	if _, err := svc.ScanWithOptions(ctx, "operator", "e1", ports.AcquireRequest{Kind: "local", Value: "myrepo"}, ScanOptions{Mode: ScanModeFull, CodeQuality: true}); err == nil || !strings.Contains(err.Error(), "analyze code quality") {
		t.Fatalf("err=%v, want the code-quality failure", err)
	}
	if got, _ := runs.List(ctx, "e1"); len(got) != 0 {
		t.Fatalf("scan history persisted after failure: %+v", got)
	}
}

func TestCodeQualityChecksReason(t *testing.T) {
	failed := rating.Report{Gaps: []rating.Gap{{Dimension: rating.Reliability, Missing: []rating.CheckOutcome{{Check: "bugs", Status: rating.CheckFailed}}}}}
	unavailable := rating.Report{Gaps: []rating.Gap{{Dimension: rating.Reliability, Missing: []rating.CheckOutcome{{Check: "bugs", Status: rating.CheckUnavailable}}}}}
	if got := codeQualityChecksReason(failed); got != scanrun.ReasonEngineError {
		t.Fatalf("failed check reason = %q", got)
	}
	if got := codeQualityChecksReason(unavailable); got != scanrun.ReasonUnavailable {
		t.Fatalf("unavailable check reason = %q", got)
	}
}
