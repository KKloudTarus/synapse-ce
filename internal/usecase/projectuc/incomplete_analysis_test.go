package projectuc

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/finding"
	"github.com/KKloudTarus/synapse-ce/internal/domain/measure"
	"github.com/KKloudTarus/synapse-ce/internal/domain/projectanalysis"
	"github.com/KKloudTarus/synapse-ce/internal/domain/qualitygate"
	"github.com/KKloudTarus/synapse-ce/internal/domain/rating"
	"github.com/KKloudTarus/synapse-ce/internal/domain/scanrun"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/codequality"
	scauc "github.com/KKloudTarus/synapse-ce/internal/usecase/sca"
)

func sastFinding(key string, severity shared.Severity) finding.Finding {
	return finding.Finding{DedupKey: "sast:" + key, RuleKey: "rule-" + key, Kind: finding.KindSAST, Severity: severity, Status: finding.StatusOpen}
}

// record stores one result the way a server or worker scan does, or the way a pipeline import does, and
// returns the stored analysis with its overview.
func record(t *testing.T, origin projectanalysis.Origin, result scauc.ScanResult) (projectanalysis.Analysis, Overview) {
	t.Helper()
	ctx := context.Background()
	svc, analyses, _, engagements := newImportService(t)
	p, err := svc.Get(ctx, "tenant", "project")
	if err != nil {
		t.Fatal(err)
	}
	if origin == projectanalysis.OriginCI {
		if _, err := svc.ImportAnalysis(ctx, "tenant", "project", ImportAnalysisInput{Actor: "ci-bot", Result: &result}); err != nil {
			t.Fatal(err)
		}
	} else {
		e, err := engagements.GetByProjectID(ctx, p.TenantID, p.ID)
		if err != nil {
			t.Fatal(err)
		}
		if err := svc.RecordProjectAnalysis(ctx, e.ID, "job-1", time.Unix(1, 0), &result); err != nil {
			t.Fatal(err)
		}
	}
	list, _, err := analyses.List(ctx, p.TenantID, p.ID, "", 1, time.Time{}, "")
	if err != nil || len(list) != 1 {
		t.Fatalf("analyses=%d err=%v", len(list), err)
	}
	overview, err := svc.Overview(ctx, "tenant", "project", "")
	if err != nil {
		t.Fatal(err)
	}
	return list[0], overview
}

func TestStaticAnalysisThatStoppedEarlyWithholdsThePass(t *testing.T) {
	allChecks := &codequality.Report{Duplication: &measure.DuplicationReport{}, ASTCoverage: []codequality.ASTOutcome{{Dimension: "structural", Status: "completed"}, {Dimension: "bugs", Status: "completed"}}}
	outcome := func(execution scanrun.EngineExecution, coverage scanrun.CoverageStatus, reason scanrun.EngineReason) scanrun.EngineOutcome {
		return scanrun.EngineOutcome{Engine: "sast", Required: true, Execution: execution, Coverage: coverage, Reason: reason}
	}
	stopped := map[string]scanrun.EngineOutcome{
		"file, byte or finding limit": outcome(scanrun.EngineCompleted, scanrun.CoveragePartial, scanrun.ReasonTruncated),
		"time budget":                 outcome(scanrun.EngineTimedOut, scanrun.CoveragePartial, scanrun.ReasonDeadlineExceeded),
		"skipped by the time budget":  outcome(scanrun.EngineNotRun, scanrun.CoverageUnknown, scanrun.ReasonBudgetExhausted),
	}
	complete := map[string]scanrun.EngineOutcome{
		"within its limits":  outcome(scanrun.EngineCompleted, scanrun.CoverageComplete, scanrun.ReasonNone),
		"nothing to analyze": {Engine: "sast", Execution: scanrun.EngineNotRun, Coverage: scanrun.CoverageNotApplicable, Reason: scanrun.ReasonNotApplicable},
	}
	switchedOff := scanrun.EngineOutcome{Engine: "sast", Execution: scanrun.EngineNotRun, Coverage: scanrun.CoverageNotApplicable, Reason: scanrun.ReasonNotSelected}
	for _, origin := range []projectanalysis.Origin{projectanalysis.OriginServer, projectanalysis.OriginCI} {
		// A server chooses its engines for the Project. A pipeline that switched static analysis off does not.
		delete(complete, "switched off")
		if origin == projectanalysis.OriginCI {
			stopped["switched off"] = switchedOff
		} else {
			complete["switched off"] = switchedOff
		}
		for name, o := range stopped {
			t.Run(string(origin)+"/"+name, func(t *testing.T) {
				clean, overview := record(t, origin, scauc.ScanResult{CodeQuality: allChecks, EngineOutcomes: []scanrun.EngineOutcome{o}})
				if clean.Gate.Passed || !clean.Gate.Incomplete || !clean.Rating.Unsupported(rating.Security) {
					t.Fatalf("gate=%+v gaps=%+v", clean.Gate, clean.Rating.Gaps)
				}
				if overview.Gate.Status != OverviewGateIncomplete || len(overview.LatestAnalysis.Gaps) == 0 {
					t.Fatalf("overview gate=%+v gaps=%+v", overview.Gate, overview.LatestAnalysis.Gaps)
				}
				assertRatingUnavailable(t, overview.Overall.Security, ReasonRatingNotAvailable)
				assertRatingUnavailable(t, overview.NewCode.Security, ReasonRatingNotAvailable)

				// One critical finding already fails the gate. The failure stands, and the lower bound stays visible.
				proven, overview := record(t, origin, scauc.ScanResult{CodeQuality: allChecks, EngineOutcomes: []scanrun.EngineOutcome{o}, Findings: []finding.Finding{sastFinding("a", shared.SeverityCritical)}})
				if proven.Gate.Passed || proven.Gate.Incomplete || overview.Gate.Status != OverviewGateFailed {
					t.Fatalf("gate=%+v overview=%+v, want failed", proven.Gate, overview.Gate)
				}
				if len(overview.LatestAnalysis.Gaps) == 0 || overview.Overall.Security.Grade == nil || *overview.Overall.Security.Grade != OverviewGradeE {
					t.Fatalf("overview security=%+v gaps=%+v, want E with the gap", overview.Overall.Security, overview.LatestAnalysis.Gaps)
				}
			})
		}
		for name, o := range complete {
			t.Run(string(origin)+"/"+name, func(t *testing.T) {
				analysis, overview := record(t, origin, scauc.ScanResult{CodeQuality: allChecks, EngineOutcomes: []scanrun.EngineOutcome{o}})
				if !analysis.Gate.Passed || analysis.Gate.Incomplete || len(analysis.Rating.Gaps) != 0 || overview.Overall.Security.Grade == nil {
					t.Fatalf("gate=%+v gaps=%+v security=%+v, want an unqualified pass", analysis.Gate, analysis.Rating.Gaps, overview.Overall.Security)
				}
			})
		}
	}
}

// A gate that never reads the security grade still counts findings the analysis did not look for.
func TestCappedStaticAnalysisWithholdsThePassWhateverTheGateReads(t *testing.T) {
	analysis, _ := record(t, projectanalysis.OriginServer, scauc.ScanResult{
		EngineOutcomes: []scanrun.EngineOutcome{{Engine: "sast", Execution: scanrun.EngineCompleted, Coverage: scanrun.CoveragePartial, Reason: scanrun.ReasonTruncated}},
		Gate:           qualitygate.Gate{Conditions: []qualitygate.Condition{{Metric: qualitygate.MetricNewSecret, Op: qualitygate.OpLE, Threshold: 0}}},
	})
	if analysis.Gate.Passed || !analysis.Gate.Incomplete {
		t.Fatalf("gate=%+v", analysis.Gate)
	}
}

func TestMeasuresWithholdAnUndecidedSecurityGrade(t *testing.T) {
	stopped := []scanrun.EngineOutcome{{Engine: "sast", Execution: scanrun.EngineCompleted, Coverage: scanrun.CoveragePartial, Reason: scanrun.ReasonTruncated}}
	completed := codequality.ASTOutcome{Status: "completed"}
	for name, tc := range map[string]struct {
		result scauc.ScanResult
		want   string
	}{
		"stopped early with no finding":       {scauc.ScanResult{EngineOutcomes: stopped}, ""},
		"stopped early with the worst grade":  {scauc.ScanResult{EngineOutcomes: stopped, Findings: []finding.Finding{sastFinding("a", shared.SeverityCritical)}}, "E"},
		"complete analysis without a finding": {scauc.ScanResult{}, "A"},
	} {
		t.Run(name, func(t *testing.T) {
			svc, _, _, _ := newImportService(t)
			if err := svc.SetCursorSecret(testCursorKey); err != nil {
				t.Fatal(err)
			}
			tc.result.CodeQuality = pipelineResult().CodeQuality
			tc.result.CodeQuality.ASTCoverage = astReport(completed, completed).ASTCoverage
			if _, err := svc.ImportAnalysis(context.Background(), "tenant", "project", ImportAnalysisInput{Actor: "ci-bot", Result: &tc.result}); err != nil {
				t.Fatal(err)
			}
			res, err := svc.GetMeasures(context.Background(), "tenant", "project", "", "", []string{"ratings"}, 50, "")
			if err != nil || res.Node == nil || res.Node.Ratings == nil {
				t.Fatalf("measures=%+v err=%v", res, err)
			}
			got := res.Node.Ratings.Security
			if (tc.want == "") != (got.Grade == nil) || got.Grade != nil && *got.Grade != tc.want {
				t.Fatalf("security=%+v, want %q", got, tc.want)
			}
		})
	}
}

func TestTruncatedCodeQualityKeepsAProvenFailureAndStaysVisible(t *testing.T) {
	analysis, overview := record(t, projectanalysis.OriginServer, scauc.ScanResult{
		CodeQuality: &codequality.Report{Truncated: true}, Findings: []finding.Finding{sastFinding("a", shared.SeverityCritical)},
	})
	if analysis.Gate.Passed || analysis.Gate.Incomplete || overview.Gate.Status != OverviewGateFailed {
		t.Fatalf("gate=%+v, want failed", analysis.Gate)
	}
	if got := analysis.Rating.MissingChecks(); len(got) != 1 || got[0].String() != "code_quality failed (truncated)" {
		t.Fatalf("missing checks=%v", got)
	}
	// The code-quality rule engine reports security problems as well.
	if !analysis.Rating.Unsupported(rating.Security) {
		t.Fatalf("gaps=%+v, want one on security", analysis.Rating.Gaps)
	}
}

func TestDecorationSaysAnIncompleteGateHasNoVerdict(t *testing.T) {
	gaps := []rating.Gap{{Dimension: rating.Security, Missing: []rating.CheckOutcome{{Check: rating.CheckStaticAnalysis, Status: rating.CheckFailed, Reason: "truncated"}}}}
	const note = "`static_analysis failed (truncated)`"
	for name, tc := range map[string]struct {
		gate     qualitygate.Result
		gaps     []rating.Gap
		want     string
		wantNote bool
	}{
		"complete pass":  {qualitygate.Result{Passed: true}, nil, "Quality gate passed", false},
		"incomplete":     {qualitygate.Result{Incomplete: true}, gaps, "Quality gate has no verdict", true},
		"proven failure": {qualitygate.Result{}, gaps, "Quality gate failed", true},
	} {
		t.Run(name, func(t *testing.T) {
			svc, decorator := decorationService(t, true)
			analysis := prAnalysis()
			analysis.Gate, analysis.Rating.Gaps = tc.gate, tc.gaps
			svc.decorateProjectAnalysis(context.Background(), analysis)
			if summary := decorator.got.Summary; !strings.Contains(summary, tc.want) || strings.Contains(summary, note) != tc.wantNote {
				t.Fatalf("summary:\n%s", summary)
			}
		})
	}
}
