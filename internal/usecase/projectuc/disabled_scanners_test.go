package projectuc

import (
	"context"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/finding"
	"github.com/KKloudTarus/synapse-ce/internal/domain/measure"
	"github.com/KKloudTarus/synapse-ce/internal/domain/projectanalysis"
	"github.com/KKloudTarus/synapse-ce/internal/domain/qualitygate"
	"github.com/KKloudTarus/synapse-ce/internal/domain/scanrun"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/persistence/memory"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/codequality"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
	qualitygatesuc "github.com/KKloudTarus/synapse-ce/internal/usecase/qualitygates"
	scauc "github.com/KKloudTarus/synapse-ce/internal/usecase/sca"
)

func allCodeQualityChecks() *codequality.Report {
	return &codequality.Report{
		Duplication: &measure.DuplicationReport{TotalLines: 10},
		ASTCoverage: []codequality.ASTOutcome{
			{Dimension: "structural", Status: "completed"},
			{Dimension: "bugs", Status: "completed"},
		},
	}
}

func completedEngine(engine string) scanrun.EngineOutcome {
	return scanrun.EngineOutcome{
		Engine:    engine,
		Required:  true,
		Execution: scanrun.EngineCompleted,
		Coverage:  scanrun.CoverageComplete,
		Reason:    scanrun.ReasonNone,
	}
}

func disabledEngine(engine string) scanrun.EngineOutcome {
	return scanrun.EngineOutcome{
		Engine:    engine,
		Required:  false,
		Execution: scanrun.EngineNotRun,
		Coverage:  scanrun.CoverageNotApplicable,
		Reason:    scanrun.ReasonNotSelected,
	}
}

func importWithManagedGate(t *testing.T, gate qualitygate.Gate, result scauc.ScanResult) (projectanalysis.Analysis, Overview) {
	t.Helper()
	ctx := context.Background()
	svc, _, _, _ := newImportService(t)
	if len(gate.Conditions) > 0 {
		gates := memory.NewQualityGateStore()
		mutator := memory.NewQualityGateMutator(gates, svc.repo.(*memory.ProjectRepository), &captureAudit{})
		gateSvc := qualitygatesuc.NewService(gates, &captureAudit{}, fixedClock{now: time.Date(2026, 9, 5, 12, 0, 0, 0, time.UTC)})
		gateSvc.SetMutator(mutator)
		svc.SetQualityGates(gateSvc)
		svc.SetQualityGateMutator(mutator)
		if _, err := gateSvc.Create(ctx, "alice", "tenant", gate); err != nil {
			t.Fatal(err)
		}
		if _, err := svc.AssignGate(ctx, "alice", "tenant", "project", gate.Key); err != nil {
			t.Fatal(err)
		}
	}
	analysis, err := svc.ImportAnalysis(ctx, "tenant", "project", ImportAnalysisInput{Actor: "ci-bot", Result: &result})
	if err != nil {
		t.Fatal(err)
	}
	overview, err := svc.Overview(ctx, "tenant", "project", "")
	if err != nil {
		t.Fatal(err)
	}
	return analysis, overview
}

func TestPushedScanWithSecretOrMisconfigOffMarksDefaultGateIncomplete(t *testing.T) {
	cases := []struct {
		name           string
		outcomes       []scanrun.EngineOutcome
		wantPassed     bool
		wantIncomplete bool
		wantMissing    []string
	}{
		{
			name:        "all scanners on",
			outcomes:    []scanrun.EngineOutcome{completedEngine("sast"), completedEngine("secrets"), completedEngine("iac")},
			wantPassed:  true,
			wantMissing: nil,
		},
		{
			name:           "secret scan off",
			outcomes:       []scanrun.EngineOutcome{completedEngine("sast"), disabledEngine("secrets"), completedEngine("iac")},
			wantIncomplete: true,
			wantMissing:    []string{"secret_scan unavailable (not_selected)"},
		},
		{
			name:           "misconfig scan off",
			outcomes:       []scanrun.EngineOutcome{completedEngine("sast"), completedEngine("secrets"), disabledEngine("iac")},
			wantIncomplete: true,
			wantMissing:    []string{"misconfig_scan unavailable (not_selected)"},
		},
		{
			name:           "both secret and misconfig off",
			outcomes:       []scanrun.EngineOutcome{completedEngine("sast"), disabledEngine("secrets"), disabledEngine("iac")},
			wantIncomplete: true,
			wantMissing:    []string{"secret_scan unavailable (not_selected)", "misconfig_scan unavailable (not_selected)"},
		},
		{
			name:           "all three security scanners off",
			outcomes:       []scanrun.EngineOutcome{disabledEngine("sast"), disabledEngine("secrets"), disabledEngine("iac")},
			wantIncomplete: true,
			wantMissing:    []string{"static_analysis unavailable (not_selected)", "secret_scan unavailable (not_selected)", "misconfig_scan unavailable (not_selected)"},
		},
		{
			name: "scanners not applicable",
			outcomes: []scanrun.EngineOutcome{
				completedEngine("sast"),
				{Engine: "secrets", Execution: scanrun.EngineNotRun, Coverage: scanrun.CoverageNotApplicable, Reason: scanrun.ReasonNotApplicable},
				{Engine: "iac", Execution: scanrun.EngineNotRun, Coverage: scanrun.CoverageNotApplicable, Reason: scanrun.ReasonNotApplicable},
			},
			wantPassed: true,
		},
		{
			name: "all scanners on with unrendered helm charts stays unchanged",
			outcomes: []scanrun.EngineOutcome{
				completedEngine("sast"),
				completedEngine("secrets"),
				{Engine: "iac", Required: true, Execution: scanrun.EngineCompleted, Coverage: scanrun.CoveragePartial, Reason: scanrun.ReasonUnrenderedCharts},
			},
			wantPassed: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			analysis, overview := record(t, projectanalysis.OriginCI, scauc.ScanResult{
				CodeQuality:    allCodeQualityChecks(),
				EngineOutcomes: tc.outcomes,
			})
			if analysis.Gate.Passed != tc.wantPassed || analysis.Gate.Incomplete != tc.wantIncomplete {
				t.Fatalf("gate=%+v, want passed=%v incomplete=%v", analysis.Gate, tc.wantPassed, tc.wantIncomplete)
			}
			var gotMissing []string
			for _, o := range analysis.Rating.MissingChecks() {
				gotMissing = append(gotMissing, o.String())
			}
			if !reflect.DeepEqual(gotMissing, tc.wantMissing) {
				t.Fatalf("missing=%q, want %q", gotMissing, tc.wantMissing)
			}
			if tc.wantIncomplete {
				if overview.Gate.Status != OverviewGateIncomplete || len(overview.LatestAnalysis.Gaps) == 0 {
					t.Fatalf("overview gate=%+v gaps=%+v, want incomplete with gaps", overview.Gate, overview.LatestAnalysis.Gaps)
				}
				assertRatingUnavailable(t, overview.Overall.Security, ReasonRatingNotAvailable)
				assertRatingUnavailable(t, overview.NewCode.Security, ReasonRatingNotAvailable)
			} else if overview.Gate.Status != OverviewGatePassed || overview.Overall.Security.Grade == nil {
				t.Fatalf("overview gate=%+v security=%+v, want passed with security grade", overview.Gate, overview.Overall.Security)
			}
		})
	}
}

func TestServerScanWithSecretOrMisconfigOffStaysUnchanged(t *testing.T) {
	analysis, overview := record(t, projectanalysis.OriginServer, scauc.ScanResult{
		CodeQuality:    allCodeQualityChecks(),
		EngineOutcomes: []scanrun.EngineOutcome{completedEngine("sast"), disabledEngine("secrets"), disabledEngine("iac")},
	})
	if !analysis.Gate.Passed || analysis.Gate.Incomplete || len(analysis.Rating.Gaps) != 0 || overview.Gate.Status != OverviewGatePassed {
		t.Fatalf("server scan with scanners off changed: gate=%+v gaps=%+v overview=%+v", analysis.Gate, analysis.Rating.Gaps, overview.Gate)
	}
}

func TestPushedScanGateCompletenessDependsOnWhetherGateReadsScannerResults(t *testing.T) {
	gate := func(key, metric string, op qualitygate.Op, threshold float64) qualitygate.Gate {
		return qualitygate.Gate{
			Key:        key,
			Name:       key,
			Conditions: []qualitygate.Condition{{Metric: metric, Op: op, Threshold: threshold}},
		}
	}
	secretOff := []scanrun.EngineOutcome{completedEngine("sast"), disabledEngine("secrets"), completedEngine("iac")}
	misconfigOff := []scanrun.EngineOutcome{completedEngine("sast"), completedEngine("secrets"), disabledEngine("iac")}

	cases := []struct {
		name           string
		gate           qualitygate.Gate
		outcomes       []scanrun.EngineOutcome
		wantPassed     bool
		wantIncomplete bool
	}{
		{name: "new_secret with secret scan off", gate: gate("sec", qualitygate.MetricNewSecret, qualitygate.OpLE, 0), outcomes: secretOff, wantIncomplete: true},
		{name: "new_secret with misconfig scan off", gate: gate("sec", qualitygate.MetricNewSecret, qualitygate.OpLE, 0), outcomes: misconfigOff, wantPassed: true},
		{name: "new_high with secret scan off", gate: gate("hi", qualitygate.MetricNewHigh, qualitygate.OpLE, 0), outcomes: secretOff, wantIncomplete: true},
		{name: "new_high with misconfig scan off", gate: gate("hi", qualitygate.MetricNewHigh, qualitygate.OpLE, 0), outcomes: misconfigOff, wantIncomplete: true},
		{name: "security_rating with secret scan off", gate: gate("srat", qualitygate.MetricSecurityRating, qualitygate.OpLE, 1), outcomes: secretOff, wantIncomplete: true},
		{name: "security_rating with misconfig scan off", gate: gate("srat", qualitygate.MetricSecurityRating, qualitygate.OpLE, 1), outcomes: misconfigOff, wantIncomplete: true},
		{name: "hotspots_reviewed with secret scan off", gate: gate("hs", qualitygate.MetricSecurityHotspotsReviewed, qualitygate.OpGE, 100), outcomes: secretOff, wantPassed: true},
		{name: "hotspots_reviewed with misconfig scan off", gate: gate("hs", qualitygate.MetricSecurityHotspotsReviewed, qualitygate.OpGE, 100), outcomes: misconfigOff, wantIncomplete: true},
		{name: "reliability_rating with secret scan off", gate: gate("rel", qualitygate.MetricReliability, qualitygate.OpLE, 1), outcomes: secretOff, wantPassed: true},
		{name: "reliability_rating with misconfig scan off", gate: gate("rel", qualitygate.MetricReliability, qualitygate.OpLE, 1), outcomes: misconfigOff, wantPassed: true},
		{name: "maintainability_rating with secret scan off", gate: gate("mnt", qualitygate.MetricMaintainability, qualitygate.OpLE, 1), outcomes: secretOff, wantPassed: true},
		{name: "maintainability_rating with misconfig scan off", gate: gate("mnt", qualitygate.MetricMaintainability, qualitygate.OpLE, 1), outcomes: misconfigOff, wantPassed: true},
		{name: "duplication with secret scan off", gate: gate("dup", qualitygate.MetricDuplicationPct, qualitygate.OpLE, 3), outcomes: secretOff, wantPassed: true},
		{name: "duplication with misconfig scan off", gate: gate("dup", qualitygate.MetricDuplicationPct, qualitygate.OpLE, 3), outcomes: misconfigOff, wantPassed: true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			analysis, _ := importWithManagedGate(t, tc.gate, scauc.ScanResult{
				CodeQuality:    allCodeQualityChecks(),
				EngineOutcomes: tc.outcomes,
			})
			if analysis.Gate.Passed != tc.wantPassed || analysis.Gate.Incomplete != tc.wantIncomplete {
				t.Fatalf("gate=%+v, want passed=%v incomplete=%v", analysis.Gate, tc.wantPassed, tc.wantIncomplete)
			}
		})
	}
}

func TestPushedScanWithDisabledScannerPreservesProvenFailureAndNamesScannerInSurfaces(t *testing.T) {
	proven, overview := record(t, projectanalysis.OriginCI, scauc.ScanResult{
		CodeQuality:    allCodeQualityChecks(),
		EngineOutcomes: []scanrun.EngineOutcome{completedEngine("sast"), disabledEngine("secrets"), disabledEngine("iac")},
		Findings:       []finding.Finding{sastFinding("crit", shared.SeverityCritical)},
	})
	if proven.Gate.Passed || proven.Gate.Incomplete || overview.Gate.Status != OverviewGateFailed {
		t.Fatalf("proven failure gate=%+v overview=%+v, want failed", proven.Gate, overview.Gate)
	}
	if overview.Overall.Security.Grade == nil || *overview.Overall.Security.Grade != OverviewGradeE {
		t.Fatalf("overview security=%+v, want grade E", overview.Overall.Security)
	}
	if got := proven.Rating.MissingChecks(); len(got) != 2 || got[0].Check != "secret_scan" || got[1].Check != "misconfig_scan" {
		t.Fatalf("missing checks=%+v, want secret_scan and misconfig_scan", got)
	}

	// PR decoration must name both disabled scanners.
	svc, decorator := decorationService(t, true)
	analysis := prAnalysis()
	analysis.Gate = qualitygate.Result{Incomplete: true}
	analysis.Rating.Gaps = proven.Rating.Gaps
	svc.decorateProjectAnalysis(context.Background(), analysis)
	for _, want := range []string{"Quality gate has no verdict", "`secret_scan unavailable (not_selected)`", "`misconfig_scan unavailable (not_selected)`"} {
		if !strings.Contains(decorator.got.Summary, want) {
			t.Errorf("decoration summary missing %q:\n%s", want, decorator.got.Summary)
		}
	}
}

func TestPushedScanDisabledScannerEdgeCases(t *testing.T) {
	t.Run("reverse outcome order and duplicates are deduplicated and sanitized", func(t *testing.T) {
		analysis, _ := record(t, projectanalysis.OriginCI, scauc.ScanResult{
			CodeQuality: allCodeQualityChecks(),
			EngineOutcomes: []scanrun.EngineOutcome{
				{Engine: "iac", Execution: scanrun.EngineNotRun, Coverage: scanrun.CoverageNotApplicable, Reason: scanrun.EngineReason("`bad` [link](https://example.invalid)")},
				{Engine: "secrets", Execution: scanrun.EngineNotRun, Coverage: scanrun.CoverageNotApplicable, Reason: scanrun.ReasonNone},
				{Engine: "secrets", Execution: scanrun.EngineNotRun, Coverage: scanrun.CoverageNotApplicable, Reason: scanrun.ReasonNone},
				{Engine: "sast", Required: true, Execution: scanrun.EngineCompleted, Coverage: scanrun.CoveragePartial, Reason: scanrun.ReasonTruncated},
			},
		})
		if analysis.Gate.Passed || !analysis.Gate.Incomplete {
			t.Fatalf("gate=%+v, want incomplete", analysis.Gate)
		}
		if analysis.ChangedLinesOnly() {
			t.Fatal("disabled scanners must not mark the analysis as changed_lines_only")
		}
		var got []string
		for _, o := range analysis.Rating.MissingChecks() {
			got = append(got, o.String())
		}
		want := []string{"misconfig_scan unavailable", "secret_scan unavailable", "static_analysis failed (truncated)"}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("missing=%q, want %q", got, want)
		}
	})

	t.Run("other not_run reasons on CI", func(t *testing.T) {
		for _, reason := range []scanrun.EngineReason{scanrun.ReasonDisabled, scanrun.ReasonUnavailable, scanrun.ReasonBudgetExhausted} {
			analysis, _ := record(t, projectanalysis.OriginCI, scauc.ScanResult{
				CodeQuality: allCodeQualityChecks(),
				EngineOutcomes: []scanrun.EngineOutcome{
					completedEngine("sast"),
					{Engine: "secrets", Execution: scanrun.EngineNotRun, Coverage: scanrun.CoverageUnknown, Reason: reason},
					completedEngine("iac"),
				},
			})
			if analysis.Gate.Passed || !analysis.Gate.Incomplete {
				t.Fatalf("reason %q: gate=%+v, want incomplete", reason, analysis.Gate)
			}
			got := analysis.Rating.MissingChecks()
			if len(got) != 1 || got[0].Check != "secret_scan" || got[0].Reason != string(reason) {
				t.Fatalf("reason %q: missing=%+v", reason, got)
			}
		}
	})

	t.Run("baseline check changes, measures ratings, and scan job status", func(t *testing.T) {
		ctx := context.Background()
		svc, _, jobs, _ := newImportService(t)
		if err := svc.SetCursorSecret(testCursorKey); err != nil {
			t.Fatal(err)
		}
		clock := &steppingClock{now: fixedClock{}.now.AddDate(2025, 0, 0)}
		svc.clock = clock

		push := func(outcomes []scanrun.EngineOutcome) projectanalysis.Analysis {
			t.Helper()
			res := pipelineResult()
			res.Findings = nil
			res.CodeQuality.Findings = nil
			res.CodeQuality.Duplication = &measure.DuplicationReport{TotalLines: 10}
			res.CodeQuality.ASTCoverage = allCodeQualityChecks().ASTCoverage
			res.EngineOutcomes = outcomes
			a, err := svc.ImportAnalysis(ctx, "tenant", "project", ImportAnalysisInput{Actor: "ci-bot", Result: res})
			if err != nil {
				t.Fatal(err)
			}
			return a
		}

		allOn := push([]scanrun.EngineOutcome{completedEngine("sast"), completedEngine("secrets"), completedEngine("iac")})
		if !allOn.Gate.Passed || allOn.Gate.Incomplete {
			t.Fatalf("all on gate=%+v, want passed", allOn.Gate)
		}

		secOff := push([]scanrun.EngineOutcome{completedEngine("sast"), disabledEngine("secrets"), completedEngine("iac")})
		if secOff.Gate.Passed || !secOff.Gate.Incomplete {
			t.Fatalf("secret off gate=%+v, want incomplete", secOff.Gate)
		}
		if !reflect.DeepEqual(secOff.NewCode.DroppedChecks, []string{"secret_scan"}) || secOff.NewCode.AddedChecks != nil {
			t.Fatalf("dropped=%v added=%v, want dropped=[secret_scan]", secOff.NewCode.DroppedChecks, secOff.NewCode.AddedChecks)
		}
		job, err := jobs.GetJob(ctx, secOff.ID)
		if err != nil || job.Status != ports.ScanSucceeded {
			t.Fatalf("import scan job status=%v err=%v, want succeeded", job.Status, err)
		}
		measures, err := svc.GetMeasures(ctx, "tenant", "project", "", "", []string{"ratings"}, 50, "")
		if err != nil || measures.Node == nil || measures.Node.Ratings == nil {
			t.Fatalf("measures=%+v err=%v", measures, err)
		}
		if measures.Node.Ratings.Security.Availability != AvailabilityUnavailable || measures.Node.Ratings.Security.Grade != nil {
			t.Fatalf("measures security=%+v, want unavailable", measures.Node.Ratings.Security)
		}
		if measures.Node.Ratings.Reliability.Availability != AvailabilityAvailable || measures.Node.Ratings.Maintainability.Availability != AvailabilityAvailable {
			t.Fatalf("measures reliability/maintainability changed: %+v", measures.Node.Ratings)
		}

		misOff := push([]scanrun.EngineOutcome{completedEngine("sast"), completedEngine("secrets"), disabledEngine("iac")})
		if !reflect.DeepEqual(misOff.NewCode.AddedChecks, []string{"secret_scan"}) || !reflect.DeepEqual(misOff.NewCode.DroppedChecks, []string{"misconfig_scan"}) {
			t.Fatalf("added=%v dropped=%v, want added=[secret_scan] dropped=[misconfig_scan]", misOff.NewCode.AddedChecks, misOff.NewCode.DroppedChecks)
		}
	})
}
