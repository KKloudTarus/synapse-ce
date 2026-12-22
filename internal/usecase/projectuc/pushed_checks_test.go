package projectuc

import (
	"context"
	"reflect"
	"strings"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/domain/measure"
	"github.com/KKloudTarus/synapse-ce/internal/domain/projectanalysis"
	"github.com/KKloudTarus/synapse-ce/internal/domain/qualitygate"
	"github.com/KKloudTarus/synapse-ce/internal/domain/rating"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/codequality"
	scauc "github.com/KKloudTarus/synapse-ce/internal/usecase/sca"
)

func astReport(structural, bugs codequality.ASTOutcome) *codequality.Report {
	structural.Dimension, bugs.Dimension = "structural", "bugs"
	return &codequality.Report{Duplication: &measure.DuplicationReport{}, ASTCoverage: []codequality.ASTOutcome{structural, bugs}}
}

// notRequestedReport is what a CLI without the structural and bug checks sends.
func notRequestedReport() *codequality.Report {
	report := &codequality.Report{Duplication: &measure.DuplicationReport{}}
	report.Rating = rating.Qualify(rating.Report{}, []rating.CheckOutcome{{Check: "duplication", Status: rating.CheckCompleted}})
	return report
}

func TestPushedAnalysisNeedsTheStructuralAndBugChecks(t *testing.T) {
	completed := codequality.ASTOutcome{Status: "completed"}
	unavailable := codequality.ASTOutcome{Status: "unavailable", Reason: "backend_unavailable"}
	failed := codequality.ASTOutcome{Status: "failed", Reason: "analysis_failed"}
	gate := func(metric string) qualitygate.Gate {
		return qualitygate.Gate{Conditions: []qualitygate.Condition{{Metric: metric, Op: qualitygate.OpLE, Threshold: 1}}}
	}
	cases := []struct {
		name    string
		origin  projectanalysis.Origin
		report  *codequality.Report
		gate    qualitygate.Gate
		pass    bool
		missing []string
	}{
		{name: "every check completed", origin: projectanalysis.OriginCI, report: astReport(completed, completed), pass: true},
		{name: "older CLI", origin: projectanalysis.OriginCI, report: notRequestedReport(), missing: []string{"structural unavailable (not_requested)", "bugs unavailable (not_requested)"}},
		{name: "CLI without outcomes", origin: projectanalysis.OriginCI, report: &codequality.Report{Duplication: &measure.DuplicationReport{}}, missing: []string{"structural unavailable (not_requested)", "bugs unavailable (not_requested)"}},
		{name: "CLI that says it did not ask", origin: projectanalysis.OriginCI, report: astReport(codequality.ASTOutcome{Status: "not_requested"}, completed), missing: []string{"structural unavailable (not_requested)"}},
		{name: "no duplication measure", origin: projectanalysis.OriginCI, report: &codequality.Report{ASTCoverage: astReport(completed, completed).ASTCoverage}, gate: gate(qualitygate.MetricMaintainability), missing: []string{"duplication unavailable (not_requested)"}},
		{name: "no code-quality report", origin: projectanalysis.OriginCI, missing: []string{"duplication unavailable (not_requested)", "structural unavailable (not_requested)", "bugs unavailable (not_requested)"}},
		{name: "helper missing", origin: projectanalysis.OriginCI, report: astReport(unavailable, unavailable), missing: []string{"structural unavailable (backend_unavailable)", "bugs unavailable (backend_unavailable)"}},
		{name: "one check failed", origin: projectanalysis.OriginCI, report: astReport(completed, failed), missing: []string{"bugs failed (analysis_failed)"}},
		{name: "unknown status and free-text reason", origin: projectanalysis.OriginCI, report: astReport(codequality.ASTOutcome{Status: "fine"}, codequality.ASTOutcome{Status: "failed", Reason: "`x` [y](https://example.invalid)"}), missing: []string{"structural unavailable (not_requested)", "bugs failed"}},
		{name: "a finding count depends on the checks", origin: projectanalysis.OriginCI, report: notRequestedReport(), gate: gate(qualitygate.MetricNewHigh), missing: []string{"structural unavailable (not_requested)", "bugs unavailable (not_requested)"}},
		{name: "the security grade depends on the structural check", origin: projectanalysis.OriginCI, report: astReport(unavailable, completed), gate: gate(qualitygate.MetricSecurityRating), missing: []string{"structural unavailable (backend_unavailable)"}},
		{name: "the security grade does not depend on the bug check", origin: projectanalysis.OriginCI, report: astReport(completed, failed), gate: gate(qualitygate.MetricSecurityRating), pass: true, missing: []string{"bugs failed (analysis_failed)"}},
		{name: "a secret count does not", origin: projectanalysis.OriginCI, report: notRequestedReport(), gate: gate(qualitygate.MetricNewSecret), pass: true, missing: []string{"structural unavailable (not_requested)", "bugs unavailable (not_requested)"}},
		{name: "a server may choose not to ask", origin: projectanalysis.OriginServer, report: notRequestedReport(), pass: true},
		{name: "a server without a code-quality engine", origin: projectanalysis.OriginServer, pass: true},
		{name: "helper missing on a server", origin: projectanalysis.OriginServer, report: func() *codequality.Report {
			r := astReport(unavailable, unavailable)
			r.Rating = rating.Qualify(rating.Report{}, []rating.CheckOutcome{{Check: "duplication", Status: rating.CheckCompleted}, {Check: "structural", Status: rating.CheckUnavailable}, {Check: "bugs", Status: rating.CheckUnavailable}})
			return r
		}(), missing: []string{"structural unavailable", "bugs unavailable"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var analysis projectanalysis.Analysis
			var overview Overview
			if len(tc.gate.Conditions) > 0 {
				// An import never carries a gate, so the Project's gate is evaluated here directly.
				var err error
				analysis, err = projectanalysis.Build(projectanalysis.Input{ID: "a", ProjectID: "p", Gate: tc.gate, RatingGaps: analysisRatingGaps(&scauc.ScanResult{CodeQuality: tc.report}, tc.origin)})
				if err != nil {
					t.Fatal(err)
				}
			} else {
				analysis, overview = record(t, tc.origin, scauc.ScanResult{CodeQuality: tc.report})
				if incomplete := overview.Gate.Status == OverviewGateIncomplete; incomplete == tc.pass {
					t.Fatalf("overview gate=%+v", overview.Gate)
				}
				if missing := tc.missing != nil; missing != (overview.Overall.Reliability.Grade == nil) {
					t.Fatalf("overview reliability=%+v", overview.Overall.Reliability)
				}
				if missing := strings.Contains(strings.Join(tc.missing, " "), "structural"); missing != (overview.Overall.Security.Grade == nil) {
					t.Fatalf("overview security=%+v", overview.Overall.Security)
				}
			}
			if analysis.Gate.Passed != tc.pass || analysis.Gate.Incomplete == tc.pass {
				t.Fatalf("gate=%+v, want passed=%v", analysis.Gate, tc.pass)
			}
			var missing []string
			for _, o := range analysis.Rating.MissingChecks() {
				missing = append(missing, o.String())
			}
			if !reflect.DeepEqual(missing, tc.missing) {
				t.Fatalf("missing=%q, want %q", missing, tc.missing)
			}
		})
	}
}

func TestMixedScansNameTheChecksThatChanged(t *testing.T) {
	ctx := context.Background()
	svc, _, _, engagements := newImportService(t)
	clock := &steppingClock{now: fixedClock{}.now.AddDate(2025, 0, 0)}
	svc.clock = clock
	completed := astReport(codequality.ASTOutcome{Status: "completed"}, codequality.ASTOutcome{Status: "completed"})
	push := func(report *codequality.Report) projectanalysis.NewCode {
		t.Helper()
		analysis, err := svc.ImportAnalysis(ctx, "tenant", "project", ImportAnalysisInput{Actor: "ci-bot", Result: &scauc.ScanResult{CodeQuality: report}})
		if err != nil {
			t.Fatal(err)
		}
		return analysis.NewCode
	}
	scan := func(id string) projectanalysis.NewCode {
		t.Helper()
		e, err := engagements.GetByProjectID(ctx, "tenant", shared.ID(mustProjectID(t, svc)))
		if err != nil {
			t.Fatal(err)
		}
		if err := svc.RecordProjectAnalysis(ctx, e.ID, id, clock.Now(), &scauc.ScanResult{CodeQuality: completed}); err != nil {
			t.Fatal(err)
		}
		latest, err := svc.LatestAnalysis(ctx, "tenant", "project", "")
		if err != nil || latest.Analysis.ID != id {
			t.Fatalf("latest=%s err=%v", latest.Analysis.ID, err)
		}
		return latest.Analysis.NewCode
	}
	checks := []string{"bugs", "structural"}

	if first := push(notRequestedReport()); first.CheckChangeNote() != "" {
		t.Fatalf("a first analysis has no baseline to differ from: %+v", first)
	}
	if got := scan("job-server"); !reflect.DeepEqual(got.AddedChecks, checks) || got.DroppedChecks != nil || !strings.Contains(got.CheckChangeNote(), "count as new") {
		t.Fatalf("server scan after an older CLI: %+v", got)
	}
	if got := push(completed); got.CheckChangeNote() != "" {
		t.Fatalf("the same checks ran, so there is nothing to say: %+v", got)
	}
	if got := push(notRequestedReport()); !reflect.DeepEqual(got.DroppedChecks, checks) || got.AddedChecks != nil || !strings.Contains(got.CheckChangeNote(), "missing, not fixed") {
		t.Fatalf("older CLI after a full scan: %+v", got)
	}
	overview, err := svc.Overview(ctx, "tenant", "project", "")
	if err != nil || !reflect.DeepEqual(overview.LatestAnalysis.NewCode.DroppedChecks, checks) {
		t.Fatalf("overview=%+v err=%v", overview.LatestAnalysis, err)
	}
}

func TestDecorationNamesTheChecksThatChanged(t *testing.T) {
	svc, decorator := decorationService(t, true)
	analysis := prAnalysis()
	svc.decorateProjectAnalysis(context.Background(), analysis)
	if strings.Contains(decorator.got.Summary, "baseline") {
		t.Fatalf("same checks, summary:\n%s", decorator.got.Summary)
	}
	analysis.NewCode.AddedChecks = []string{"bugs"}
	svc.decorateProjectAnalysis(context.Background(), analysis)
	if !strings.Contains(decorator.got.Summary, "not in the baseline: bugs") {
		t.Fatalf("summary:\n%s", decorator.got.Summary)
	}
}
