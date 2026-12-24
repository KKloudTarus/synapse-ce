package projectuc

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/finding"
	"github.com/KKloudTarus/synapse-ce/internal/domain/issue"
	"github.com/KKloudTarus/synapse-ce/internal/domain/project"
	"github.com/KKloudTarus/synapse-ce/internal/domain/projectanalysis"
	"github.com/KKloudTarus/synapse-ce/internal/domain/rating"
	"github.com/KKloudTarus/synapse-ce/internal/domain/scanrun"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/persistence/memory"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/codequality"
	scauc "github.com/KKloudTarus/synapse-ce/internal/usecase/sca"
)

// critical returns the findings numbered from up to, not including, to.
func critical(from, to int) []finding.Finding {
	var out []finding.Finding
	for i := from; i < to; i++ {
		out = append(out, sastFinding(fmt.Sprintf("%03d", i), shared.SeverityCritical))
	}
	return out
}

func changedLinesReport() *codequality.Report {
	return &codequality.Report{Rating: rating.Report{Gaps: rating.AddGap(nil, rating.Security, rating.ChangedLines())}}
}

func TestChangedLinesResultNeverStandsForTheProject(t *testing.T) {
	ctx := context.Background()
	svc, analyses, _, _ := newImportService(t)
	svc.clock = &steppingClock{now: time.Date(2026, 9, 5, 12, 0, 0, 0, time.UTC)}
	svc.SetIssueStore(analyses)
	if err := svc.SetCursorSecret(testCursorKey); err != nil {
		t.Fatal(err)
	}
	push := func(report *codequality.Report, findings []finding.Finding, outcomes ...scanrun.EngineOutcome) projectanalysis.Analysis {
		t.Helper()
		analysis, err := svc.ImportAnalysis(ctx, "tenant", "project", ImportAnalysisInput{Actor: "ci-bot", CI: projectanalysis.CIContext{}, Result: &scauc.ScanResult{Findings: findings, CodeQuality: report, EngineOutcomes: outcomes}})
		if err != nil {
			t.Fatal(err)
		}
		return analysis
	}
	// currentID asserts that every view of the Project's state shows the analysis with this id.
	currentID := func(want string, issues int) {
		t.Helper()
		overview, err := svc.Overview(ctx, "tenant", "project", "")
		if err != nil || overview.LatestAnalysis == nil || overview.LatestAnalysis.ID != want {
			t.Fatalf("overview=%+v err=%v, want analysis %s", overview.LatestAnalysis, err, want)
		}
		summaries, err := svc.ListSummaries(ctx, "tenant")
		if err != nil || len(summaries) != 1 || summaries[0].LatestAnalysis == nil || summaries[0].LatestAnalysis.ID != want {
			t.Fatalf("project list=%+v err=%v", summaries, err)
		}
		latest, err := svc.LatestAnalysis(ctx, "tenant", "project", "")
		if err != nil || latest.Analysis.ID != want {
			t.Fatalf("latest analysis=%s err=%v", latest.Analysis.ID, err)
		}
		for _, branch := range []string{"", latest.Analysis.Branch()} {
			measures, err := svc.GetMeasures(ctx, "tenant", "project", branch, "", []string{"issues"}, 50, "")
			if err != nil || measures.Analysis == nil || measures.Analysis.ID != want {
				t.Fatalf("branch %q measures=%+v err=%v", branch, measures.Analysis, err)
			}
		}
		for _, branch := range []string{"", latest.Analysis.Branch()} {
			page, err := svc.ListIssues(ctx, "tenant", "project", branch, issue.ListFilter{Limit: 200})
			if err != nil || page.Summary.Total != issues {
				t.Fatalf("branch %q issue list total=%d err=%v, want %d", branch, page.Summary.Total, err, issues)
			}
		}
	}

	main := push(nil, critical(0, 60))
	currentID(main.ID, 60)

	change := push(changedLinesReport(), critical(60, 64))
	if !change.ChangedLinesOnly() || change.Delta != nil || change.NewCode.PreviousID != main.ID || change.NewCode.Counts.Total != 4 {
		t.Fatalf("change: gaps=%+v delta=%+v new=%+v", change.Rating.Gaps, change.Delta, change.NewCode)
	}
	if change.Gate.Passed || change.Gate.Incomplete {
		t.Fatalf("change gate=%+v, want failed on the 4 new critical findings", change.Gate)
	}
	currentID(main.ID, 60)

	clean := push(changedLinesReport(), nil)
	if clean.Gate.Passed || !clean.Gate.Incomplete {
		t.Fatalf("clean change gate=%+v, want incomplete", clean.Gate)
	}
	// The scan budget can stop the code-quality engine too; the result is still limited to changed lines.
	stopped := push(changedLinesReport(), nil, scanrun.EngineOutcome{Engine: "code_quality", Execution: scanrun.EngineTimedOut, Reason: scanrun.ReasonDeadlineExceeded})
	if !stopped.ChangedLinesOnly() || !stopped.Rating.Unsupported(rating.Reliability) {
		t.Fatalf("stopped gaps=%+v", stopped.Rating.Gaps)
	}
	currentID(main.ID, 60)

	full := push(nil, critical(0, 64))
	if full.NewCode.PreviousID != main.ID || full.NewCode.Counts.BySeverity["critical"] != 4 || full.Delta == nil || full.Delta.Issues.Total != 4 {
		t.Fatalf("full: new=%+v delta=%+v, want 4 new against %s", full.NewCode, full.Delta, main.ID)
	}
	currentID(full.ID, 64)
	page, err := analyses.ListIssues(ctx, "tenant", shared.ID(full.ProjectID), issue.ListFilter{Limit: 200})
	if err != nil {
		t.Fatal(err)
	}
	listedNew := 0
	for _, item := range page.Items {
		if item.IsNew {
			listedNew++
		}
	}
	if listedNew != 4 {
		t.Fatalf("issue list marks %d new, want 4", listedNew)
	}
	history, _, err := svc.ListAnalyses(ctx, "tenant", "project", "", 10, time.Time{}, "")
	if err != nil || len(history) != 5 {
		t.Fatalf("history=%d err=%v, want all 5 analyses", len(history), err)
	}
}

func TestProjectWithOnlyAChangedLinesResultReadsAsNotAnalyzed(t *testing.T) {
	analysis, overview := record(t, projectanalysis.OriginCI, scauc.ScanResult{Findings: critical(0, 1), CodeQuality: changedLinesReport()})
	if overview.State != OverviewStateNotAnalyzed || analysis.NewCode.PreviousID != "" {
		t.Fatalf("overview=%s analysis=%+v", overview.State, analysis.NewCode)
	}
}

func TestSourceComparisonSkipsAChangedLinesAnalysis(t *testing.T) {
	ctx := context.Background()
	store := memory.NewProjectAnalysisStore()
	save := func(id, commit string, gaps []rating.Gap) {
		if err := store.Save(ctx, projectanalysis.Analysis{ID: id, TenantID: "tenant", ProjectID: "p1", CreatedAt: time.Unix(int64(len(commit)), 0), SourceRef: "main", SourceCommit: commit,
			SourceRevision: projectanalysis.SourceRevision{Kind: projectanalysis.ScanKindGit}, Rating: rating.Report{Gaps: gaps}}); err != nil {
			t.Fatal(err)
		}
	}
	svc := &Service{analyses: store}
	p := &project.Project{ID: "p1", TenantID: "tenant", SourceBinding: project.SourceBinding{Kind: project.SourceGit, Value: "https://example.test/repo.git", Ref: "main"}}
	save("full", "a", nil)
	save("change", "bb", changedLinesReport().Rating.Gaps)
	request, err := svc.projectAcquireRequest(ctx, p)
	if err != nil || request.BaseCommit != "a" {
		t.Fatalf("base commit=%q err=%v, want the full analysis", request.BaseCommit, err)
	}
	if _, err := store.Latest(ctx, "tenant", "p1", "other"); !errors.Is(err, shared.ErrNotFound) {
		t.Fatalf("latest on an unknown branch err=%v", err)
	}
}
