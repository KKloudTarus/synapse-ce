package projectuc

import (
	"context"
	"maps"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/finding"
	"github.com/KKloudTarus/synapse-ce/internal/domain/project"
	"github.com/KKloudTarus/synapse-ce/internal/domain/projectanalysis"
	"github.com/KKloudTarus/synapse-ce/internal/domain/rule"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/persistence/memory"
	"github.com/KKloudTarus/synapse-ce/internal/platform/idgen"
)

type tickingClock struct{ now time.Time }

func (c *tickingClock) Now() time.Time {
	c.now = c.now.Add(time.Minute)
	return c.now
}

// A misconfiguration rule can be stored as a bug, so the counts have to come from the stored issues.
func TestListSummariesCountsStoredIssueTypes(t *testing.T) {
	ctx := context.Background()
	store := memory.NewProjectAnalysisStore()
	svc := NewService(memory.NewProjectRepository(), memory.NewEngagementRepository(), &tickingClock{now: time.Date(2026, 9, 5, 12, 0, 0, 0, time.UTC)}, idgen.RandomID{}, &captureAudit{}, true)
	svc.SetAnalysisStore(store)
	svc.SetIssueStore(store)
	svc.SetScanJobs(memory.NewScanJobStore())
	svc.SetRuleCatalog(projectRuleCatalog{rules: map[rule.Key]rule.Rule{
		"no-probe": {Key: "no-probe", Type: rule.TypeBug, Language: "yaml", Qualities: []rule.Quality{rule.QualityReliability}, RemediationEffort: 5},
	}})
	if _, err := svc.Create(ctx, CreateInput{TenantID: "tenant", CreatedBy: "alice", Name: "Project", Key: "project", SourceBinding: project.SourceBinding{Kind: project.SourceLocal, Value: "/repo"}}); err != nil {
		t.Fatal(err)
	}
	misconfig := func(rule, key string) finding.Finding {
		return finding.Finding{DedupKey: key, RuleKey: rule, Kind: finding.KindMisconfig, Severity: shared.SeverityHigh, Status: finding.StatusOpen}
	}
	record := func(findings ...finding.Finding) {
		t.Helper()
		result := prQualityResult("0123456789abcdef0123456789abcdef0123aaaa")
		result.Findings = findings
		if _, err := svc.ImportAnalysis(ctx, "tenant", "project", ImportAnalysisInput{Actor: "ci-bot", CI: projectanalysis.CIContext{Branch: "main"}, Result: result}); err != nil {
			t.Fatal(err)
		}
	}
	check := func(want map[rule.Type]int) {
		t.Helper()
		summaries, err := svc.ListSummaries(ctx, "tenant")
		if err != nil || len(summaries) != 1 {
			t.Fatalf("summaries = %+v, %v", summaries, err)
		}
		if got := summaries[0].IssueTypes; !maps.Equal(got, want) || (got == nil) != (want == nil) {
			t.Fatalf("issue types = %#v, want %#v", got, want)
		}
	}

	record(misconfig("no-probe", "misconfig:no-probe:a.yaml:1"), misconfig("privileged", "misconfig:privileged:a.yaml:2"), prQualityFinding("quality:code-smell:src/a.go:1"))
	check(map[rule.Type]int{rule.TypeBug: 1, rule.TypeVulnerability: 1, rule.TypeCodeSmell: 1})

	// An issue that the latest analysis no longer has is not counted.
	record(misconfig("no-probe", "misconfig:no-probe:a.yaml:1"))
	check(map[rule.Type]int{rule.TypeBug: 1})
	record()
	check(map[rule.Type]int{})

	// An analysis whose issues are not stored has no counts.
	projects, err := svc.List(ctx, "tenant")
	if err != nil {
		t.Fatal(err)
	}
	record(misconfig("no-probe", "misconfig:no-probe:a.yaml:1"))
	latest, err := store.LatestForProjects(ctx, "tenant", []shared.ID{projects[0].ID})
	if err != nil {
		t.Fatal(err)
	}
	unstored := latest[projects[0].ID]
	unstored.ID, unstored.CreatedAt = "without-issues", unstored.CreatedAt.AddDate(0, 0, 1)
	if err := store.Save(ctx, unstored); err != nil {
		t.Fatal(err)
	}
	check(nil)
}
