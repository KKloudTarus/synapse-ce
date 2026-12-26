package projectuc

import (
	"context"
	"errors"
	"os"
	"reflect"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/finding"
	"github.com/KKloudTarus/synapse-ce/internal/domain/issue"
	"github.com/KKloudTarus/synapse-ce/internal/domain/project"
	"github.com/KKloudTarus/synapse-ce/internal/domain/projectanalysis"
	"github.com/KKloudTarus/synapse-ce/internal/domain/rule"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/persistence/memory"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/persistence/postgres"
	"github.com/KKloudTarus/synapse-ce/internal/platform/idgen"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

type steppingClock struct{ now time.Time }

func (c *steppingClock) Now() time.Time {
	c.now = c.now.Add(time.Minute)
	return c.now
}

func branchFinding(key, file string, line int, severity shared.Severity) finding.Finding {
	f := prQualityFinding(key)
	f.Title, f.Severity = key, severity
	f.SourceLocation = &finding.SourceLocation{File: file, StartLine: line, EndLine: line}
	return f
}

const (
	sharedIssue  = "quality:code-smell:src/shared.go:10"
	mainIssue    = "quality:code-smell:src/main.go:1"
	featureIssue = "quality:code-smell:src/feature.go:1"
	laterIssue   = "quality:code-smell:src/later.go:1"
)

// forEachBranchStore runs a test against both stores, so they cannot drift apart.
func forEachBranchStore(t *testing.T, run func(t *testing.T, svc *Service, tenant shared.ID)) {
	t.Helper()
	build := func(t *testing.T, tenant shared.ID, projects ports.ProjectRepository, analyses ports.ProjectAnalysisStore) {
		svc := NewService(projects, memory.NewEngagementRepository(), &steppingClock{now: time.Date(2026, 9, 5, 12, 0, 0, 0, time.UTC)}, idgen.RandomID{}, &captureAudit{}, true)
		svc.SetAnalysisStore(analyses)
		svc.SetIssueStore(analyses.(ports.ProjectIssueStore))
		svc.SetScanJobs(memory.NewScanJobStore())
		svc.SetRuleCatalog(projectRuleCatalog{rules: map[rule.Key]rule.Rule{
			"code-smell": {Key: "code-smell", Type: rule.TypeCodeSmell, Language: "go", Qualities: []rule.Quality{rule.QualityMaintainability}, RemediationEffort: 5},
		}})
		if err := svc.SetCursorSecret(testCursorKey); err != nil {
			t.Fatal(err)
		}
		if _, err := svc.Create(context.Background(), CreateInput{TenantID: tenant, CreatedBy: "alice", Name: "Project", Key: "project", SourceBinding: project.SourceBinding{Kind: project.SourceLocal, Value: "/repo"}}); err != nil {
			t.Fatal(err)
		}
		run(t, svc, tenant)
	}
	t.Run("memory", func(t *testing.T) {
		build(t, "branch-tenant", memory.NewProjectRepository(), memory.NewProjectAnalysisStore())
	})
	t.Run("postgres", func(t *testing.T) {
		dsn := os.Getenv("SYNAPSE_TEST_DB_DSN")
		if dsn == "" {
			t.Skip("set SYNAPSE_TEST_DB_DSN to run the postgres integration test")
		}
		ctx := context.Background()
		if err := postgres.MigrateLocked(ctx, dsn); err != nil {
			t.Fatal(err)
		}
		pool, err := postgres.Connect(ctx, dsn)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(pool.Close)
		tenant := "branch-" + idgen.RandomID{}.NewID()
		t.Cleanup(func() {
			for _, statement := range []string{
				`DELETE FROM projects WHERE tenant_id=$1`,
				`DELETE FROM tenants WHERE id=$1`,
			} {
				if _, err := pool.Exec(ctx, statement, tenant.String()); err != nil {
					t.Errorf("clean up: %v", err)
				}
			}
		})
		if _, err := pool.Exec(ctx, `INSERT INTO tenants (id, name) VALUES ($1,$1)`, tenant.String()); err != nil {
			t.Fatal(err)
		}
		build(t, tenant, postgres.NewProjectRepository(pool), postgres.NewProjectAnalysisStore(pool))
	})
}

func recordBranch(t *testing.T, svc *Service, tenant shared.ID, branch string, findings ...finding.Finding) projectanalysis.Analysis {
	t.Helper()
	result := prQualityResult("0123456789abcdef0123456789abcdef0123aaaa")
	result.CodeQuality.Findings = findings
	analysis, err := svc.ImportAnalysis(context.Background(), tenant, "project", ImportAnalysisInput{Actor: "ci-bot", CI: projectanalysis.CIContext{Branch: branch}, Result: result})
	if err != nil {
		t.Fatal(err)
	}
	return analysis
}

func listBranch(t *testing.T, svc *Service, tenant shared.ID, branch string, filter issue.ListFilter) issue.Page {
	t.Helper()
	page, err := svc.ListIssues(context.Background(), tenant, "project", branch, filter)
	if err != nil {
		t.Fatal(err)
	}
	return page
}

func byKey(page issue.Page) map[string]issue.Issue {
	out := map[string]issue.Issue{}
	for _, item := range page.Items {
		out[item.Key] = item
	}
	return out
}

func TestListIssuesForBranch(t *testing.T) {
	forEachBranchStore(t, func(t *testing.T, svc *Service, tenant shared.ID) {
		ctx := context.Background()
		main := recordBranch(t, svc, tenant, "main",
			branchFinding(sharedIssue, "src/shared.go", 10, shared.SeverityLow), branchFinding(mainIssue, "src/main.go", 1, shared.SeverityMedium))
		recordBranch(t, svc, tenant, "feature/x",
			branchFinding(sharedIssue, "src/shared.go", 42, shared.SeverityHigh), branchFinding(featureIssue, "src/feature.go", 1, shared.SeverityMedium))

		// The later feature scan overwrote the shared row; main must still show its own position.
		page := listBranch(t, svc, tenant, "main", issue.ListFilter{})
		got := byKey(page)
		if len(got) != 2 || got[sharedIssue].Location != "src/shared.go:10" || got[sharedIssue].Severity != shared.SeverityLow || got[mainIssue].Key == "" {
			t.Fatalf("main issues = %+v", got)
		}
		if got[sharedIssue].LastSeenAnalysisID != main.ID {
			t.Fatalf("main issue links to analysis %q, want %q", got[sharedIssue].LastSeenAnalysisID, main.ID)
		}
		if page.Summary.Total != 2 || page.Facets.Severities["low"] != 1 || page.Facets.Severities["high"] != 0 || page.Facets.Languages["go"] != 2 {
			t.Fatalf("main summary=%+v facets=%+v", page.Summary, page.Facets)
		}
		feature := byKey(listBranch(t, svc, tenant, "feature/x", issue.ListFilter{}))
		if len(feature) != 2 || feature[sharedIssue].Location != "src/shared.go:42" || feature[sharedIssue].Severity != shared.SeverityHigh || feature[featureIssue].Key == "" {
			t.Fatalf("feature issues = %+v", feature)
		}

		// Triage is shared: a decision made while looking at one branch shows on the other.
		target := feature[sharedIssue]
		if _, _, err := svc.TransitionIssue(ctx, "alice", tenant, "project", target.ID, issue.StatusAccepted, "accepted for now", target.Version); err != nil {
			t.Fatal(err)
		}
		accepted := issue.StatusAccepted
		for _, branch := range []string{"main", "feature/x"} {
			page := listBranch(t, svc, tenant, branch, issue.ListFilter{Status: &accepted})
			if len(page.Items) != 1 || page.Items[0].Key != sharedIssue || page.Items[0].Version != 2 || page.Summary.Resolved != 1 {
				t.Fatalf("%s accepted issues = %+v", branch, page)
			}
		}

		// Without a branch the Project-wide list is what the store returns.
		all := listBranch(t, svc, tenant, "", issue.ListFilter{})
		if len(all.Items) != 3 || byKey(all)[sharedIssue].Location != "src/shared.go:42" {
			t.Fatalf("project-wide issues = %+v", all.Items)
		}

		empty := listBranch(t, svc, tenant, "never-scanned", issue.ListFilter{})
		if len(empty.Items) != 0 || empty.Summary.Total != 0 || empty.Next != nil {
			t.Fatalf("branch without an analysis = %+v", empty)
		}
		if _, err := svc.ListIssues(ctx, "other-tenant", "project", "main", issue.ListFilter{}); !errors.Is(err, shared.ErrNotFound) {
			t.Fatalf("other tenant error = %v, want ErrNotFound", err)
		}
	})
}

func TestListIssuesForBranchFollowsItsOwnHistory(t *testing.T) {
	forEachBranchStore(t, func(t *testing.T, svc *Service, tenant shared.ID) {
		first := []finding.Finding{branchFinding(sharedIssue, "src/shared.go", 10, shared.SeverityLow), branchFinding(mainIssue, "src/main.go", 1, shared.SeverityMedium)}
		recordBranch(t, svc, tenant, "main", first...)
		recordBranch(t, svc, tenant, "feature/x", branchFinding(laterIssue, "src/later.go", 1, shared.SeverityMedium))
		// laterIssue already exists in the Project, but it is new on main. mainIssue is fixed on main.
		latest := recordBranch(t, svc, tenant, "main", first[0], branchFinding(laterIssue, "src/later.go", 1, shared.SeverityMedium))

		if got := byKey(listBranch(t, svc, tenant, "main", issue.ListFilter{})); len(got) != 2 || got[mainIssue].Key != "" {
			t.Fatalf("main issues after a fix = %+v", got)
		}
		for _, filter := range []issue.ListFilter{{NewCodeOnly: true}, {Lens: issue.LensNewCode}} {
			page := listBranch(t, svc, tenant, "main", filter)
			if len(page.Items) != 1 || page.Items[0].Key != laterIssue || page.Summary.Total != latest.NewCode.Counts.Total {
				t.Fatalf("new issues on main = %+v, analysis counted %d", page.Items, latest.NewCode.Counts.Total)
			}
		}
	})
}

func TestListIssuesForBranchPages(t *testing.T) {
	forEachBranchStore(t, func(t *testing.T, svc *Service, tenant shared.ID) {
		findings := []finding.Finding{
			branchFinding(sharedIssue, "src/shared.go", 10, shared.SeverityLow), branchFinding(mainIssue, "src/main.go", 1, shared.SeverityLow),
			branchFinding(laterIssue, "src/later.go", 1, shared.SeverityLow),
		}
		recordBranch(t, svc, tenant, "main", findings...)
		recordBranch(t, svc, tenant, "feature/x", branchFinding(featureIssue, "src/feature.go", 1, shared.SeverityLow))

		first := listBranch(t, svc, tenant, "main", issue.ListFilter{Limit: 2})
		if len(first.Items) != 2 || first.Next == nil || first.Summary.Total != 3 {
			t.Fatalf("first page = %+v", first)
		}
		next := issue.ListFilter{Limit: 2, BeforeLastSeenAt: first.Next.BeforeLastSeenAt, BeforeID: first.Next.BeforeID}
		second := listBranch(t, svc, tenant, "main", next)
		if len(second.Items) != 1 || second.Next != nil || second.Summary.Total != 3 || !reflect.DeepEqual(second.Facets, first.Facets) {
			t.Fatalf("second page = %+v", second)
		}
		if got := byKey(issue.Page{Items: append(first.Items, second.Items...)}); len(got) != 3 {
			t.Fatalf("pages overlap: %+v", got)
		}
		if _, err := svc.ListIssues(context.Background(), tenant, "project", "feature/x", next); !errors.Is(err, shared.ErrValidation) {
			t.Fatalf("cursor of another branch: err = %v, want ErrValidation", err)
		}
		recordBranch(t, svc, tenant, "main", findings...)
		if _, err := svc.ListIssues(context.Background(), tenant, "project", "main", next); !errors.Is(err, shared.ErrValidation) {
			t.Fatalf("cursor of a replaced analysis: err = %v, want ErrValidation", err)
		}
	})
}

func TestGetMeasuresForBranch(t *testing.T) {
	forEachBranchStore(t, func(t *testing.T, svc *Service, tenant shared.ID) {
		ctx := context.Background()
		main := recordBranch(t, svc, tenant, "main", branchFinding(mainIssue, "src/a.go", 1, shared.SeverityLow))
		feature := recordBranch(t, svc, tenant, "feature/x")

		for branch, want := range map[string]string{"main": main.ID, "feature/x": feature.ID, "": feature.ID} {
			res, err := svc.GetMeasures(ctx, tenant.String(), "project", branch, "", nil, 50, "")
			if err != nil || res.Analysis == nil || res.Analysis.ID != want {
				t.Fatalf("branch %q measures = %+v, %v; want analysis %s", branch, res.Analysis, err, want)
			}
		}
		res, err := svc.GetMeasures(ctx, tenant.String(), "project", "never-scanned", "", nil, 50, "")
		if err != nil || res.State != "not_analyzed" || res.Analysis != nil {
			t.Fatalf("branch without an analysis = %+v, %v", res, err)
		}

		cursor := MeasureCursor{Version: 1, AnalysisID: main.ID, LastKindRank: 1}
		encoded := cursor.Encode(svc.cursorSecret)
		if res, err := svc.GetMeasures(ctx, tenant.String(), "project", "main", "", nil, 50, encoded); err != nil || res.Analysis.ID != main.ID {
			t.Fatalf("cursor on its own branch = %+v, %v", res.Analysis, err)
		}
		if _, err := svc.GetMeasures(ctx, tenant.String(), "project", "feature/x", "", nil, 50, encoded); !errors.Is(err, shared.ErrValidation) {
			t.Fatalf("cursor of another branch: err = %v, want ErrValidation", err)
		}
	})
}

// rowsStore changes the stored issues that the branch list reads.
type rowsStore struct {
	ports.ProjectIssueStore
	change func(map[string]issue.Issue)
}

func (s rowsStore) IssuesByKeys(ctx context.Context, tenantID, projectID shared.ID, keys []string) (map[string]issue.Issue, error) {
	rows, err := s.ProjectIssueStore.IssuesByKeys(ctx, tenantID, projectID, keys)
	if err == nil {
		s.change(rows)
	}
	return rows, err
}

func TestListIssuesForBranchUsesTheStoredIssue(t *testing.T) {
	forEachBranchStore(t, func(t *testing.T, svc *Service, tenant shared.ID) {
		recordBranch(t, svc, tenant, "main",
			branchFinding(sharedIssue, "src/shared.go", 10, shared.SeverityLow), branchFinding(mainIssue, "src/main.go", 1, shared.SeverityLow))
		if page := listBranch(t, svc, tenant, "main", issue.ListFilter{}); len(page.Items) != 2 || page.Untracked != 0 {
			t.Fatalf("all issues stored: %d listed, %d untracked", len(page.Items), page.Untracked)
		}
		// A row written before its tenant was renamed keeps its ID, and another issue has no row.
		svc.SetIssueStore(rowsStore{svc.issues, func(rows map[string]issue.Issue) {
			row := rows[sharedIssue]
			row.ID = "id-under-the-old-tenant"
			rows[sharedIssue] = row
			delete(rows, mainIssue)
		}})
		high := shared.SeverityHigh
		for _, filter := range []issue.ListFilter{{}, {Severity: &high}} {
			page := listBranch(t, svc, tenant, "main", filter)
			if page.Untracked != 1 {
				t.Fatalf("untracked = %d, want 1 whatever the filter", page.Untracked)
			}
			if filter.Severity == nil && (len(page.Items) != 1 || page.Items[0].ID != "id-under-the-old-tenant") {
				t.Fatalf("issues = %+v, want the stored ID", page.Items)
			}
		}
	})
}
