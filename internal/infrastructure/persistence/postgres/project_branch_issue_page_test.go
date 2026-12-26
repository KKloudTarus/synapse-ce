package postgres

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/KKloudTarus/synapse-ce/internal/domain/finding"
	"github.com/KKloudTarus/synapse-ce/internal/domain/issue"
	"github.com/KKloudTarus/synapse-ce/internal/domain/projectanalysis"
	"github.com/KKloudTarus/synapse-ce/internal/domain/rating"
	"github.com/KKloudTarus/synapse-ce/internal/domain/rule"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/issues"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/projectuc"
)

// Hiding optional reads exercises the original in-memory paging path on the same rows.
type originalIssueStore struct{ ports.ProjectIssueStore }

type pagingCatalog struct {
	ports.RuleCatalog
	failKey rule.Key
}

func (c pagingCatalog) Get(_ context.Context, key rule.Key) (rule.Rule, error) {
	if c.failKey != "" && key == c.failKey {
		return rule.Rule{}, errors.New("catalog unavailable")
	}
	switch key {
	case "known":
		return rule.Rule{Type: rule.TypeBug, Language: " Go "}, nil
	case "hotspot-override":
		return rule.Rule{Type: rule.TypeSecurityHotspot, Language: "PythonΣ"}, nil
	}
	return rule.Rule{}, shared.ErrNotFound
}

func TestBranchIssuePageEquivalence(t *testing.T) {
	store := newIssueListTestStore(t)
	ctx := context.Background()
	const tenant, project shared.ID = "paging-edge-tenant", "paging-edge-project"
	seedIssueListProject(t, store, tenant, project, "paging-edge")
	svc := projectuc.NewService(NewProjectRepository(store.pool), nil, nil, nil, nil, false)
	svc.SetAnalysisStore(store)
	svc.SetRuleCatalog(pagingCatalog{})
	check := func(branch string, filter issue.ListFilter) issue.Page {
		t.Helper()
		svc.SetIssueStore(originalIssueStore{store})
		want, err := svc.ListIssues(ctx, tenant, "paging-edge", branch, filter)
		if err != nil {
			t.Fatal(err)
		}
		svc.SetIssueStore(store)
		got, err := svc.ListIssues(ctx, tenant, "paging-edge", branch, filter)
		if err != nil || !reflect.DeepEqual(got, want) {
			t.Fatalf("%s %+v: got %+v, %v, want %+v", branch, filter, got, err, want)
		}
		return got
	}
	check("missing", issue.ListFilter{})
	check("missing", issue.ListFilter{BeforeLastSeenAt: time.Now()})
	at := time.Date(2026, 8, 1, 12, 0, 0, 123456789, time.UTC)
	a := projectanalysis.Analysis{ID: "paging-base", ProjectID: project.String(), TenantID: tenant.String(), SourceRef: "feature", CreatedAt: at}
	f := finding.Finding{DedupKey: "shared", RuleKey: "known", Kind: finding.KindQuality, Severity: shared.SeverityLow, Title: `100%_\test`,
		SourceLocation: &finding.SourceLocation{File: "src_%/a.go", StartLine: 7, EndLine: 8}}
	g := finding.Finding{DedupKey: "sca:pkg", RuleKey: "hotspot-override", Kind: finding.KindSCA, Severity: shared.SeverityHigh, Description: "Library"}
	h := finding.Finding{DedupKey: "missing", Kind: finding.KindQuality, Severity: shared.SeverityLow}
	save := func(a projectanalysis.Analysis, tracked ...finding.Finding) {
		t.Helper()
		items, err := issues.Project(ctx, tracked, nil)
		if err != nil {
			t.Fatal(err)
		}
		data, err := json.Marshal(map[string]any{"findings": []finding.Finding{g, h}, "code_quality": map[string]any{"findings": []finding.Finding{f, f}}})
		if err != nil {
			t.Fatal(err)
		}
		if err := store.SaveWithResultAndProjections(ctx, a, data, nil, items); err != nil {
			t.Fatal(err)
		}
	}
	a.InternalIssues = []projectanalysis.Issue{{Key: f.DedupKey, Kind: f.Kind, Severity: f.Severity}, {Key: g.DedupKey, Kind: g.Kind, Severity: g.Severity}}
	save(a, f)
	check("feature", issue.ListFilter{})
	a.NewCode.PreviousID = a.ID
	a.ID, a.CreatedAt = "paging-second", at.Add(time.Hour)
	a.InternalIssues[0].Severity = shared.SeverityHigh
	a.InternalIssues = append(a.InternalIssues, projectanalysis.Issue{Key: h.DedupKey, Kind: h.Kind, Severity: h.Severity})
	save(a, f, g)
	save(a, f, g) // retry of the immutable analysis
	page := check("feature", issue.ListFilter{})
	if len(page.Items) != 2 {
		t.Fatalf("feature page items = %d, want 2", len(page.Items))
	}
	for _, item := range page.Items {
		switch item.Key {
		case f.DedupKey:
			if item.Type != rule.TypeBug || item.Language != "Go" || item.Severity != shared.SeverityHigh {
				t.Errorf("shared issue metadata = type %s language %q severity %s", item.Type, item.Language, item.Severity)
			}
		case g.DedupKey:
			if item.Type != rule.TypeVulnerability || item.Language != "PythonΣ" || item.Severity != shared.SeverityHigh {
				t.Errorf("hotspot-override issue metadata = type %s language %q severity %s", item.Type, item.Language, item.Severity)
			}
		default:
			t.Errorf("unexpected issue key %q", item.Key)
		}
	}
	// Newer scans limited to changed lines and scans without results are not branch snapshots.
	change := a
	change.ID, change.CreatedAt = "paging-change", a.CreatedAt.Add(time.Minute)
	change.Rating.Gaps = rating.AddGap(nil, rating.Security, rating.ChangedLines())
	save(change)
	noResult := a
	noResult.ID, noResult.CreatedAt = "paging-empty", a.CreatedAt.Add(2*time.Minute)
	if err := store.Save(ctx, noResult); err != nil {
		t.Fatal(err)
	}
	check("feature", issue.ListFilter{})
	other := a
	other.ID, other.SourceRef, other.CreatedAt = "paging-other", "main", a.CreatedAt.Add(time.Hour)
	f.Title, f.SourceLocation = "moved", nil
	save(other, f)
	id := issue.DeterministicID(tenant, project, f.DedupKey)
	if _, _, err := store.TransitionIssue(ctx, issue.TransitionCommand{TenantID: tenant, ProjectID: project, IssueID: id, EventID: "paging-review",
		To: issue.StatusAccepted, Actor: "reviewer", Rationale: "Accepted for this project.", ExpectedVersion: 1}); err != nil {
		t.Fatal(err)
	}
	high, accepted, bug := shared.SeverityHigh, issue.StatusAccepted, rule.TypeBug
	for _, filter := range []issue.ListFilter{
		{}, {Limit: 0}, {Limit: -1}, {Status: &accepted}, {Type: &bug}, {Severity: &high}, {RuleKey: " known "}, {Language: " go "}, {Language: "pythonς"},
		{PathPrefix: "src_%/"}, {Search: `%_\TEST`}, {Search: "library"}, {Search: "sca:pkg"}, {Search: "hotspot-override"}, {Search: "a.go:7"},
		{Search: "  "}, {Search: "no match"},
		{BeforeID: shared.ID("zzz")}, {NewCodeOnly: true}, {Lens: issue.LensNewCode, Status: &accepted}, {Status: &accepted, NewCodeOnly: true},
	} {
		check("feature", filter)
	}
	first := check("feature", issue.ListFilter{Limit: 1})
	if first.Next == nil || first.Untracked != 1 {
		t.Fatal("expected another page and one untracked issue")
	}
	check("feature", issue.ListFilter{Limit: 1, BeforeLastSeenAt: first.Next.BeforeLastSeenAt, BeforeID: first.Next.BeforeID})
	check("feature", issue.ListFilter{BeforeLastSeenAt: a.CreatedAt, BeforeID: ""})
	// Walking every keyset page returns the same items as one unpaginated list.
	var walked []issue.Issue
	cursor := issue.ListFilter{Limit: 1}
	for {
		page := check("feature", cursor)
		walked = append(walked, page.Items...)
		if page.Next == nil {
			break
		}
		cursor = issue.ListFilter{Limit: 1, BeforeLastSeenAt: page.Next.BeforeLastSeenAt, BeforeID: page.Next.BeforeID}
	}
	all := check("feature", issue.ListFilter{Limit: 100})
	if len(walked) != len(all.Items) || (len(walked) > 0 && !reflect.DeepEqual(walked, all.Items)) {
		t.Fatalf("paged walk = %+v, all = %+v", walked, all.Items)
	}
	if _, err := svc.ListIssues(ctx, tenant, "paging-edge", "feature", issue.ListFilter{BeforeLastSeenAt: at}); !errors.Is(err, shared.ErrValidation) {
		t.Fatalf("stale cursor error = %v", err)
	}
	// Compare against the old last-seen aggregation after retries, triage and a cross-branch rescan.
	for _, scan := range []projectanalysis.Analysis{a, other, {ID: a.ID, CreatedAt: at}} {
		counts, err := store.CountIssuesByType(ctx, tenant, map[shared.ID]projectanalysis.Analysis{project: scan})
		if err != nil {
			t.Fatal(err)
		}
		var smells, vulns int
		err = requireTenant(ctx, store.pool, tenant, func(tx pgx.Tx) error {
			return tx.QueryRow(ctx, `SELECT count(*) FILTER (WHERE issue_type='code_smell'), count(*) FILTER (WHERE issue_type='vulnerability')
				FROM project_issues WHERE tenant_id=$1 AND project_id=$2 AND last_seen_analysis_id=$3 AND last_seen_at=$4`,
				tenant, project, scan.ID, scan.CreatedAt).Scan(&smells, &vulns)
		})
		if err != nil || counts[project][rule.TypeCodeSmell] != smells || counts[project][rule.TypeVulnerability] != vulns {
			t.Fatalf("type counts = %v, %v, want %d smells, %d vulnerabilities", counts, err, smells, vulns)
		}
	}
	if _, err := store.PruneBranchAnalyses(ctx, tenant, project, "feature", 3); err != nil {
		t.Fatal(err)
	}
	check("feature", issue.ListFilter{NewCodeOnly: true})
	pr := a
	pr.ID, pr.SourceRef, pr.NewCode.PreviousID = "paging-pr", "pr", ""
	pr.CI = &projectanalysis.CIContext{PullRequest: "1", TargetBranch: "main"}
	pr.FileChanges = []projectanalysis.FileChange{{Status: projectanalysis.FileStatusModified, NewPath: "src_%/a.go", Added: []projectanalysis.LineRange{{Start: 1, End: 2}}}}
	f.SourceLocation = &finding.SourceLocation{File: "src_%/a.go", StartLine: 7, EndLine: 8}
	save(pr)
	check("pr", issue.ListFilter{NewCodeOnly: true})
	check("pr", issue.ListFilter{})

	// Branch recorded only via CI.Branch with zero issues, and a branch with only untracked issues.
	ciEmpty := projectanalysis.Analysis{ID: "paging-ci-empty", ProjectID: project.String(), TenantID: tenant.String(),
		CI: &projectanalysis.CIContext{Branch: "ci-empty"}, CreatedAt: at.Add(3 * time.Hour)}
	save(ciEmpty)
	check("ci-empty", issue.ListFilter{})

	onlyUntracked := projectanalysis.Analysis{ID: "paging-untracked", ProjectID: project.String(), TenantID: tenant.String(),
		SourceRef: "only-untracked", CreatedAt: at.Add(4 * time.Hour),
		InternalIssues: []projectanalysis.Issue{{Key: h.DedupKey, Kind: h.Kind, Severity: h.Severity}}}
	save(onlyUntracked)
	uPage := check("only-untracked", issue.ListFilter{})
	if uPage.Untracked != 1 || len(uPage.Items) != 0 || uPage.Summary.Total != 0 {
		t.Fatalf("only-untracked page = %+v", uPage)
	}
	check("only-untracked", issue.ListFilter{Status: &accepted})
	check("only-untracked", issue.ListFilter{BeforeLastSeenAt: onlyUntracked.CreatedAt, BeforeID: "zzz"})

	// Out-of-order older analysis must not corrupt project_issue_counts for the newer analysis.
	older := a
	older.ID, older.SourceRef, older.CreatedAt = "paging-older", "older", at.Add(-time.Hour)
	save(older, f)
	counts, err := store.CountIssuesByType(ctx, tenant, map[shared.ID]projectanalysis.Analysis{project: other})
	if err != nil {
		t.Fatal(err)
	}
	var wantSmells int
	if err := requireTenant(ctx, store.pool, tenant, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT count(*) FROM project_issues WHERE tenant_id=$1 AND project_id=$2 AND last_seen_analysis_id=$3 AND last_seen_at=$4 AND issue_type='code_smell'`,
			tenant, project, other.ID, other.CreatedAt).Scan(&wantSmells)
	}); err != nil || counts[project][rule.TypeCodeSmell] != wantSmells {
		t.Fatalf("counts after out-of-order save = %v, want %d smells, err=%v", counts, wantSmells, err)
	}

	// Catalog error propagates on both paths; cross-tenant read returns empty/not-found.
	svc.SetRuleCatalog(pagingCatalog{failKey: "known"})
	if _, err := svc.ListIssues(ctx, tenant, "paging-edge", "feature", issue.ListFilter{}); err == nil {
		t.Fatal("expected catalog error from SQL branch list")
	}
	svc.SetRuleCatalog(pagingCatalog{})
	if _, err := svc.ListIssues(ctx, "other-tenant", "paging-edge", "feature", issue.ListFilter{}); !errors.Is(err, shared.ErrNotFound) {
		t.Fatalf("cross-tenant error = %v, want ErrNotFound", err)
	}
}
