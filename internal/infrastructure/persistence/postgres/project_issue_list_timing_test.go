package postgres

import (
	"context"
	"encoding/json"
	"fmt"
	"reflect"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/KKloudTarus/synapse-ce/internal/domain/finding"
	"github.com/KKloudTarus/synapse-ce/internal/domain/issue"
	"github.com/KKloudTarus/synapse-ce/internal/domain/projectanalysis"
	"github.com/KKloudTarus/synapse-ce/internal/domain/rule"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/issues"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/projectuc"
)

type hideSummaries struct{ ports.ProjectAnalysisStore }

type legacyIssueStore struct {
	ports.ProjectIssueStore
	store *ProjectAnalysisStore
}

func (s legacyIssueStore) CountIssuesByType(ctx context.Context, tenantID shared.ID, analyses map[shared.ID]projectanalysis.Analysis) (map[shared.ID]map[rule.Type]int, error) {
	return legacyCountIssuesByType(ctx, s.store.pool, tenantID, analyses)
}

// legacyCountIssuesByType is the previous aggregation over project_issues used as the
// timing baseline and equivalence oracle.
func legacyCountIssuesByType(ctx context.Context, pool *pgxpool.Pool, tenantID shared.ID, analyses map[shared.ID]projectanalysis.Analysis) (map[shared.ID]map[rule.Type]int, error) {
	out := map[shared.ID]map[rule.Type]int{}
	if len(analyses) == 0 {
		return out, nil
	}
	var projectIDs, analysisIDs []string
	var createdAt []time.Time
	for projectID, analysis := range analyses {
		projectIDs = append(projectIDs, projectID.String())
		analysisIDs = append(analysisIDs, analysis.ID)
		createdAt = append(createdAt, analysis.CreatedAt)
	}
	if err := requireTenant(ctx, pool, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT i.project_id, i.issue_type, count(*)
			FROM unnest($2::text[], $3::text[], $4::timestamptz[]) AS a(project_id, analysis_id, created_at)
			JOIN project_issues i ON i.tenant_id=$1 AND i.project_id=a.project_id AND i.last_seen_at=a.created_at AND i.last_seen_analysis_id=a.analysis_id
			GROUP BY i.project_id, i.issue_type`, tenantID.String(), projectIDs, analysisIDs, createdAt)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var projectID, issueType string
			var n int
			if err := rows.Scan(&projectID, &issueType, &n); err != nil {
				return err
			}
			if out[shared.ID(projectID)] == nil {
				out[shared.ID(projectID)] = map[rule.Type]int{}
			}
			out[shared.ID(projectID)][rule.Type(issueType)] = n
		}
		return rows.Err()
	}); err != nil {
		return nil, err
	}
	return out, nil
}

func TestProjectIssueListTiming(t *testing.T) {
	ctx := context.Background()
	store := newIssueListTestStore(t)
	const tenant, project shared.ID = "timing-tenant", "timing-project"
	seedIssueListProject(t, store, tenant, project, "timing")

	const n = 50000
	at := time.Date(2026, 8, 1, 0, 0, 0, 123456789, time.UTC)
	a := projectanalysis.Analysis{ID: "timing-main", TenantID: tenant.String(), ProjectID: project.String(), SourceRef: "main",
		CreatedAt: at, Issues: projectanalysis.Counts{Total: n}}
	findings := make([]finding.Finding, n)
	for i := range findings {
		key := fmt.Sprintf("quality:rule:src/file.go:%d", i+1)
		findings[i] = finding.Finding{DedupKey: key, Title: key, Kind: finding.KindQuality, Severity: shared.SeverityLow, RuleKey: "rule"}
		a.InternalIssues = append(a.InternalIssues, projectanalysis.Issue{Key: key, Kind: finding.KindQuality, Severity: shared.SeverityLow})
	}
	candidates, err := issues.Project(ctx, findings, nil)
	if err != nil {
		t.Fatal(err)
	}
	data, err := json.Marshal(map[string]any{"findings": findings})
	if err != nil {
		t.Fatal(err)
	}
	seedStart := time.Now()
	if err := store.SaveWithResultAndProjections(ctx, a, data, nil, candidates); err != nil {
		t.Fatal(err)
	}
	seedTime := time.Since(seedStart)
	if _, err := store.pool.Exec(ctx, `ANALYZE project_analyses, project_issues, project_issue_counts, project_branch_issues`); err != nil {
		t.Fatal(err)
	}

	repo := NewProjectRepository(store.pool)
	oldSvc := projectuc.NewService(repo, nil, nil, nil, nil, false)
	oldSvc.SetAnalysisStore(hideSummaries{store})
	oldSvc.SetIssueStore(legacyIssueStore{ProjectIssueStore: store, store: store})
	oldSvc.SetRuleCatalog(pagingCatalog{})
	newSvc := projectuc.NewService(repo, nil, nil, nil, nil, false)
	newSvc.SetAnalysisStore(store)
	newSvc.SetIssueStore(store)
	newSvc.SetRuleCatalog(pagingCatalog{})

	// Warm both connections and statement caches with a first read of each.
	if _, err := oldSvc.ListSummaries(ctx, tenant); err != nil {
		t.Fatal(err)
	}
	if _, err := newSvc.ListSummaries(ctx, tenant); err != nil {
		t.Fatal(err)
	}

	start := time.Now()
	oldCards, err := oldSvc.ListSummaries(ctx, tenant)
	if err != nil {
		t.Fatal(err)
	}
	oldListTime := time.Since(start)
	start = time.Now()
	newCards, err := newSvc.ListSummaries(ctx, tenant)
	if err != nil {
		t.Fatal(err)
	}
	newListTime := time.Since(start)
	if len(oldCards) != 1 || len(newCards) != 1 || !reflect.DeepEqual(oldCards[0].IssueTypes, newCards[0].IssueTypes) {
		t.Fatalf("project list types differ: old=%+v new=%+v", oldCards, newCards)
	}

	filter := issue.ListFilter{Limit: 25}
	start = time.Now()
	oldPage, err := oldSvc.ListIssues(ctx, tenant, "timing", "main", filter)
	if err != nil {
		t.Fatal(err)
	}
	oldPageTime := time.Since(start)
	start = time.Now()
	newPage, err := newSvc.ListIssues(ctx, tenant, "timing", "main", filter)
	if err != nil {
		t.Fatal(err)
	}
	newPageTime := time.Since(start)
	if !reflect.DeepEqual(oldPage, newPage) {
		t.Fatalf("branch page differs: old items=%d summary=%+v new items=%d summary=%+v",
			len(oldPage.Items), oldPage.Summary, len(newPage.Items), newPage.Summary)
	}

	nextFilter := issue.ListFilter{Limit: 25, BeforeLastSeenAt: newPage.Next.BeforeLastSeenAt, BeforeID: newPage.Next.BeforeID}
	start = time.Now()
	oldNext, err := oldSvc.ListIssues(ctx, tenant, "timing", "main", nextFilter)
	if err != nil {
		t.Fatal(err)
	}
	oldNextTime := time.Since(start)
	start = time.Now()
	newNext, err := newSvc.ListIssues(ctx, tenant, "timing", "main", nextFilter)
	if err != nil {
		t.Fatal(err)
	}
	newNextTime := time.Since(start)
	if !reflect.DeepEqual(oldNext, newNext) {
		t.Fatalf("branch page 2 differs: old items=%d new items=%d", len(oldNext.Items), len(newNext.Items))
	}

	// Verify at 50k scale that a page reads only n rows for SQL facets/counts plus the 25-26 shown rows.
	var issueDelta, branchDelta int64
	if err := withTenantOptions(ctx, store.pool, tenant.String(), pgx.TxOptions{IsoLevel: pgx.RepeatableRead}, func(tx pgx.Tx) error {
		beforeIssues, err := xactTableReads(ctx, tx, "project_issues")
		if err != nil {
			return err
		}
		beforeBranch, err := xactTableReads(ctx, tx, "project_branch_issues")
		if err != nil {
			return err
		}
		if _, err := newSvc.ListIssues(bindTenantTransaction(ctx, tenant, tx), tenant, "timing", "main", nextFilter); err != nil {
			return err
		}
		afterIssues, err := xactTableReads(ctx, tx, "project_issues")
		if err != nil {
			return err
		}
		afterBranch, err := xactTableReads(ctx, tx, "project_branch_issues")
		if err != nil {
			return err
		}
		issueDelta = afterIssues - beforeIssues
		branchDelta = afterBranch - beforeBranch
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if issueDelta > n+50 || branchDelta > n+50 {
		t.Fatalf("50k branch page read project_issues=%d project_branch_issues=%d, want <= %d", issueDelta, branchDelta, n+50)
	}

	t.Logf("%d issues (seed %s): project list before=%s after=%s; branch page 1 before=%s after=%s; branch page 2 before=%s after=%s (reads: project_issues=%d project_branch_issues=%d)",
		n, seedTime, oldListTime, newListTime, oldPageTime, newPageTime, oldNextTime, newNextTime, issueDelta, branchDelta)
}
