package postgres

import (
	"context"
	"encoding/json"
	"fmt"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/KKloudTarus/synapse-ce/internal/domain/finding"
	"github.com/KKloudTarus/synapse-ce/internal/domain/issue"
	"github.com/KKloudTarus/synapse-ce/internal/domain/projectanalysis"
	"github.com/KKloudTarus/synapse-ce/internal/domain/rule"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/issues"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/projectuc"
)

// newIssueListTestStore creates an isolated database so issue-list tests can
// seed large analyses without sharing state with other packages.
func newIssueListTestStore(t *testing.T) *ProjectAnalysisStore {
	t.Helper()
	db := newIsolatedMigrationDB(t, 298, 0)
	ctx := context.Background()
	if err := Migrate(ctx, db.dsn); err != nil {
		t.Fatal(err)
	}
	pool, err := Connect(ctx, db.dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	return NewProjectAnalysisStore(pool)
}

func seedIssueListProject(t *testing.T, store *ProjectAnalysisStore, tenant, project shared.ID, key string) {
	t.Helper()
	ctx := context.Background()
	if _, err := store.pool.Exec(ctx, `INSERT INTO tenants(id,name) VALUES ($1,$1) ON CONFLICT (id) DO NOTHING`, tenant); err != nil {
		t.Fatal(err)
	}
	if err := requireTenant(ctx, store.pool, tenant, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `INSERT INTO projects(id,tenant_id,name,key,source_binding) VALUES ($1,$2,$3,$3,'{}')`, project, tenant, key)
		return err
	}); err != nil {
		t.Fatal(err)
	}
}

func xactTableReads(ctx context.Context, tx pgx.Tx, table string) (int64, error) {
	var reads int64
	err := tx.QueryRow(ctx, `SELECT COALESCE(seq_tup_read,0) + COALESCE(idx_tup_fetch,0) FROM pg_stat_xact_user_tables
		WHERE relid = $1::regclass`, table).Scan(&reads)
	return reads, err
}

// countingAnalysisStore records calls that load a whole analysis and its result.
type countingAnalysisStore struct {
	ports.ProjectAnalysisStore
	fullReads int
}

func (s *countingAnalysisStore) LatestWithResult(ctx context.Context, tenantID, projectID shared.ID, branch string) (projectanalysis.Analysis, []byte, error) {
	s.fullReads++
	return s.ProjectAnalysisStore.LatestWithResult(ctx, tenantID, projectID, branch)
}

func seedCostAnalysis(t *testing.T, store *ProjectAnalysisStore, tenant, project shared.ID, id string, at time.Time, n int) {
	t.Helper()
	ctx := context.Background()
	a := projectanalysis.Analysis{ID: id, TenantID: tenant.String(), ProjectID: project.String(), SourceRef: "main",
		CreatedAt: at, Issues: projectanalysis.Counts{Total: n}}
	findings := make([]finding.Finding, n)
	for i := range findings {
		key := fmt.Sprintf("quality:rule:src/file.go:%d", i+1)
		findings[i] = finding.Finding{DedupKey: key, Title: key, Kind: finding.KindQuality, Severity: shared.SeverityLow, RuleKey: "known"}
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
	if err := store.SaveWithResultAndProjections(ctx, a, data, nil, candidates); err != nil {
		t.Fatal(err)
	}
}

// TestProjectIssueListCost checks that the project list and a branch issue page do not
// pay for the whole issue list or analysis.
func TestProjectIssueListCost(t *testing.T) {
	ctx := context.Background()
	store := newIssueListTestStore(t)
	tenant, project, other := shared.ID("paging-cost-tenant"), shared.ID("paging-cost-project"), shared.ID("paging-cost-other")
	seedIssueListProject(t, store, tenant, project, "paging-cost")
	seedIssueListProject(t, store, tenant, other, "paging-cost-other")

	const n = 200
	const otherN = 500
	at := time.Date(2026, 8, 1, 0, 0, 0, 123456789, time.UTC)
	seedCostAnalysis(t, store, tenant, project, "paging-cost-main", at, n)
	seedCostAnalysis(t, store, tenant, other, "paging-cost-other-main", at.Add(time.Minute), otherN)

	svc := projectuc.NewService(NewProjectRepository(store.pool), nil, nil, nil, nil, false)
	svc.SetAnalysisStore(store)
	svc.SetIssueStore(store)
	svc.SetRuleCatalog(pagingCatalog{})

	cards, err := svc.ListSummaries(ctx, tenant)
	if err != nil || len(cards) != 2 {
		t.Fatalf("cards = %+v, err = %v", cards, err)
	}
	gotCounts := map[shared.ID]int{}
	for _, card := range cards {
		if got := len(card.LatestAnalysis.InternalIssues); got != 0 {
			t.Errorf("project %s decoded %d internal issues", card.Project.ID, got)
		}
		gotCounts[card.Project.ID] = card.IssueTypes[rule.TypeCodeSmell]
	}
	if gotCounts[project] != n || gotCounts[other] != otherN {
		t.Fatalf("card counts = %v, want %s=%d %s=%d", gotCounts, project, n, other, otherN)
	}
	var fetched int64
	err = requireTenant(ctx, store.pool, tenant, func(tx pgx.Tx) error {
		before, err := xactTableReads(ctx, tx, "project_issues")
		if err != nil {
			return err
		}
		if _, err := svc.ListSummaries(bindTenantTransaction(ctx, tenant, tx), tenant); err != nil {
			return err
		}
		after, err := xactTableReads(ctx, tx, "project_issues")
		fetched = after - before
		return err
	})
	if err != nil || fetched != 0 {
		t.Errorf("project list read %d project_issues rows, %v", fetched, err)
	}

	reads := &countingAnalysisStore{ProjectAnalysisStore: store}
	svc.SetAnalysisStore(reads)
	page, err := svc.ListIssues(ctx, tenant, "paging-cost", "main", issue.ListFilter{Limit: 25})
	if err != nil || len(page.Items) != 25 || page.Summary.Total != n || page.Next == nil ||
		page.Facets.Types["bug"] != n || page.Facets.Languages["Go"] != n {
		t.Fatalf("page size = %d, summary = %+v, facets = %+v, next = %v, err = %v",
			len(page.Items), page.Summary, page.Facets, page.Next, err)
	}
	if reads.fullReads != 0 {
		t.Errorf("branch page loaded %d whole analyses", reads.fullReads)
	}
	measureBranchPageReads := func() (int64, int64) {
		t.Helper()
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
			if _, err := svc.ListIssues(bindTenantTransaction(ctx, tenant, tx), tenant, "paging-cost", "main", issue.ListFilter{Limit: 25}); err != nil {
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
		return issueDelta, branchDelta
	}
	// Before autovacuum has sampled the tables, the facets join and page lookup stay
	// scoped to this project (never scanning the other project's issues or O(N^2)), and the
	// branch table itself reads only n (facets) + 26 (page).
	if issueDelta, branchDelta := measureBranchPageReads(); issueDelta > 2*n || branchDelta > n+30 {
		t.Errorf("unanalyzed branch page read project_issues=%d project_branch_issues=%d for %d issues (+%d in another project)",
			issueDelta, branchDelta, n, otherN)
	}

	// A small branch can share its project with a much larger history.
	seedCostAnalysis(t, store, tenant, project, "paging-history", at.Add(-time.Hour), 5000)
	if _, err := store.pool.Exec(ctx, "ANALYZE project_issues, project_branch_issues"); err != nil {
		t.Fatal(err)
	}
	if issueDelta, branchDelta := measureBranchPageReads(); issueDelta > 2*n || branchDelta > n+30 {
		t.Errorf("small branch read project_issues=%d project_branch_issues=%d for %d issues", issueDelta, branchDelta, n)
	}

	// The stored payload still has the issue list; only list_summary omits it.
	var payloadHas, summaryHas bool
	if err := requireTenant(ctx, store.pool, tenant, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT payload ? 'internal_issues', list_summary ? 'internal_issues'
			FROM project_analyses WHERE tenant_id=$1 AND id=$2`, tenant, "paging-cost-main").Scan(&payloadHas, &summaryHas)
	}); err != nil || !payloadHas || summaryHas {
		t.Errorf("payload has internal_issues = %t, list_summary has it = %t, err = %v", payloadHas, summaryHas, err)
	}
}
