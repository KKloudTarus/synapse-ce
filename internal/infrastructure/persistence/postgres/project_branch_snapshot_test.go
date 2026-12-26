package postgres

import (
	"context"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/issue"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

type branchSnapshotTracer struct {
	pool      *pgxpool.Pool
	tenant    shared.ID
	updateErr error
	done      bool
}

func (b *branchSnapshotTracer) TraceQueryStart(ctx context.Context, _ *pgx.Conn, data pgx.TraceQueryStartData) context.Context {
	if !b.done && strings.Contains(data.SQL, "SELECT candidate, issue_type, language, is_new") {
		b.done = true
		b.updateErr = requireTenant(ctx, b.pool, b.tenant, func(tx pgx.Tx) error {
			_, err := tx.Exec(ctx, `UPDATE project_issues SET status='accepted' WHERE tenant_id=$1`, b.tenant)
			return err
		})
	}
	return ctx
}
func (*branchSnapshotTracer) TraceQueryEnd(context.Context, *pgx.Conn, pgx.TraceQueryEndData) {}

func TestBranchIssuePageUsesOneSnapshot(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	store := newIssueListTestStore(t)
	tenant, project := shared.ID("snapshot-tenant"), shared.ID("snapshot-project")
	seedIssueListProject(t, store, tenant, project, "snapshot")
	seedCostAnalysis(t, store, tenant, project, "snapshot-analysis", time.Now(), 1)
	tracer := &branchSnapshotTracer{pool: store.pool, tenant: tenant}
	cfg := store.pool.Config().Copy()
	cfg.ConnConfig.Tracer = tracer
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	status := issue.StatusOpen
	page, err := NewProjectAnalysisStore(pool).ListBranchIssues(ctx, tenant, project, "main", issue.ListFilter{Status: &status}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !tracer.done || tracer.updateErr != nil {
		t.Fatalf("concurrent update did not complete: %v", tracer.updateErr)
	}
	if page.Summary.Total != 1 || len(page.Items) != 1 || page.Items[0].Status != issue.StatusOpen {
		t.Fatalf("count and items disagree after concurrent update: %+v", page)
	}
	next, err := store.ListBranchIssues(ctx, tenant, project, "main", issue.ListFilter{Status: &status}, nil)
	if err != nil || next.Summary.Total != 0 || len(next.Items) != 0 {
		t.Fatalf("next read: %+v, %v", next, err)
	}
}

// Both transactions take their snapshots before either lazily indexes the analysis.
type branchIndexBarrier struct {
	count atomic.Int32
	ready chan struct{}
}

func (b *branchIndexBarrier) TraceQueryStart(ctx context.Context, _ *pgx.Conn, data pgx.TraceQueryStartData) context.Context {
	if strings.Contains(data.SQL, "SELECT list_summary, branch_indexed, branch_rule_keys") {
		n := b.count.Add(1)
		if n == 2 {
			close(b.ready)
		}
		if n <= 2 {
			select {
			case <-b.ready:
			case <-ctx.Done():
			}
		}
	}
	return ctx
}
func (*branchIndexBarrier) TraceQueryEnd(context.Context, *pgx.Conn, pgx.TraceQueryEndData) {}

func TestBranchIssuePageConcurrentLazyIndex(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	store := newIssueListTestStore(t)
	tenant, project := shared.ID("lazy-tenant"), shared.ID("lazy-project")
	seedIssueListProject(t, store, tenant, project, "lazy")
	seedCostAnalysis(t, store, tenant, project, "lazy-analysis", time.Now(), 1)
	if err := requireTenant(ctx, store.pool, tenant, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `DELETE FROM project_branch_issues WHERE tenant_id=$1`, tenant); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `UPDATE project_analyses SET branch_indexed=false WHERE tenant_id=$1`, tenant)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	barrier := &branchIndexBarrier{ready: make(chan struct{})}
	cfg := store.pool.Config().Copy()
	cfg.ConnConfig.Tracer = barrier
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	type outcome struct {
		page issue.Page
		err  error
	}
	results := make(chan outcome, 2)
	for range 2 {
		go func() {
			page, err := NewProjectAnalysisStore(pool).ListBranchIssues(ctx, tenant, project, "main", issue.ListFilter{}, nil)
			results <- outcome{page, err}
		}()
	}
	for range 2 {
		result := <-results
		if result.err != nil || result.page.Summary.Total != 1 || len(result.page.Items) != 1 {
			t.Fatalf("concurrent page: %+v, %v", result.page, result.err)
		}
	}
}
