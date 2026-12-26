package postgres

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/KKloudTarus/synapse-ce/internal/domain/finding"
	"github.com/KKloudTarus/synapse-ce/internal/domain/projectanalysis"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/issues"
)

func TestProjectIssueDeadlockRetry(t *testing.T) {
	ctx := context.Background()
	deadlock := &pgconn.PgError{Code: "40P01"}
	for _, tc := range []struct {
		name string
		err  error
		want int
	}{
		{"deadlock", deadlock, 3},
		{"commit", fmt.Errorf("%w: %w", ErrTenantCommit, deadlock), 1},
		{"other", errors.New("other"), 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			n := 0
			if err := retryProjectIssueDeadlock(ctx, func() error { n++; return tc.err }); !errors.Is(err, tc.err) || n != tc.want {
				t.Fatalf("attempts=%d error=%v", n, err)
			}
		})
	}
}

func TestConcurrentProjectIssueSavesRetryDeadlock(t *testing.T) {
	store := newIssueListTestStore(t)
	ctx := context.Background()
	tenant, project := shared.ID("concurrent-tenant"), shared.ID("concurrent-project")
	seedIssueListProject(t, store, tenant, project, "concurrent")
	at := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	seedCostAnalysis(t, store, tenant, project, "old", at, 1001)
	_, err := store.pool.Exec(ctx, `CREATE SEQUENCE issue_deadlock_once;
		CREATE FUNCTION test_issue_deadlock() RETURNS trigger LANGUAGE plpgsql AS $$
		BEGIN IF nextval('issue_deadlock_once') = 1 THEN RAISE EXCEPTION USING ERRCODE='40P01', MESSAGE='test deadlock'; END IF; RETURN NEW; END $$;
		CREATE TRIGGER test_issue_deadlock BEFORE UPDATE ON project_issues FOR EACH ROW EXECUTE FUNCTION test_issue_deadlock()`)
	if err != nil {
		t.Fatal(err)
	}
	findings := make([]finding.Finding, 1001)
	for i := range findings {
		key := fmt.Sprintf("quality:rule:src/file.go:%d", i+1)
		findings[i] = finding.Finding{DedupKey: key, Title: key, Kind: finding.KindQuality, Severity: shared.SeverityLow, RuleKey: "known"}
	}
	items, err := issues.Project(ctx, findings, nil)
	if err != nil {
		t.Fatal(err)
	}
	start := make(chan struct{})
	errs := make(chan error, 2)
	var wg sync.WaitGroup
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start
			a := projectanalysis.Analysis{ID: fmt.Sprintf("new-%d", i), TenantID: tenant.String(), ProjectID: project.String(), SourceRef: "main", CreatedAt: at.Add(time.Duration(i+1) * time.Minute)}
			candidates := items
			if i == 1 {
				candidates = items[1000:]
			}
			errs <- store.SaveWithResultAndProjections(ctx, a, nil, nil, candidates)
		}(i)
	}
	close(start)
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	if err := WithTenant(ctx, store.pool, tenant.String(), func(tx pgx.Tx) error {
		var issuesCount, total int
		err := tx.QueryRow(ctx, `SELECT (SELECT count(*) FROM project_issues WHERE tenant_id=$1 AND project_id=$2),
			(SELECT sum(total) FROM project_issue_counts WHERE tenant_id=$1 AND project_id=$2)`, tenant, project).Scan(&issuesCount, &total)
		if err != nil {
			return err
		}
		if issuesCount != 1001 || total != issuesCount {
			return fmt.Errorf("issue count=%d aggregate=%d", issuesCount, total)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}
