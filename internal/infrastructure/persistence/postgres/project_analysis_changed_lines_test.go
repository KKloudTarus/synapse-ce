package postgres

import (
	"context"
	"errors"
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/KKloudTarus/synapse-ce/internal/domain/projectanalysis"
	"github.com/KKloudTarus/synapse-ce/internal/domain/rating"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
)

func TestProjectAnalysisStoreLatestSkipsChangedLinesAnalyses(t *testing.T) {
	dsn := os.Getenv("SYNAPSE_TEST_DB_DSN")
	if dsn == "" {
		t.Skip("set SYNAPSE_TEST_DB_DSN to run the postgres integration test")
	}
	ctx := context.Background()
	if err := MigrateLocked(ctx, dsn); err != nil {
		t.Fatal(err)
	}
	pool, err := Connect(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	suffix := uuid.NewString()
	tenantID, projectID := shared.ID("tenant-change-"+suffix), shared.ID("project-change-"+suffix)
	if _, err := pool.Exec(ctx, `INSERT INTO tenants (id, name) VALUES ($1, 'change-test')`, tenantID.String()); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO projects (id, tenant_id, name, key, source_binding) VALUES ($1,$2,'change-test',$3,'{}'::jsonb)`, projectID.String(), tenantID.String(), "change-"+suffix); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		bg := context.Background()
		_, _ = pool.Exec(bg, `DELETE FROM project_analyses WHERE project_id=$1`, projectID.String())
		_, _ = pool.Exec(bg, `DELETE FROM projects WHERE id=$1`, projectID.String())
		_, _ = pool.Exec(bg, `DELETE FROM tenants WHERE id=$1`, tenantID.String())
	})
	store, now := NewProjectAnalysisStore(pool), time.Now().UTC().Truncate(time.Microsecond)

	// The analyses a pipeline limited to changed lines stay in the history but are never the latest state,
	// and pruning them must not remove the analysis that is.
	gaps := rating.AddGap(nil, rating.Security, rating.ChangedLines())
	saveChange := func(id string, at time.Time) {
		a := projectanalysis.Analysis{ID: id, TenantID: tenantID.String(), ProjectID: projectID.String(), ProjectKey: "k", CreatedAt: at, SourceRef: "feature/x", Rating: rating.Report{Gaps: gaps}}
		if err := store.SaveWithResult(ctx, a, []byte(`{}`)); err != nil {
			t.Fatal(err)
		}
	}
	whole := projectanalysis.Analysis{ID: "whole-" + suffix, TenantID: tenantID.String(), ProjectID: projectID.String(), ProjectKey: "k", CreatedAt: now, SourceRef: "feature/x",
		Rating: rating.Report{Gaps: []rating.Gap{{Dimension: rating.Security, Missing: []rating.CheckOutcome{{Check: rating.CheckStaticAnalysis, Status: rating.CheckFailed, Reason: "truncated"}}}}}}
	if err := store.SaveWithResult(ctx, whole, []byte(`{}`)); err != nil {
		t.Fatal(err)
	}
	for i := 1; i <= 3; i++ {
		saveChange(fmt.Sprintf("change%d-%s", i, suffix), now.Add(time.Duration(i)*time.Minute))
	}
	check := func() {
		t.Helper()
		for _, branch := range []string{"", "feature/x"} {
			if got, err := store.Latest(ctx, tenantID, projectID, branch); err != nil || got.ID != whole.ID {
				t.Fatalf("Latest(%q)=%q err=%v", branch, got.ID, err)
			}
			if got, _, err := store.LatestWithResult(ctx, tenantID, projectID, branch); err != nil || got.ID != whole.ID {
				t.Fatalf("LatestWithResult(%q)=%q err=%v", branch, got.ID, err)
			}
		}
		byProject, err := store.LatestForProjects(ctx, tenantID, []shared.ID{projectID})
		if err != nil || byProject[projectID].ID != whole.ID {
			t.Fatalf("LatestForProjects=%+v err=%v", byProject, err)
		}
	}
	check()
	if deleted, err := store.PruneBranchAnalyses(ctx, tenantID, projectID, "feature/x", 1); err != nil || deleted != 2 {
		t.Fatalf("pruned %d err=%v, want the 2 oldest changed-lines analyses", deleted, err)
	}
	check()
	if history, _, err := store.List(ctx, tenantID, projectID, "feature/x", 10, time.Time{}, ""); err != nil || len(history) != 2 {
		t.Fatalf("history=%d err=%v, want the newest analysis and the latest whole one", len(history), err)
	}
	if _, err := store.Latest(ctx, tenantID, projectID, "main"); !errors.Is(err, shared.ErrNotFound) {
		t.Fatalf("Latest on an empty branch err=%v, want not found", err)
	}
}
