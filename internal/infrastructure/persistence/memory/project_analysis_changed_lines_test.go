package memory

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/projectanalysis"
	"github.com/KKloudTarus/synapse-ce/internal/domain/rating"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
)

func TestProjectAnalysisStoreLatestSkipsChangedLinesAnalyses(t *testing.T) {
	ctx, store, suffix := context.Background(), NewProjectAnalysisStore(), "m"
	tenantID, projectID, now := shared.ID("tenant"), shared.ID("project"), time.Unix(1000, 0).UTC()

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
