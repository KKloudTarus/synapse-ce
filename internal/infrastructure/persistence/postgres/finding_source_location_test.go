package postgres

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/engagement"
	"github.com/KKloudTarus/synapse-ce/internal/domain/finding"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
)

func TestFindingRepositorySourceLocationReadback(t *testing.T) {
	dsn := os.Getenv("SYNAPSE_TEST_DB_DSN")
	if dsn == "" {
		t.Skip("set SYNAPSE_TEST_DB_DSN to run the postgres integration test")
	}
	ctx := shared.WithTenant(t.Context(), shared.DefaultTenant)
	if err := MigrateLocked(ctx, dsn); err != nil {
		t.Fatal(err)
	}
	pool, err := Connect(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	now := time.Now().UTC().Truncate(time.Second)
	eid := shared.ID("source-location-" + randHex(t))
	item, err := engagement.New(eid, "", "Overlay location", "", now)
	if err != nil {
		t.Fatal(err)
	}
	if err := NewEngagementRepository(pool).Create(ctx, item); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cleanup := context.WithoutCancel(ctx)
		_, _ = pool.Exec(cleanup, "DELETE FROM findings WHERE engagement_id=$1", eid.String())
		_, _ = pool.Exec(cleanup, "DELETE FROM engagements WHERE id=$1", eid.String())
	})
	repository := NewFindingRepository(pool)
	legacy := finding.Finding{
		ID: eid + "-legacy", EngagementID: eid, RuleKey: "legacy", DedupKey: "misconfig:legacy",
		Kind: finding.KindMisconfig, Status: finding.StatusOpen, Severity: shared.SeverityLow,
		Audit: shared.Audit{CreatedAt: now, UpdatedAt: now},
	}
	sink := finding.SourceLocation{File: "worker.py", StartLine: 9, EndLine: 9}
	sast := legacy
	sast.ID, sast.RuleKey, sast.DedupKey, sast.Kind = eid+"-sast", "legacy-sast", "sast:legacy", finding.KindSAST
	sast.DataFlow = &finding.DataFlowTrace{Language: "python", Source: sink, Sink: sink, Steps: []finding.SourceLocation{sink}}
	overlay := legacy
	overlay.ID, overlay.RuleKey, overlay.DedupKey = eid+"-overlay", "overlay", "misconfig:overlay"
	location := finding.SourceLocation{File: "overlay/job-patch.yaml", StartLine: 11, EndLine: 11, Origin: "field"}
	overlay.SourceLocation = &location
	if err := repository.Upsert(ctx, []finding.Finding{legacy, sast, overlay}); err != nil {
		t.Fatal(err)
	}
	if err := repository.Upsert(ctx, []finding.Finding{overlay}); err != nil {
		t.Fatal(err)
	}
	noLocationReplay := overlay
	noLocationReplay.SourceLocation = nil
	if err := repository.Upsert(ctx, []finding.Finding{noLocationReplay}); err != nil {
		t.Fatal(err)
	}
	expect := func(got finding.Finding, err error) {
		t.Helper()
		if err != nil || got.ID != overlay.ID || got.Version != 1 || got.SourceLocation == nil || *got.SourceLocation != location {
			t.Fatalf("reopened overlay = %+v, location %+v, error %v", got, got.SourceLocation, err)
		}
	}
	expect(repository.GetByEngagementAndID(ctx, eid, overlay.ID))
	expect(repository.GetByEngagementAndDedupKey(ctx, eid, overlay.DedupKey))
	list, err := repository.ListByEngagement(ctx, eid)
	if err != nil || len(list) != 3 {
		t.Fatalf("findings after retry = %d, error %v", len(list), err)
	}
	for _, got := range list {
		switch got.ID {
		case legacy.ID:
			if got.SourceLocation != nil {
				t.Fatalf("legacy row acquired an invented location: %+v", got.SourceLocation)
			}
		case sast.ID:
			if got.SourceLocation == nil || *got.SourceLocation != sink {
				t.Fatalf("legacy SAST sink = %+v, want %+v", got.SourceLocation, sink)
			}
		case overlay.ID:
			expect(got, nil)
		}
	}
	page, err := repository.ListFindingPage(ctx, eid, legacy.ID, 1)
	if err != nil || len(page.Items) != 1 {
		t.Fatalf("readback page = %+v, error %v", page, err)
	}
	expect(page.Items[0], nil)
	location.Origin = "resource"
	if err := repository.Upsert(ctx, []finding.Finding{overlay}); err != nil {
		t.Fatal(err)
	}
	got, err := repository.GetByEngagementAndID(ctx, eid, overlay.ID)
	if err != nil || got.Version != 2 || got.SourceLocation == nil || *got.SourceLocation != location {
		t.Fatalf("changed origin readback = %+v, location %+v, error %v", got, got.SourceLocation, err)
	}
	updated, err := repository.UpdateStatus(ctx, eid, overlay.ID, finding.StatusConfirmed, 2)
	if err != nil || updated.Version != 3 || updated.SourceLocation == nil || *updated.SourceLocation != location {
		t.Fatalf("status update readback = %+v, location %+v, error %v", updated, updated.SourceLocation, err)
	}
	retitled := overlay
	retitled.Title, retitled.SourceLocation = "Retitled overlay", nil
	if err := repository.Upsert(ctx, []finding.Finding{retitled}); err != nil {
		t.Fatal(err)
	}
	got, err = repository.GetByEngagementAndID(ctx, eid, overlay.ID)
	if err != nil || got.Version != 4 || got.Title != retitled.Title || got.SourceLocation == nil || *got.SourceLocation != location {
		t.Fatalf("changed replay without location = %+v, location %+v, error %v", got, got.SourceLocation, err)
	}
}
