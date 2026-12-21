package memory

import (
	"errors"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/importedsbom"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
)

func TestImportedScanResultRequiresCurrentArtifactAndCache(t *testing.T) {
	imports := NewImportedSBOMStore()
	results := NewScanResultStoreWithImports(imports)
	record := importedsbom.Record{
		ID: "active", TenantID: "tenant", EngagementID: "engagement", Filename: "catalog.json", Format: "cyclonedx",
		SpecVersion: "1.4", TargetRef: "catalog", ComponentCount: 1, SHA256: "digest", RawJSON: []byte(`{}`), CreatedAt: time.Now(),
	}
	ctx := shared.WithTenant(t.Context(), record.TenantID)
	admitted := record.Metadata()
	prior := []byte("prior")
	if wrote, err := results.SaveResultIfUnchanged(ctx, admitted, nil, false, prior); err != nil || wrote {
		t.Fatalf("missing active import: wrote=%v err=%v", wrote, err)
	}
	if err := imports.SaveActive(ctx, record); err != nil {
		t.Fatal(err)
	}
	if wrote, err := results.SaveResultIfUnchanged(shared.WithTenant(ctx, "other"), admitted, nil, false, prior); !errors.Is(err, shared.ErrValidation) || wrote {
		t.Fatalf("cross-tenant write: wrote=%v err=%v", wrote, err)
	}
	if wrote, err := results.SaveResultIfUnchanged(ctx, admitted, nil, false, prior); err != nil || !wrote {
		t.Fatalf("initial publication: wrote=%v err=%v", wrote, err)
	}

	// Only one writer may replace the original cache entry.
	start := make(chan struct{})
	done := make(chan bool, 2)
	for _, value := range []string{"first", "second"} {
		go func() {
			<-start
			wrote, err := results.SaveResultIfUnchanged(ctx, admitted, prior, true, []byte(value))
			if err != nil {
				t.Error(err)
			}
			done <- wrote
		}()
	}
	close(start)
	if first, second := <-done, <-done; first == second {
		t.Fatalf("concurrent publications: %v and %v, want one writer", first, second)
	}
	cached, err := results.LatestResult(ctx, record.EngagementID)
	if err != nil {
		t.Fatal(err)
	}
	for _, change := range []string{"id", "digest"} {
		next := record
		if change == "id" {
			next.ID = "replacement"
		} else {
			next.SHA256 = "replacement"
		}
		if err := imports.SaveActive(ctx, next); err != nil {
			t.Fatal(err)
		}
		if wrote, err := results.SaveResultIfUnchanged(ctx, admitted, cached, true, prior); err != nil || wrote {
			t.Fatalf("stale %s: wrote=%v err=%v", change, wrote, err)
		}
	}
	if err := results.SaveResult(ctx, record.EngagementID, prior); err != nil {
		t.Fatal(err)
	}
	if cached, err := results.LatestResult(ctx, record.EngagementID); err != nil || string(cached) != string(prior) {
		t.Fatalf("ordinary publication = %s, %v", cached, err)
	}
}
