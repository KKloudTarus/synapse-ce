package postgres

import (
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
)

func TestPostgresScanResultSaveIfUnchanged(t *testing.T) {
	ctx, pool := setupTestDB(t)
	store := NewScanResultStore(pool)
	const engagementID = shared.ID("conditional-result")
	// JSONB renders objects in this canonical spacing, so a read-back compares byte for byte.
	older, newer, resumed := []byte(`{"target": "older"}`), []byte(`{"target": "newer"}`), []byte(`{"target": "resumed"}`)

	if wrote, err := store.SaveResultIfUnchanged(ctx, engagementID, nil, false, older); err != nil || !wrote {
		t.Fatalf("insert into an empty cache: wrote=%v err=%v", wrote, err)
	}
	if wrote, err := store.SaveResultIfUnchanged(ctx, engagementID, nil, false, resumed); err != nil || wrote {
		t.Fatalf("absent precondition over an existing row: wrote=%v err=%v", wrote, err)
	}
	// A newer scan writes after the resumed delivery read the older result.
	if err := store.SaveResult(ctx, engagementID, newer); err != nil {
		t.Fatal(err)
	}
	if wrote, err := store.SaveResultIfUnchanged(ctx, engagementID, older, true, resumed); err != nil || wrote {
		t.Fatalf("stale precondition: wrote=%v err=%v", wrote, err)
	}
	cached, err := store.LatestResult(ctx, engagementID)
	if err != nil || string(cached) != string(newer) {
		t.Fatalf("cache after a stale conditional write = %s, err=%v", cached, err)
	}
	if wrote, err := store.SaveResultIfUnchanged(ctx, engagementID, cached, true, resumed); err != nil || !wrote {
		t.Fatalf("matching precondition: wrote=%v err=%v", wrote, err)
	}
	if cached, err := store.LatestResult(ctx, engagementID); err != nil || string(cached) != string(resumed) {
		t.Fatalf("cache after a matching conditional write = %s, err=%v", cached, err)
	}
}
