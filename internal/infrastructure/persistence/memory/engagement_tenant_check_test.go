package memory

import (
	"context"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/domain/engagement"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
)

// The in-memory twin answers EngagementInTenant as GetByIDInTenant decides visibility (#1825).
func TestEngagementInTenantMatchesTheVisibleEngagementRead(t *testing.T) {
	repo := NewEngagementRepository()
	for _, e := range []*engagement.Engagement{
		{ID: "own", TenantID: "t1", Name: "own", Client: "c", Status: engagement.StatusActive},
		{ID: "other", TenantID: "t2", Name: "other", Client: "c", Status: engagement.StatusActive},
		{ID: "project-context", TenantID: "t1", ProjectID: "p1", Name: "p", Client: "c", Status: engagement.StatusActive},
		{ID: "host-context", TenantID: "t1", HostAssetID: "h1", Name: "h", Client: "c", Status: engagement.StatusActive},
	} {
		if err := repo.Create(context.Background(), e); err != nil {
			t.Fatal(err)
		}
	}
	for id, want := range map[shared.ID]bool{"own": true, "other": false, "nowhere": false, "project-context": false, "host-context": false} {
		got, err := repo.EngagementInTenant(context.Background(), "t1", id)
		if err != nil || got != want {
			t.Fatalf("EngagementInTenant(t1, %s) = %v, %v; want %v", id, got, err, want)
		}
		_, readErr := repo.GetByIDInTenant(context.Background(), "t1", id)
		if (readErr == nil) != want {
			t.Fatalf("%s: check says %v but GetByIDInTenant err = %v", id, want, readErr)
		}
	}
}
