package httpapi

import (
	"net/http"
	"testing"
	"time"

	engdom "github.com/KKloudTarus/synapse-ce/internal/domain/engagement"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/persistence/memory"
	enguc "github.com/KKloudTarus/synapse-ce/internal/usecase/engagement"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/fleet/legalholduc"
)

func TestReleaseExistingTenantHoldOnHiddenContext(t *testing.T) {
	engagements := memory.NewEngagementRepository()
	audit := &fakeAudit{}
	holds, err := legalholduc.NewService(memory.NewLegalHoldStore(), audit, func() time.Time { return time.Unix(1700000000, 0).UTC() })
	if err != nil {
		t.Fatal(err)
	}
	rt := &Router{eng: enguc.NewService(engagements, fixedClock{}, engIDs{}, audit), incidents: &fakeIncidentStore{}, log: discardLog()}
	rt.SetLegalHolds(holds)
	mux := rt.routes()
	for _, tenant := range []shared.ID{"tenant-a", "tenant-b"} {
		id := shared.ID("host-context-" + tenant.String())
		if err := engagements.Create(t.Context(), &engdom.Engagement{ID: id, TenantID: tenant, HostAssetID: "host-" + tenant, Name: "Host", Client: "Fleet", Status: engdom.StatusActive}); err != nil {
			t.Fatal(err)
		}
		if _, err := holds.Place(shared.WithTenant(t.Context(), tenant), "reviewer", id, "preservation"); err != nil {
			t.Fatal(err)
		}
	}
	if err := engagements.Create(t.Context(), &engdom.Engagement{ID: "never-held", TenantID: "tenant-a", ProjectID: "project", Name: "Project", Client: "Internal", Status: engdom.StatusActive}); err != nil {
		t.Fatal(err)
	}
	audit.entries = nil
	path := func(id string) string { return "/api/v1/fleet/engagements/" + id + "/legal-hold" }
	for _, tc := range []struct {
		role, method, id string
		status           int
	}{
		{"consultant", http.MethodDelete, "host-context-tenant-a", http.StatusForbidden},
		{"reviewer", http.MethodPut, "host-context-tenant-a", http.StatusNotFound},
		{"reviewer", http.MethodDelete, "host-context-tenant-b", http.StatusNotFound},
		{"reviewer", http.MethodDelete, "missing", http.StatusNotFound},
		{"reviewer", http.MethodDelete, "never-held", http.StatusNotFound},
		{"reviewer", http.MethodDelete, "host-context-tenant-a", http.StatusNoContent},
	} {
		res := incidentReq(mux, tc.role, tc.method, path(tc.id), "")
		if res.Code != tc.status {
			t.Fatalf("%s %s as %s: got %d %s, want %d", tc.method, tc.id, tc.role, res.Code, res.Body.String(), tc.status)
		}
	}
	for _, tenant := range []shared.ID{"tenant-a", "tenant-b"} {
		stillHeld, err := holds.IsHeld(shared.WithTenant(t.Context(), tenant), shared.ID("host-context-"+tenant.String()))
		if err != nil || stillHeld != (tenant == "tenant-b") {
			t.Fatalf("%s held = %v, err = %v", tenant, stillHeld, err)
		}
	}
	if len(audit.entries) != 1 || audit.entries[0].Action != "fleet.legal_hold.released" || audit.entries[0].Actor != "analyst-1" || audit.entries[0].Target != "host-context-tenant-a" {
		t.Fatalf("unexpected hold audit: %+v", audit.entries)
	}
	if retry := incidentReq(mux, "reviewer", http.MethodDelete, path("host-context-tenant-a"), ""); retry.Code != http.StatusNoContent {
		t.Fatalf("retry release on a previously held context: got %d", retry.Code)
	}
}
