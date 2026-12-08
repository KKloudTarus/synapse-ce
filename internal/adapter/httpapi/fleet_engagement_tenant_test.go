package httpapi

import (
	"net/http"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	enguc "github.com/KKloudTarus/synapse-ce/internal/usecase/engagement"
)

func newFleetEngagementRouter(t *testing.T, id shared.ID) *Router {
	t.Helper()
	repo := detectionEngagements(t, "tenant-a", id)
	return &Router{
		log:       discardLog(),
		eng:       enguc.NewService(repo, fixedClock{}, engIDs{}, &fakeAudit{}),
		incidents: &fakeIncidentStore{},
	}
}

func runFleetEngagementTenantHarness(t *testing.T) {
	const own = "eng-a"
	rt := newFleetEngagementRouter(t, own)
	foreign, err := rt.eng.Create(t.Context(), enguc.CreateInput{TenantID: "tenant-b", Name: "B", Client: "B"})
	if err != nil {
		t.Fatal(err)
	}
	corr, holds, export, purge := &fakeCorrelator{}, &fakeLegalHolds{}, &fakeExporter{}, &fakePurger{}
	withoutEng := &Router{log: discardLog(), incidents: &fakeIncidentStore{}}
	for _, router := range []*Router{rt, withoutEng} {
		router.SetIncidentCorrelator(corr)
		router.SetLegalHolds(holds)
		router.SetPrivacyExport(export)
		router.SetDataPurge(purge)
	}
	mux := rt.routes()
	unwired := withoutEng.routes()
	if list := incidentReq(unwired, "readonly", http.MethodGet, "/api/v1/fleet/legal-holds", ""); list.Code != http.StatusOK {
		t.Fatalf("tenant-wide hold list without engagement lookup: got %d, want 200", list.Code)
	}

	for _, tc := range []struct {
		method, resource, role, deniedRole, body string
		success                                  int
		calledWith                               *shared.ID
	}{
		{http.MethodPost, "correlate", "consultant", "readonly", "", http.StatusOK, &corr.gotEng},
		{http.MethodPut, "legal-hold", "reviewer", "consultant", `{"reason":"review"}`, http.StatusOK, &holds.placedEng},
		{http.MethodDelete, "legal-hold", "reviewer", "consultant", "", http.StatusNoContent, &holds.released},
		{http.MethodGet, "privacy-export", "reviewer", "consultant", "", http.StatusOK, &export.gotEng},
		{http.MethodDelete, "detection-data", "reviewer", "consultant", `{"reason":"erasure"}`, http.StatusOK, &purge.gotEng},
	} {
		t.Run(tc.method+" "+tc.resource, func(t *testing.T) {
			path := func(id string) string { return "/api/v1/fleet/engagements/" + id + "/" + tc.resource }
			denied := incidentReq(mux, tc.deniedRole, tc.method, path(foreign.ID.String()), tc.body)
			if denied.Code != http.StatusForbidden {
				t.Errorf("role denied on foreign engagement: got %d, want 403", denied.Code)
			}
			other := incidentReq(mux, tc.role, tc.method, path(foreign.ID.String()), tc.body)
			missing := incidentReq(mux, tc.role, tc.method, path("missing"), tc.body)
			if other.Code != http.StatusNotFound || missing.Code != http.StatusNotFound || other.Body.String() != missing.Body.String() {
				t.Errorf("foreign = %d %s, missing = %d %s, want identical 404 responses", other.Code, other.Body.String(), missing.Code, missing.Body.String())
			}
			if res := incidentReq(unwired, tc.role, tc.method, path(own), tc.body); res.Code != http.StatusNotFound {
				t.Errorf("route without engagement lookup: got %d, want 404", res.Code)
			}
			if !tc.calledWith.IsZero() {
				t.Errorf("denied request reached service for engagement %q", *tc.calledWith)
			}
			allowed := incidentReq(mux, tc.role, tc.method, path(own), tc.body)
			if allowed.Code != tc.success || *tc.calledWith != own {
				t.Fatalf("owned engagement: got %d %s, service got %q", allowed.Code, allowed.Body.String(), *tc.calledWith)
			}
		})
	}
}
