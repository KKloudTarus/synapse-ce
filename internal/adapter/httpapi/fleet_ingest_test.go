package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/asset"
	dci "github.com/KKloudTarus/synapse-ce/internal/domain/clusterinventory"
	"github.com/KKloudTarus/synapse-ce/internal/domain/fleetagent"
	dhi "github.com/KKloudTarus/synapse-ce/internal/domain/hostinventory"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/persistence/memory"
	"github.com/KKloudTarus/synapse-ce/internal/platform/worksign"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/assetuc"
	clusterinventoryuc "github.com/KKloudTarus/synapse-ce/internal/usecase/fleet/clusterinventory"
	hostinventoryuc "github.com/KKloudTarus/synapse-ce/internal/usecase/fleet/hostinventory"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/fleetagentuc"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/fleetwork"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

// setupFleetWithIngest builds the fleet transport plus a real cluster-inventory ingest use case
// backed by an in-memory asset store, so an ingest actually persists assets.
func setupFleetWithIngest(t *testing.T) (http.Handler, *fleetagentuc.Service, *memory.AssetStore) {
	t.Helper()
	rt, agents, store := newFleetIngestRouter(t, ftClock{}, ftAudit{})
	return rt.handler(), agents, store
}

func newFleetIngestRouter(t *testing.T, clock ports.Clock, audit ports.AuditLogger) (*fleetRouter, *fleetagentuc.Service, *memory.AssetStore) {
	t.Helper()
	agentSvc, err := fleetagentuc.NewService(memory.NewFleetAgentStore(), ftAudit{}, clock, &ftIDs{})
	if err != nil {
		t.Fatalf("agent svc: %v", err)
	}
	signer, err := worksign.New([]byte("0123456789012345678901234567890123"))
	if err != nil {
		t.Fatalf("signer: %v", err)
	}
	workSvc, err := fleetwork.NewService(memory.NewWorkOrderStore(), signer, ftAudit{}, ftClock{}, &ftIDs{})
	if err != nil {
		t.Fatalf("work svc: %v", err)
	}
	store := memory.NewAssetStore()
	assetSvc, err := assetuc.NewService(store, ftAudit{}, ftClock{}, &ftIDs{})
	if err != nil {
		t.Fatalf("asset svc: %v", err)
	}
	ciSvc, err := clusterinventoryuc.NewService(assetSvc, audit, clock)
	if err != nil {
		t.Fatalf("cluster inventory svc: %v", err)
	}
	hiSvc, err := hostinventoryuc.NewService(assetSvc, ftAudit{}, ftClock{})
	if err != nil {
		t.Fatalf("host inventory svc: %v", err)
	}
	rt := &Router{log: discardLog()}
	rt.SetFleet(agentSvc, workSvc, func() time.Time { return time.Now().UTC() }, "")
	rt.SetFleetAdmin(agentSvc)
	rt.SetFleetClusterInventory(ciSvc)
	rt.SetFleetHostInventory(hiSvc)
	return rt.fleet, agentSvc, store
}

func enrolAgentToken(t *testing.T, h http.Handler, agentSvc *fleetagentuc.Service) string {
	t.Helper()
	tok, err := agentSvc.MintEnrolToken(context.Background(), "op", "default", time.Hour)
	if err != nil {
		t.Fatalf("mint: %v", err)
	}
	w := fleetCall(h, http.MethodPost, "/api/v1/fleet/enrol", tok, map[string]any{"name": "cluster-agent", "platform": "kubernetes"}, true)
	if w.Code != http.StatusCreated {
		t.Fatalf("enrol should be 201, got %d (%s)", w.Code, w.Body.String())
	}
	var resp struct {
		Token string `json:"token"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil || resp.Token == "" {
		t.Fatalf("enrol response: %v (%s)", err, w.Body.String())
	}
	return resp.Token
}

func sampleClusterSnapshot() dci.Snapshot {
	return dci.Snapshot{
		Cluster: "prod-eu",
		Namespaces: []dci.Namespace{{
			Name: "payments",
			Workloads: []dci.Workload{{
				Kind: "Deployment", Name: "api", ServiceAccount: "payments-sa",
				Containers: []dci.Container{{Name: "api", Image: "reg/api:v1", Digest: "sha256:aaa"}},
			}},
		}},
	}
}

type clusterGapAudit struct {
	ftAudit
	err error
}

func (a *clusterGapAudit) Record(context.Context, ports.AuditEntry) error { return a.err }

type failedContact struct{ fleetAgentService }

func (failedContact) Heartbeat(context.Context, *fleetagent.Agent, fleetagentuc.HeartbeatInput) error {
	return errors.New("contact write failed")
}

func TestClusterInventoryRefreshesOnlyAfterAcceptance(t *testing.T) {
	start := time.Unix(1_700_000_000, 0).UTC()
	clock := &fixedClock{t: start}
	audit := &clusterGapAudit{}
	rt, agents, _ := newFleetIngestRouter(t, clock, audit)
	h := rt.handler()
	token := enrolAgentToken(t, h, agents)
	report := func(minute int, snap dci.Snapshot, wantCode, wantSeen int) {
		t.Helper()
		clock.t = start.Add(time.Duration(minute) * time.Minute)
		w := fleetCall(h, http.MethodPost, "/api/v1/fleet/inventory/cluster", token, snap, true)
		if w.Code != wantCode {
			t.Fatalf("minute %d: got HTTP %d, want %d", minute, w.Code, wantCode)
		}
		a, err := agents.Authenticate(t.Context(), token)
		if err != nil {
			t.Fatal(err)
		}
		want := start.Add(time.Duration(wantSeen) * time.Minute)
		if !a.LastSeenAt.Equal(want) || !a.Audit.UpdatedAt.Equal(want) || a.Platform != "kubernetes" {
			t.Fatalf("minute %d: last seen %v, updated %v, platform %q, want %v and kubernetes", minute, a.LastSeenAt, a.Audit.UpdatedAt, a.Platform, want)
		}
	}
	snap := sampleClusterSnapshot()
	report(11, snap, http.StatusOK, 11)
	report(16, snap, http.StatusOK, 16)
	report(12, snap, http.StatusOK, 16)
	report(20, dci.Snapshot{}, http.StatusBadRequest, 16)
	audit.err = errors.New("gap audit failed")
	report(24, snap, http.StatusInternalServerError, 16)
	audit.err = nil
	rt.agents = failedContact{agents}
	report(28, snap, http.StatusInternalServerError, 16)
	rt.agents = agents
	report(30, snap, http.StatusOK, 30)
}

func TestClusterInventoryIngestPersists(t *testing.T) {
	h, agentSvc, store := setupFleetWithIngest(t)
	token := enrolAgentToken(t, h, agentSvc)

	w := fleetCall(h, http.MethodPost, "/api/v1/fleet/inventory/cluster", token, sampleClusterSnapshot(), true)
	if w.Code != http.StatusOK {
		t.Fatalf("ingest should be 200, got %d (%s)", w.Code, w.Body.String())
	}
	var summary struct {
		Assets int `json:"assets"`
		Edges  int `json:"edges"`
		Gaps   int `json:"coverage_gaps"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &summary); err != nil {
		t.Fatalf("summary: %v", err)
	}
	if summary.Assets == 0 || summary.Edges == 0 {
		t.Fatalf("expected assets+edges persisted, got %+v", summary)
	}
	// nothing scanned -> the running digest is an unscanned coverage gap, surfaced not swallowed.
	if summary.Gaps == 0 {
		t.Fatalf("an unscanned running digest must be reported as a coverage gap")
	}

	// The assets were actually persisted under the agent's tenant ("default").
	assets, err := store.ListAssets(context.Background(), "default")
	if err != nil {
		t.Fatalf("list assets: %v", err)
	}
	if len(assets) == 0 {
		t.Fatalf("expected assets persisted in the store for tenant default")
	}
	var haveWorkload bool
	for _, a := range assets {
		if a.Kind == "workload" && a.Name == "api" {
			haveWorkload = true
		}
	}
	if !haveWorkload {
		t.Fatalf("expected the api workload asset persisted, got %d assets", len(assets))
	}
	edges, err := store.ListEdges(context.Background(), "default")
	if err != nil {
		t.Fatalf("list edges: %v", err)
	}
	if len(edges) == 0 || edges[0].Confidence != asset.EdgeObserved {
		t.Fatalf("cluster inventory must persist observed edges, got %+v", edges)
	}
}

func TestClusterInventoryIngestWireContractIsSnakeCase(t *testing.T) {
	// A hand-written snake_case payload (the documented wire contract) must decode + persist, proving
	// the API is the json tags, not the Go field layout.
	h, agentSvc, store := setupFleetWithIngest(t)
	token := enrolAgentToken(t, h, agentSvc)
	raw := json.RawMessage(`{
		"cluster": "prod-eu",
		"namespaces": [{
			"name": "payments",
			"has_network_policy": false,
			"workloads": [{
				"kind": "Deployment", "name": "api", "service_account": "payments-sa",
				"containers": [{"name": "api", "image": "reg/api:v1", "digest": "sha256:aaa"}]
			}]
		}]
	}`)
	w := fleetCall(h, http.MethodPost, "/api/v1/fleet/inventory/cluster", token, raw, true)
	if w.Code != http.StatusOK {
		t.Fatalf("snake_case payload should be 200, got %d (%s)", w.Code, w.Body.String())
	}
	assets, _ := store.ListAssets(context.Background(), "default")
	var haveWorkload bool
	for _, a := range assets {
		if a.Kind == "workload" && a.Name == "api" {
			haveWorkload = true
		}
	}
	if !haveWorkload {
		t.Fatalf("snake_case payload must persist the api workload; got %d assets", len(assets))
	}
}

func TestClusterInventoryIngestRequiresAuth(t *testing.T) {
	h, _, _ := setupFleetWithIngest(t)
	// No bearer token -> unauthenticated (the authed() wrapper rejects before the handler).
	w := fleetCall(h, http.MethodPost, "/api/v1/fleet/inventory/cluster", "", sampleClusterSnapshot(), true)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated ingest must be 401, got %d (%s)", w.Code, w.Body.String())
	}
}

func TestClusterInventoryIngestNotEnabled(t *testing.T) {
	// Fleet transport without the ingest use case wired -> route returns 404, not a panic.
	h, agentSvc, _ := setupFleet(t)
	token := enrolAgentToken(t, h, agentSvc)
	w := fleetCall(h, http.MethodPost, "/api/v1/fleet/inventory/cluster", token, sampleClusterSnapshot(), true)
	if w.Code != http.StatusNotFound {
		t.Fatalf("ingest without the use case wired must be 404, got %d (%s)", w.Code, w.Body.String())
	}
}

func sampleHostInventory() dhi.HostInventory {
	return dhi.HostInventory{
		Facts:    dhi.HostFacts{Hostname: "web01", OS: "linux", OSVersion: "12", MachineID: "abc123"},
		Complete: true,
	}
}

func TestHostInventoryIngestPersists(t *testing.T) {
	h, agentSvc, store := setupFleetWithIngest(t)
	token := enrolAgentToken(t, h, agentSvc)

	w := fleetCall(h, http.MethodPost, "/api/v1/fleet/inventory/host", token, sampleHostInventory(), true)
	if w.Code != http.StatusOK {
		t.Fatalf("host ingest should be 200, got %d (%s)", w.Code, w.Body.String())
	}
	assets, err := store.ListAssets(context.Background(), "default")
	if err != nil {
		t.Fatalf("list assets: %v", err)
	}
	var haveHost bool
	for _, a := range assets {
		if a.Kind == "host" && a.Key == "machine-id/abc123" {
			haveHost = true
		}
	}
	if !haveHost {
		t.Fatalf("expected the host asset persisted under tenant default, got %d assets", len(assets))
	}
}

func TestHostInventoryIngestRequiresAuth(t *testing.T) {
	h, _, _ := setupFleetWithIngest(t)
	w := fleetCall(h, http.MethodPost, "/api/v1/fleet/inventory/host", "", sampleHostInventory(), true)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated host ingest must be 401, got %d", w.Code)
	}
}

func TestHostInventoryIngestNotEnabled(t *testing.T) {
	h, agentSvc, _ := setupFleet(t)
	token := enrolAgentToken(t, h, agentSvc)
	w := fleetCall(h, http.MethodPost, "/api/v1/fleet/inventory/host", token, sampleHostInventory(), true)
	if w.Code != http.StatusNotFound {
		t.Fatalf("host ingest without the use case wired must be 404, got %d", w.Code)
	}
}
