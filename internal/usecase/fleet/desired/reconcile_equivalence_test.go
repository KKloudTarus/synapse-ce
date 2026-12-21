package fleetdesired

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand/v2"
	"reflect"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/asset"
	"github.com/KKloudTarus/synapse-ce/internal/domain/fleetagent"
	desireddom "github.com/KKloudTarus/synapse-ce/internal/domain/fleetdesired"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

type eqStore struct{ rows []*desireddom.State }

func (s eqStore) Get(context.Context, shared.ID, shared.ID) (*desireddom.State, error) {
	return nil, shared.ErrNotFound
}
func (s eqStore) Put(context.Context, *desireddom.State) error { return nil }
func (s eqStore) Delete(context.Context, shared.ID, shared.ID, shared.ID, int64) error {
	return nil
}
func (s eqStore) List(context.Context, shared.ID) ([]*desireddom.State, error) { return s.rows, nil }

type eqAssets struct{}

func (eqAssets) GetAssetByID(context.Context, shared.ID, shared.ID) (*asset.Asset, error) {
	return nil, errors.New("reconciliation must not read the asset catalog")
}

type eqBindings struct{ rows []CurrentBinding }

func (s eqBindings) ListCurrentBindings(context.Context, shared.ID) ([]CurrentBinding, error) {
	return s.rows, nil
}

type eqAgents struct{ rows []*fleetagent.Agent }

func (s eqAgents) ListAgents(context.Context, shared.ID) ([]*fleetagent.Agent, error) {
	return s.rows, nil
}

type eqAudit struct{}

func (eqAudit) Record(context.Context, ports.AuditEntry) error { return nil }

type eqClock struct{ now time.Time }

func (c eqClock) Now() time.Time { return c.now }

type eqIDs struct{}

func (eqIDs) NewID() shared.ID { return "policy" }

var eqNow = time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)

type eqInput struct {
	desired  []*desireddom.State
	bindings []CurrentBinding
	agents   []*fleetagent.Agent
}

func (in eqInput) service(t *testing.T) *Service {
	t.Helper()
	svc, err := NewService(eqStore{in.desired}, eqAssets{}, eqBindings{in.bindings}, eqAgents{in.agents},
		eqAudit{}, eqClock{eqNow}, eqIDs{}, 5*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	return svc
}

func eqState(tenant, assetID, policy string, caps []string) *desireddom.State {
	return &desireddom.State{
		TenantID: shared.ID(tenant), AssetID: shared.ID(assetID), PolicyID: shared.ID(policy), Capabilities: caps,
		UpdatedBy: "operator", Version: 3, Audit: shared.Audit{CreatedAt: eqNow, UpdatedAt: eqNow},
	}
}

// randomFleet builds a tenant snapshot with multiple bindings per asset, bindings to agents that have
// no registry row, unbound and foreign-asset agents, stale, revoked and decommissioned agents, padded
// and irrelevant advertised capabilities, and several distinct policies.
func randomFleet(seed uint64) eqInput {
	r := rand.New(rand.NewPCG(seed, seed^0x9e3779b97f4a7c15))
	policies := [][]string{
		{"process"},
		{"file", "network", "privilege", "process"},
		{"dns", "file", "kernel", "network", "process", "tls"},
		{"alpha", "beta"},
	}
	all := []string{"alpha", "beta", "dns", "file", "kernel", "network", "privilege", "process", "tls", "unrelated"}
	var in eqInput
	assets := 5 + r.IntN(40)
	agentN := 0
	for a := range assets {
		assetID := fmt.Sprintf("asset-%03d", r.IntN(1000)*1000+a)
		in.desired = append(in.desired, eqState("tenant", assetID, "policy-"+assetID, policies[r.IntN(len(policies))]))
		for range r.IntN(4) {
			agentID := fmt.Sprintf("agent-%04d", agentN*7%9973)
			agentN++
			in.bindings = append(in.bindings, CurrentBinding{TenantID: "tenant", AssetID: shared.ID(assetID), AgentID: shared.ID(agentID)})
			if r.IntN(6) == 0 {
				continue // bound agent with no observed registry row
			}
			var caps []string
			for _, c := range all {
				if r.IntN(2) == 0 {
					if r.IntN(4) == 0 {
						c = "  " + c + " "
					}
					caps = append(caps, c)
				}
			}
			agent := &fleetagent.Agent{ID: shared.ID(agentID), TenantID: "tenant", Capabilities: caps, State: fleetagent.StateActive}
			switch r.IntN(6) {
			case 0:
				agent.LastSeenAt = eqNow.Add(-time.Hour)
			case 1:
				agent.State = fleetagent.StateRevoked
				agent.LastSeenAt = eqNow
			case 2:
				agent.State = fleetagent.StateDecommissioned
				agent.LastSeenAt = eqNow
			case 3:
				// never seen: stale
			default:
				agent.LastSeenAt = eqNow.Add(-time.Duration(r.IntN(240)) * time.Second)
			}
			in.agents = append(in.agents, agent)
		}
	}
	// A binding to an asset with no desired state, and an agent nobody bound.
	in.bindings = append(in.bindings, CurrentBinding{TenantID: "tenant", AssetID: "undesired", AgentID: "agent-foreign"})
	in.agents = append(in.agents, &fleetagent.Agent{ID: "agent-free", TenantID: "tenant", Capabilities: []string{"process"}, LastSeenAt: eqNow, State: fleetagent.StateActive})
	r.Shuffle(len(in.desired), func(i, j int) { in.desired[i], in.desired[j] = in.desired[j], in.desired[i] })
	r.Shuffle(len(in.bindings), func(i, j int) { in.bindings[i], in.bindings[j] = in.bindings[j], in.bindings[i] })
	r.Shuffle(len(in.agents), func(i, j int) { in.agents[i], in.agents[j] = in.agents[j], in.agents[i] })
	return in
}

func assertSameResult(t *testing.T, label string, svc *Service, gapsOnly bool) {
	t.Helper()
	got, gotErr := svc.reconcile(context.Background(), "tenant", gapsOnly)
	want, wantErr := svc.referenceReconcile(context.Background(), "tenant", gapsOnly)
	if (gotErr == nil) != (wantErr == nil) || (gotErr != nil && gotErr.Error() != wantErr.Error()) {
		t.Fatalf("%s gaps=%t: error %v, reference %v", label, gapsOnly, gotErr, wantErr)
	}
	if gotErr != nil {
		if errors.Is(wantErr, shared.ErrValidation) != errors.Is(gotErr, shared.ErrValidation) {
			t.Fatalf("%s gaps=%t: validation sentinel differs: %v vs %v", label, gapsOnly, gotErr, wantErr)
		}
		return
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("%s gaps=%t: rows differ\n got %#v\nwant %#v", label, gapsOnly, got, want)
	}
	gotJSON, _ := json.Marshal(got)
	wantJSON, _ := json.Marshal(want)
	if string(gotJSON) != string(wantJSON) {
		t.Fatalf("%s gaps=%t: JSON differs", label, gapsOnly)
	}
	if got == nil {
		t.Fatalf("%s gaps=%t: result is nil, want an empty slice", label, gapsOnly)
	}
	if gapsOnly && cap(got) != len(got) {
		t.Fatalf("%s: gaps len=%d cap=%d, want an exactly sized result", label, len(got), cap(got))
	}
}

func TestReconcileMatchesReferenceOnRandomFleets(t *testing.T) {
	for seed := range uint64(300) {
		svc := randomFleet(seed).service(t)
		label := fmt.Sprintf("seed %d", seed)
		assertSameResult(t, label, svc, false)
		assertSameResult(t, label, svc, true)
	}
}

func TestGapsAreTheUncoveredRowsOfFullReconciliation(t *testing.T) {
	for seed := range uint64(100) {
		svc := randomFleet(seed).service(t)
		full, err := svc.Reconcile(context.Background(), "tenant")
		if err != nil {
			t.Fatal(err)
		}
		gaps, err := svc.Gaps(context.Background(), "tenant")
		if err != nil {
			t.Fatal(err)
		}
		var uncovered []ReconciliationRow
		for _, row := range full {
			if !row.Covered {
				uncovered = append(uncovered, row)
			}
		}
		if len(uncovered) == 0 {
			uncovered = []ReconciliationRow{}
		}
		if !reflect.DeepEqual(gaps, uncovered) {
			t.Fatalf("seed %d: gaps differ from the uncovered full rows", seed)
		}
	}
}

func TestReconcileMatchesReferenceOnRejectedSnapshots(t *testing.T) {
	healthy := func(id string, caps ...string) *fleetagent.Agent {
		return &fleetagent.Agent{ID: shared.ID(id), TenantID: "tenant", Capabilities: caps, LastSeenAt: eqNow, State: fleetagent.StateActive}
	}
	bind := func(assetID, agentID string) CurrentBinding {
		return CurrentBinding{TenantID: "tenant", AssetID: shared.ID(assetID), AgentID: shared.ID(agentID)}
	}
	base := func() eqInput {
		return eqInput{
			desired:  []*desireddom.State{eqState("tenant", "a", "p-a", []string{"network", "process"}), eqState("tenant", "b", "p-b", []string{"process"})},
			bindings: []CurrentBinding{bind("a", "agent-a"), bind("b", "agent-b")},
			agents:   []*fleetagent.Agent{healthy("agent-a", "process"), healthy("agent-b", "process")},
		}
	}
	tooMany := make([]string, desireddom.MaxCapabilities+1)
	for i := range tooMany {
		tooMany[i] = fmt.Sprintf("cap-%03d", i)
	}
	cases := map[string]func(*eqInput){
		"unsorted capabilities":     func(in *eqInput) { in.desired[0].Capabilities = []string{"process", "network"} },
		"duplicate capability":      func(in *eqInput) { in.desired[0].Capabilities = []string{"process", "process"} },
		"padded capability":         func(in *eqInput) { in.desired[0].Capabilities = []string{" process"} },
		"empty capability slot":     func(in *eqInput) { in.desired[0].Capabilities = []string{"", "process"} },
		"no capability":             func(in *eqInput) { in.desired[0].Capabilities = nil },
		"control character":         func(in *eqInput) { in.desired[0].Capabilities = []string{"pro\x07cess"} },
		"invalid utf-8":             func(in *eqInput) { in.desired[0].Capabilities = []string{"\xff"} },
		"over the capability bound": func(in *eqInput) { in.desired[0].Capabilities = tooMany },
		"cross-tenant desired":      func(in *eqInput) { in.desired[1].TenantID = "other" },
		"duplicate desired":         func(in *eqInput) { in.desired[1].AssetID = "a" },
		"nil desired":               func(in *eqInput) { in.desired[1] = nil },
		"cross-tenant binding":      func(in *eqInput) { in.bindings[1].TenantID = "other" },
		"empty binding identity":    func(in *eqInput) { in.bindings[1].AgentID = "" },
		"duplicate binding":         func(in *eqInput) { in.bindings = append(in.bindings, bind("b", "agent-b")) },
		"agent bound twice":         func(in *eqInput) { in.bindings = append(in.bindings, bind("a", "agent-b")) },
		"cross-tenant agent":        func(in *eqInput) { in.agents[1].TenantID = "other" },
		"nil agent":                 func(in *eqInput) { in.agents[1] = nil },
		"empty agent id":            func(in *eqInput) { in.agents[1].ID = "" },
		"invalid lifecycle":         func(in *eqInput) { in.agents[1].State = "bogus" },
		"duplicate agent":           func(in *eqInput) { in.agents = append(in.agents, healthy("agent-a")) },
		"no desired state":          func(in *eqInput) { in.desired = nil },
		"all covered":               func(in *eqInput) { in.agents[0].Capabilities = []string{"network", "process"} },
		"no bindings":               func(in *eqInput) { in.bindings = nil },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			in := base()
			mutate(&in)
			svc := in.service(t)
			assertSameResult(t, name, svc, false)
			assertSameResult(t, name, svc, true)
		})
	}
}
