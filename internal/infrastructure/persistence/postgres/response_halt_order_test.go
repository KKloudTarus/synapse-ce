package postgres

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"fmt"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/fleetagent"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/domain/workorder"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/persistence/memory"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/responsefleet"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/responsekey"
	"github.com/KKloudTarus/synapse-ce/internal/platform/worksign"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/fleetwork"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/offensivepolicy"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

type haltOrderDeps struct {
	now time.Time
	ids int
}

func (d *haltOrderDeps) Now() time.Time { return d.now }
func (d *haltOrderDeps) NewID() shared.ID {
	d.ids++
	return shared.ID(fmt.Sprintf("halt-id-%d", d.ids))
}
func (d *haltOrderDeps) Record(context.Context, ports.AuditEntry) error     { return nil }
func (d *haltOrderDeps) RecordOnce(context.Context, ports.AuditEntry) error { return nil }

// fleetHalter drives the fleet executor the way the response service does during a halt.
type fleetHalter struct {
	executor   *responsefleet.Executor
	generation int64
}

func (h *fleetHalter) HaltResponsesReport(ctx context.Context, tenantID shared.ID, _, _ string) (ports.ResponseHaltReport, error) {
	h.generation++
	report := ports.ResponseHaltReport{DispatchHalt: ports.ResponseDispatchHaltConfirmed, Generation: h.generation, VerificationKnown: true}
	return report, h.executor.Halt(ctx, tenantID, h.generation)
}

// The clock is not on a whole microsecond, so the stored expiry of each order is earlier than the one in its
// signed command.
func TestKillSwitchHaltOrdersPostgres(t *testing.T) {
	f := newFleetAuditFixture(t)
	t.Cleanup(func() {
		if _, err := f.pool.Exec(context.Background(), `DELETE FROM work_orders WHERE tenant_id=$1`, f.tenant.String()); err != nil {
			t.Errorf("delete work orders: %v", err)
		}
	})
	deps := &haltOrderDeps{now: f.at.Truncate(time.Second).Add(123456789 * time.Nanosecond)}
	const agentID, assetID = shared.ID("ag-halt"), shared.ID("as-halt")

	agents := memory.NewFleetAgentStore()
	agent, err := fleetagent.NewAgent(agentID, f.tenant, "endpoint", "linux", "test", "test", []string{workorder.CapabilityResponseHalt}, "hash", deps.now)
	if err != nil {
		t.Fatal(err)
	}
	if err := agents.CreateAgent(f.ctx, agent); err != nil {
		t.Fatal(err)
	}
	bindings := memory.NewTelemetryTransportStore()
	if err := bindings.BindTelemetryAsset(f.ctx, ports.TelemetryAssetBinding{TenantID: f.tenant, AgentID: agentID, AssetID: assetID, UpdatedAt: deps.now}); err != nil {
		t.Fatal(err)
	}
	workSigner, err := worksign.New([]byte("01234567890123456789012345678901"))
	if err != nil {
		t.Fatal(err)
	}
	repo := NewWorkOrderRepository(f.pool)
	work, err := fleetwork.NewService(repo, workSigner, deps, deps, deps)
	if err != nil {
		t.Fatal(err)
	}
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	commandSigner, err := responsekey.NewSigner(private, deps.now.Add(-time.Hour), deps.now.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	executor, err := responsefleet.New(work, agents, bindings, commandSigner, deps, responsefleet.Config{AgentStaleAfter: time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	killSwitch, err := offensivepolicy.NewKillSwitch(repo, deps, nil, deps.Now)
	if err != nil {
		t.Fatal(err)
	}
	killSwitch.SetResponseHalter(&fleetHalter{executor: executor})

	// The second round also reads the finished halt order of the first.
	for generation := int64(1); generation <= 2; generation++ {
		offensive, err := work.Issue(f.ctx, "operator", ports.FleetWorkIssueInput{
			TenantID: f.tenant, AssetID: assetID, AgentID: agentID, Capability: "scan.source", AuthorizationID: "eng-1",
			IdempotencyKey: fmt.Sprintf("offensive-%d", generation), NotAfter: deps.now.Add(time.Hour), TimeBucket: generation,
		})
		if err != nil {
			t.Fatalf("issue offensive order %d: %v", generation, err)
		}
		result, err := killSwitch.Halt(f.ctx, f.tenant, "operator", "stop")
		if err != nil {
			t.Fatalf("halt %d: %v", generation, err)
		}
		if len(result.Cancelled) != 1 || result.Cancelled[0] != offensive.ID {
			t.Fatalf("halt %d cancelled %v, want %s", generation, result.Cancelled, offensive.ID)
		}
		claimed, err := work.Claim(f.ctx, agentID.String(), f.tenant, agentID, 10)
		if err != nil || len(claimed) != 1 {
			t.Fatalf("claim after halt %d: %d orders, err=%v", generation, len(claimed), err)
		}
		order := claimed[0]
		if order.ResponseHalt == nil || order.ResponseHalt.Generation != generation {
			t.Fatalf("agent did not receive halt generation %d: %+v", generation, order)
		}
		if !order.NotAfter.Before(order.ResponseHalt.NotAfter) {
			t.Fatal("the clock did not produce an expiry between two microseconds")
		}
		if err := fleetagent.VerifyResponseHaltCommand(public, *order.ResponseHalt); err != nil {
			t.Fatalf("stored halt command: %v", err)
		}
		if !work.Verify(order) {
			t.Fatal("stored halt order no longer matches its signature")
		}
		for _, state := range []workorder.State{workorder.StateRunning, workorder.StateSucceeded} {
			if err := work.Transition(f.ctx, agentID.String(), f.tenant, order.ID, order.LeaseID, state, ""); err != nil {
				t.Fatalf("halt order %d to %s: %v", generation, state, err)
			}
		}
	}
}
