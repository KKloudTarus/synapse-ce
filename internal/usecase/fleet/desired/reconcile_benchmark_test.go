package fleetdesired_test

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/fleetagent"
	desireddom "github.com/KKloudTarus/synapse-ce/internal/domain/fleetdesired"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	desireduc "github.com/KKloudTarus/synapse-ce/internal/usecase/fleet/desired"
)

func capacityFixture(t testing.TB, missingPercent int, distinct bool) *desireduc.Service {
	t.Helper()
	const size = 10_000
	now := time.Date(2026, 8, 19, 12, 0, 0, 0, time.UTC)
	desired := make([]*desireddom.State, 0, size)
	bindings := make([]desireduc.CurrentBinding, 0, size)
	agents := make([]*fleetagent.Agent, 0, size)
	common := []string{"cap-a", "cap-b", "cap-c", "cap-d"}
	for i := range size {
		assetID, agentID := fmt.Sprintf("asset-%05d", i), fmt.Sprintf("agent-%05d", i)
		caps := common
		if distinct {
			caps = []string{"cap-a", "cap-b", "cap-c", fmt.Sprintf("cap-d-%05d", i)}
		}
		desired = append(desired, desiredFixture(assetID, caps, now))
		bindings = append(bindings, bindingFixture(assetID, agentID))
		if i%100 < missingPercent {
			caps = nil
		}
		agents = append(agents, agentFixture(agentID, caps, now))
	}
	return reconcileService(t, desired, bindings, agents, now)
}

func BenchmarkFleetReconciliation(b *testing.B) {
	for _, distinct := range []bool{false, true} {
		name := "repeated"
		if distinct {
			name = "distinct"
		}
		b.Run("full/"+name, func(b *testing.B) {
			svc := capacityFixture(b, 0, distinct)
			benchmarkFleetRows(b, svc.Reconcile, 40_000)
		})
	}
	for _, percent := range []int{0, 10, 50, 100} {
		b.Run(fmt.Sprintf("gaps/%d", percent), func(b *testing.B) {
			svc := capacityFixture(b, percent, false)
			benchmarkFleetRows(b, svc.Gaps, percent*400)
		})
	}
}

func benchmarkFleetRows(b *testing.B, query func(context.Context, shared.ID) ([]desireduc.ReconciliationRow, error), want int) {
	b.Helper()
	b.ReportAllocs()
	var rows []desireduc.ReconciliationRow
	var err error
	for b.Loop() {
		rows, err = query(context.Background(), "tenant")
		if err != nil || len(rows) != want {
			b.Fatalf("got %d rows, want %d, error %v", len(rows), want, err)
		}
	}
	b.ReportMetric(float64(len(rows)), "rows/op")
	b.ReportMetric(float64(cap(rows)), "capacity/op")
}

func TestGapsMatchFullReconciliationByDensity(t *testing.T) {
	for _, percent := range []int{0, 10, 50, 100} {
		t.Run(fmt.Sprint(percent), func(t *testing.T) {
			svc := capacityFixture(t, percent, false)
			checkGapsMatchFull(t, svc, percent*400)
		})
	}
}

func TestGapsMatchFullReconciliationAcrossPoliciesAndAgents(t *testing.T) {
	now := time.Date(2026, 8, 19, 12, 0, 0, 0, time.UTC)
	capabilities := make([]string, desireddom.MaxCapabilities)
	for i := range capabilities {
		capabilities[i] = fmt.Sprintf("cap-%02d", i)
	}
	desired := []*desireddom.State{
		desiredFixture("revoked", []string{"network"}, now),
		desiredFixture("missing", []string{"process"}, now),
		desiredFixture("stale", []string{"process"}, now),
		desiredFixture("unbound", []string{"process"}, now),
		desiredFixture("multi", capabilities, now),
	}
	bindings := []desireduc.CurrentBinding{
		bindingFixture("multi", "z-healthy"), bindingFixture("multi", "a-healthy"),
		bindingFixture("stale", "old"), bindingFixture("revoked", "revoked"), bindingFixture("missing", "missing"),
	}
	revoked := agentFixture("revoked", []string{"network"}, now)
	revoked.State = fleetagent.StateRevoked
	agents := []*fleetagent.Agent{
		revoked, agentFixture("old", []string{"process"}, now.Add(-time.Hour)),
		agentFixture("z-healthy", capabilities[len(capabilities)-1:], now),
		agentFixture("a-healthy", capabilities[:1], now),
	}
	checkGapsMatchFull(t, reconcileService(t, desired, bindings, agents, now), len(capabilities)-2+4)
	for _, tc := range []struct {
		name   string
		mutate func()
	}{
		{"cross-tenant agent", func() { revoked.TenantID = "other" }},
		{"invalid capability", func() { desired[0].Capabilities[0] = "net\x00work" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Cleanup(func() { revoked.TenantID, desired[0].Capabilities[0] = "tenant", "network" })
			tc.mutate()
			svc := reconcileService(t, desired, bindings, agents, now)
			full, fullErr := svc.Reconcile(context.Background(), "tenant")
			gaps, gapErr := svc.Gaps(context.Background(), "tenant")
			if full != nil || gaps != nil || !errors.Is(fullErr, shared.ErrValidation) || !errors.Is(gapErr, shared.ErrValidation) || fullErr.Error() != gapErr.Error() {
				t.Fatalf("expected matching validation errors, got %v and %v", fullErr, gapErr)
			}
		})
	}
}

func checkGapsMatchFull(t *testing.T, svc *desireduc.Service, count int) {
	t.Helper()
	full, err := svc.Reconcile(context.Background(), "tenant")
	if err != nil {
		t.Fatal(err)
	}
	full = slices.DeleteFunc(full, func(row desireduc.ReconciliationRow) bool { return row.Covered })
	gaps, err := svc.Gaps(context.Background(), "tenant")
	if err != nil || gaps == nil || len(gaps) != count || !slices.Equal(gaps, full) {
		t.Fatalf("got %d gaps, want %d matching full reconciliation, error %v", len(gaps), count, err)
	}
}
