package fleetdesired_test

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/fleetagent"
	desireddom "github.com/KKloudTarus/synapse-ce/internal/domain/fleetdesired"
	desireduc "github.com/KKloudTarus/synapse-ce/internal/usecase/fleet/desired"
)

// reconcileBenchFleet builds one binding per asset with four desired capabilities each. missingEvery
// makes every n-th agent advertise none of them (0 means every agent covers all four). distinct gives
// each asset its own capability set instead of one shared policy.
func reconcileBenchFleet(b *testing.B, agents, missingEvery int, distinct bool) *desireduc.Service {
	b.Helper()
	now := time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)
	desired := make([]*desireddom.State, 0, agents)
	bindings := make([]desireduc.CurrentBinding, 0, agents)
	observed := make([]*fleetagent.Agent, 0, agents)
	for i := range agents {
		assetID := fmt.Sprintf("asset-%06d", i)
		agentID := fmt.Sprintf("agent-%06d", i)
		caps := []string{"file", "network", "privilege", "process"}
		if distinct {
			caps = []string{fmt.Sprintf("custom-%06d", i), "file", "network", "process"}
		}
		desired = append(desired, desiredFixture(assetID, caps, now))
		bindings = append(bindings, bindingFixture(assetID, agentID))
		advertised := append([]string(nil), caps...)
		if missingEvery > 0 && i%missingEvery == 0 {
			advertised = []string{"unrelated"}
		}
		observed = append(observed, agentFixture(agentID, advertised, now))
	}
	return reconcileService(b, desired, bindings, observed, now)
}

func BenchmarkReconcile(b *testing.B) {
	for _, tc := range []struct {
		name     string
		distinct bool
	}{{"repeated_policy", false}, {"distinct_policies", true}} {
		b.Run(tc.name, func(b *testing.B) {
			svc := reconcileBenchFleet(b, 10_000, 0, tc.distinct)
			ctx := context.Background()
			b.ReportAllocs()
			b.ResetTimer()
			for b.Loop() {
				rows, err := svc.Reconcile(ctx, "tenant")
				if err != nil || len(rows) != 40_000 {
					b.Fatalf("rows=%d err=%v", len(rows), err)
				}
			}
		})
	}
}

func BenchmarkGaps(b *testing.B) {
	for _, tc := range []struct {
		name         string
		missingEvery int
		want         int
	}{
		{"missing_0pct", 0, 0},
		{"missing_10pct", 10, 4_000},
		{"missing_50pct", 2, 20_000},
		{"missing_100pct", 1, 40_000},
	} {
		b.Run(tc.name, func(b *testing.B) {
			svc := reconcileBenchFleet(b, 10_000, tc.missingEvery, false)
			ctx := context.Background()
			b.ReportAllocs()
			b.ResetTimer()
			for b.Loop() {
				rows, err := svc.Gaps(ctx, "tenant")
				if err != nil || len(rows) != tc.want {
					b.Fatalf("rows=%d want %d err=%v", len(rows), tc.want, err)
				}
			}
		})
	}
}
