package telemetryingest

import (
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/detection"
	"github.com/KKloudTarus/synapse-ce/internal/domain/fleetagent"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/persistence/memory"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/fleet/coveragewindow"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

func TestIngestSensorStateRepairsAcknowledgedSuccessor(t *testing.T) {
	h := newHarness(t)
	states, windows := memory.NewSensorStateStore(), memory.NewCoverageWindowStore()
	h.svc.SetSensorStateStore(states)
	service, err := coveragewindow.NewService(states, h.transport, h.transport, windows, h.clock)
	if err != nil {
		t.Fatal(err)
	}
	const interval = coveragewindow.DefaultInterval
	reconciler, err := coveragewindow.NewReconciler(service, interval, 4)
	if err != nil {
		t.Fatal(err)
	}
	h.svc.SetCoverageReconciler(reconciler)
	start := h.now.Truncate(interval).Add(-3 * interval)
	send := func(id shared.ID, at time.Time, state detection.ClassState) {
		t.Helper()
		report := h.signedSensorState()
		report.ReportID, report.ObservedAt = id, at
		report.States[0].State, report.States[0].Since = state, at
		if state == detection.StateFailed {
			report.States[0].Reason = "sensor offline"
		}
		report.Signature = fleetagent.SignSensorState(h.priv, report)
		if result, err := h.svc.IngestSensorState(h.ctx, report.AgentID, report); err != nil || result.ReportID != id {
			t.Fatalf("ingest %s = %+v, %v", id, result, err)
		}
	}
	send("healthy", start, detection.StateActive)
	send("recovery", start.Add(2*interval), detection.StateActive)
	send("independent", start.Add(3*interval), detection.StateActive)
	for range 2 {
		send("failure", start.Add(interval), detection.StateFailed)
		rows, err := windows.ListCoverageWindows(h.ctx, ports.CoverageWindowQuery{
			Since: start.Add(2 * interval), Until: start.Add(3 * interval),
		})
		if err != nil {
			t.Fatal(err)
		}
		if len(rows) != 2 || rows[0].Vector.Process != 0 || rows[1].Vector.Process != 100 || !rows[0].CreatedAt.After(rows[1].CreatedAt) {
			t.Fatalf("recovery window needs a failed revision ahead of the original healthy one, got %+v", rows)
		}
		all, err := windows.ListCoverageWindows(h.ctx, ports.CoverageWindowQuery{})
		if err != nil || len(all) != 5 || all[0].Vector.Process != 100 {
			t.Fatalf("unexpected revisions outside recovery window: %+v, %v", all, err)
		}
	}
}
