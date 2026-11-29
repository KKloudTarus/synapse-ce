package recon

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/recon"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

// drainingRunner models the worker's drain deadline passing while the tool runs: it cancels the
// delivery's context with ports.ErrDrainExpired and returns the cancellation, as a killed tool does.
type drainingRunner struct{ cancel context.CancelCauseFunc }

func (r drainingRunner) Run(ctx context.Context, _ ports.ToolSpec) (ports.ToolResult, error) {
	r.cancel(ports.ErrDrainExpired)
	return ports.ToolResult{}, ctx.Err()
}

// TestRunJobReleasesARunCutOffByTheDrain: a run the worker cancels at its drain deadline is audited
// as drain_expired, not lease_lost, writes no terminal state, and returns ErrRetryable so the worker
// releases the job for a live worker.
func TestRunJobReleasesARunCutOffByTheDrain(t *testing.T) {
	ctx, cancel := context.WithCancelCause(shared.WithTenant(context.Background(), shared.DefaultTenant))
	defer cancel(nil)
	h := newHarness(t, drainingRunner{cancel: cancel}, subfinderTool(), false)
	h.seedEngagement(t, true)
	run := recon.Run{ID: "run-1", EngagementID: "e1", Tool: "subfinder", Target: "example.com", Status: recon.StatusQueued, StartedAt: time.Date(2026, 6, 21, 12, 0, 0, 0, time.UTC)}
	if err := h.runs.Save(ctx, run); err != nil {
		t.Fatal(err)
	}
	tenant := shared.DefaultTenant.String()
	payload, err := json.Marshal(reconJob{Actor: "alice", TenantID: &tenant, RunID: "run-1", Tool: "subfinder", Target: "example.com"})
	if err != nil {
		t.Fatal(err)
	}
	if err := h.svc.RunJob(ctx, payload); !errors.Is(err, ports.ErrRetryable) {
		t.Fatalf("RunJob after the drain deadline = %v, want ErrRetryable so the job is released", err)
	}
	got, _ := h.runs.Get(context.WithoutCancel(ctx), "run-1")
	if got.Status.Terminal() {
		t.Fatalf("a run cut off by the drain must stay non-terminal for redelivery, got %q", got.Status)
	}
	reasons := map[string]bool{}
	for _, e := range h.audit.entries {
		reasons[e.Metadata["reason"]] = true
	}
	if !reasons["drain_expired"] || reasons["lease_lost"] {
		t.Fatalf("audit reasons %v, want drain_expired and no lease_lost", reasons)
	}
}
