package recon

import (
	"context"
	"errors"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/domain/engagement"
	"github.com/KKloudTarus/synapse-ce/internal/domain/recon"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

// TestRunRecordsObservedCountSeparatelyFromInScope pins the stored outcome a reader needs to tell
// "the tool reported nothing" from "everything it reported was out of scope", and keeps a failed
// run free of any invented count.
func TestRunRecordsObservedCountSeparatelyFromInScope(t *testing.T) {
	outOfScope := []recon.Result{
		{Kind: recon.ResultSubdomain, Value: "a.attacker.test"},
		{Kind: recon.ResultSubdomain, Value: "b.attacker.test"},
	}
	cases := []struct {
		name         string
		results      []recon.Result
		runErr       error
		wantStatus   recon.Status
		wantInScope  int
		wantObserved *int
	}{
		{"tool reported nothing", nil, nil, recon.StatusSucceeded, 0, ptr(0)},
		{"every result out of scope", outOfScope, nil, recon.StatusSucceeded, 0, ptr(2)},
		{"mixed results", subfinderTool().results, nil, recon.StatusSucceeded, 2, ptr(3)},
		{"tool failed", subfinderTool().results, errors.New("binary not found"), recon.StatusFailed, 0, nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tool := fakeTool{name: "subfinder", accepts: engagement.TargetDomain, results: tc.results}
			h := newHarness(t, fakeRunner{res: ports.ToolResult{Stdout: []byte("raw")}, err: tc.runErr}, tool, false)
			h.seedEngagement(t, true)
			ctx := shared.WithTenant(context.Background(), shared.DefaultTenant)
			run, err := h.svc.Start(ctx, "alice", "e1", "subfinder", "example.com")
			if err != nil {
				t.Fatalf("start: %v", err)
			}
			got, err := h.runs.Get(context.Background(), run.ID)
			if err != nil {
				t.Fatal(err)
			}
			if got.Status != tc.wantStatus || got.ResultCount != tc.wantInScope {
				t.Fatalf("status=%s inScope=%d, want %s/%d", got.Status, got.ResultCount, tc.wantStatus, tc.wantInScope)
			}
			switch {
			case tc.wantObserved == nil && got.ObservedCount != nil:
				t.Fatalf("observed=%d, want unrecorded", *got.ObservedCount)
			case tc.wantObserved != nil && (got.ObservedCount == nil || *got.ObservedCount != *tc.wantObserved):
				t.Fatalf("observed=%v, want %d", got.ObservedCount, *tc.wantObserved)
			}
			if !got.ValidOutcomeCounts() {
				t.Fatalf("stored counts are inconsistent: %+v", got)
			}
		})
	}
}

func ptr(v int) *int { return &v }
