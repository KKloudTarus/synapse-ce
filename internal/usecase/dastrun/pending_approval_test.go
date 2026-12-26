package dastrun

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	ddast "github.com/KKloudTarus/synapse-ce/internal/domain/dastrun"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/dastrunner"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/safety"
)

// TestRunJobNamesTheRefusal: a run that a gate or the egress broker refuses records which one it was.
// Submit does not re-check the approval, so a durable run for an
// undecided action reaches the worker, where the gate refuses it. The run must record that cause, not
// a generic failure, so the status route tells the operator to decide the approval and submit again.
func TestRunJobNamesTheRefusal(t *testing.T) {
	for _, tc := range []struct {
		name string
		err  error
		want string
	}{
		{"bare sentinel", safety.ErrPendingApproval, "approval_pending"},
		{"wrapped sentinel", fmt.Errorf("admit: %w", safety.ErrPendingApproval), "approval_pending"},
		{"denied approval control", fmt.Errorf("%w: action act-1 denied", shared.ErrForbidden), "forbidden"},
		{"broker refusal", fmt.Errorf("safe HTTP probe failed: %w", fmt.Errorf("egress netns setup: %w", ports.ErrEgressRefused)), "egress_refused"},
		{"other probe failure", errors.New("safe HTTP probe failed: connection reset"), "run_failed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			prober := &fakeProber{err: tc.err}
			svc, runs, queue := newHarness(t, prober)
			run, err := svc.Submit(tenantCtx(), "eng-1", "act-1", "alice", dastrunner.Probe{URL: "https://app.example.test"})
			if err != nil {
				t.Fatal(err)
			}
			job, err := queue.Claim(context.Background(), time.Minute, JobKind)
			if err != nil {
				t.Fatal(err)
			}
			if err := svc.RunJob(tenantCtx(), job.Payload); err != nil {
				t.Fatalf("RunJob: %v", err)
			}
			got, err := runs.GetDASTRun(tenantCtx(), "t1", run.ID)
			if err != nil {
				t.Fatal(err)
			}
			if got.Status != ddast.RunFailed || got.ErrorCode != tc.want {
				t.Fatalf("run = %s/%s, want failed/%s", got.Status, got.ErrorCode, tc.want)
			}
		})
	}
}
