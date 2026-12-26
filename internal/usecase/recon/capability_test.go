package recon

import (
	"context"
	"errors"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/engagement"
	"github.com/KKloudTarus/synapse-ce/internal/domain/recon"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/logstream"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/persistence/memory"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/execution"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

// countingRunner records how many processes the service tried to start.
type countingRunner struct{ calls atomic.Int32 }

func (c *countingRunner) Run(context.Context, ports.ToolSpec) (ports.ToolResult, error) {
	c.calls.Add(1)
	return ports.ToolResult{Stdout: []byte("x")}, nil
}

const (
	apiRemediation    = "run recon on synapse-worker with SYNAPSE_TOOL_EXECUTION_MODE=dispatch-only"
	workerRemediation = "set SYNAPSE_EGRESS_BROKER_SOCKET on synapse-worker"
)

// newWorkerService builds the service a separate worker process runs: it shares the API's
// stores (the database) but has its own runner, sandbox posture and override.
func newWorkerService(t *testing.T, h *harness, runner ports.ToolRunner, sandboxed bool) *Service {
	t.Helper()
	clock := fixedClock{t: time.Date(2026, 6, 21, 12, 0, 0, 0, time.UTC)}
	guard, err := execution.NewGuard(h.eng, clock, h.audit)
	if err != nil {
		t.Fatalf("worker guard: %v", err)
	}
	svc, err := NewService(guard, runner, h.runs, h.ev, h.eng, logstream.NewBroker(0), syncDispatcher{}, clock, &seqIDs{n: 50},
		map[string]ports.ReconTool{h.tool.name: h.tool}, time.Minute, 1<<20, false)
	if err != nil {
		t.Fatalf("worker service: %v", err)
	}
	svc.SetCapabilityRemediation(workerRemediation)
	if sandboxed {
		svc.SetSandboxEnforcement(func(engagement.Scope) ports.EgressPolicy { return ports.EgressPolicy{} })
	}
	return svc
}

// TestCapabilitySensitiveAdmissionFollowsTheExecutingProcess covers where the sandbox
// decision is made: the process that runs the tool decides, and a dispatch-only API that runs
// nothing leaves it to the worker. Scope is still checked before the run is queued.
func TestCapabilitySensitiveAdmissionFollowsTheExecutingProcess(t *testing.T) {
	cases := []struct {
		name            string
		queued          bool // the API defers runs to the durable queue (dispatch-only)
		apiSandbox      bool
		apiOverride     bool
		target          string
		workerSandbox   bool
		wantSubmitErr   bool
		wantSubmitText  string
		wantStatus      recon.Status
		wantRunErrText  string
		wantWorkerCalls int32
	}{
		{name: "dispatch-only API queues and a sandboxed worker runs it",
			queued: true, target: "example.com", workerSandbox: true,
			wantStatus: recon.StatusSucceeded, wantWorkerCalls: 1},
		{name: "dispatch-only API queues and a worker without a sandbox refuses it",
			queued: true, target: "example.com", workerSandbox: false,
			wantStatus: recon.StatusFailed, wantRunErrText: workerRemediation},
		{name: "dispatch-only API still refuses an out-of-scope target",
			queued: true, target: "not-mine.test",
			wantSubmitErr: true, wantSubmitText: "not in the engagement scope"},
		{name: "API that runs tools without a sandbox refuses and names the setting",
			target:        "example.com",
			wantSubmitErr: true, wantSubmitText: apiRemediation},
		{name: "API that runs tools with a sandbox accepts",
			apiSandbox: true, target: "example.com",
			wantStatus: recon.StatusSucceeded},
		{name: "API that runs tools with the development override accepts",
			apiOverride: true, target: "example.com",
			wantStatus: recon.StatusSucceeded},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t, fakeRunner{res: ports.ToolResult{Stdout: []byte("x")}}, naabuTool(), tc.apiOverride)
			h.seedEngagement(t, true)
			h.svc.SetCapabilityRemediation(apiRemediation + " (or SYNAPSE_RECON_VIA_WORKER=true)")
			if tc.apiSandbox {
				h.svc.SetSandboxEnforcement(func(engagement.Scope) ports.EgressPolicy { return ports.EgressPolicy{} })
			}
			var q *memory.JobQueue
			if tc.queued {
				q = memory.NewJobQueue(&seqIDs{}, nil)
				h.svc.SetQueue(q)
			}
			ctx := shared.WithTenant(context.Background(), shared.DefaultTenant)

			run, err := h.svc.Start(ctx, "alice", "e1", "naabu", tc.target)
			if tc.wantSubmitErr {
				if !errors.Is(err, shared.ErrForbidden) {
					t.Fatalf("Start error = %v, want ErrForbidden", err)
				}
				if !strings.Contains(err.Error(), tc.wantSubmitText) {
					t.Fatalf("Start error %q does not contain %q", err, tc.wantSubmitText)
				}
				if !h.audit.has("recon.naabu.denied") {
					t.Error("a submit-time refusal must be audited")
				}
				if q != nil {
					if job, _ := q.Claim(ctx, time.Minute); job != nil {
						t.Fatalf("a refused run must not be queued, got %+v", job)
					}
				}
				return
			}
			if err != nil {
				t.Fatalf("Start: %v", err)
			}

			if tc.queued {
				if got, _ := h.runs.Get(ctx, run.ID); got.Status != recon.StatusQueued {
					t.Fatalf("a dispatch-only API must only queue the run, got %s", got.Status)
				}
				job, err := q.Claim(ctx, time.Minute)
				if err != nil || job == nil || job.Kind != JobKind {
					t.Fatalf("expected a recon job, got %+v err=%v", job, err)
				}
				runner := &countingRunner{}
				worker := newWorkerService(t, h, runner, tc.workerSandbox)
				if err := worker.RunJob(shared.WithTenant(ctx, job.TenantID), job.Payload); err != nil {
					t.Fatalf("RunJob: %v", err)
				}
				if got := runner.calls.Load(); got != tc.wantWorkerCalls {
					t.Errorf("worker started %d process(es), want %d", got, tc.wantWorkerCalls)
				}
			}

			got, err := h.runs.Get(ctx, run.ID)
			if err != nil {
				t.Fatalf("get run: %v", err)
			}
			if got.Status != tc.wantStatus {
				t.Fatalf("status = %s (error %q), want %s", got.Status, got.Error, tc.wantStatus)
			}
			if tc.wantRunErrText != "" {
				if got.Stage != "authorize" || !strings.Contains(got.Error, tc.wantRunErrText) {
					t.Errorf("stage %q error %q, want an authorize refusal naming %q", got.Stage, got.Error, tc.wantRunErrText)
				}
				if !h.audit.has("recon.naabu.denied") {
					t.Error("the worker's refusal must be audited")
				}
			}
		})
	}
}

func TestCapabilityRefusalWithoutRemediationStillExplains(t *testing.T) {
	h := newHarness(t, fakeRunner{}, naabuTool(), false)
	h.seedEngagement(t, true)
	h.svc.SetCapabilityRemediation("   ")
	_, err := h.svc.Start(context.Background(), "alice", "e1", "naabu", "example.com")
	if !errors.Is(err, shared.ErrForbidden) {
		t.Fatalf("Start error = %v, want ErrForbidden", err)
	}
	if !strings.Contains(err.Error(), "scoped egress") {
		t.Errorf("refusal %q should say what the process lacks", err)
	}
}
