package httpapi

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	engdom "github.com/KKloudTarus/synapse-ce/internal/domain/engagement"
	"github.com/KKloudTarus/synapse-ce/internal/domain/recon"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/blob"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/logstream"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/persistence/memory"
	evidenceuc "github.com/KKloudTarus/synapse-ce/internal/usecase/evidence"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/execution"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
	reconuc "github.com/KKloudTarus/synapse-ce/internal/usecase/recon"
)

// fakeNaabuTool is a capability-sensitive tool: it needs raw sockets.
type fakeNaabuTool struct{ fakeReconTool }

func (fakeNaabuTool) Name() string              { return "naabu" }
func (fakeNaabuTool) Binary() string            { return "naabu" }
func (fakeNaabuTool) Action() string            { return "recon.naabu" }
func (fakeNaabuTool) CapabilitySensitive() bool { return true }
func (fakeNaabuTool) BuildArgs(t engdom.Target) (ports.ToolSpec, error) {
	return ports.ToolSpec{Name: "naabu", Args: []string{"-host", t.Value}}, nil
}

const apiCapabilityRemediation = "run recon on synapse-worker with SYNAPSE_TOOL_EXECUTION_MODE=dispatch-only"

// newNaabuRouter builds an API router with no sandbox. queue set models a dispatch-only API.
func newNaabuRouter(t *testing.T, queue ports.JobQueue) *Router {
	t.Helper()
	clock := fixedClock{t: time.Date(2026, 6, 21, 12, 0, 0, 0, time.UTC)}
	audit := &fakeAudit{}
	engRepo := memory.NewEngagementRepository()
	if err := engRepo.Create(context.Background(), &engdom.Engagement{
		ID: "e1", Name: "lab", Status: engdom.StatusActive,
		Scope:            engdom.Scope{InScope: []engdom.Target{{Kind: engdom.TargetDomain, Value: "example.com"}}},
		LiveReconEnabled: true,
	}); err != nil {
		t.Fatalf("seed engagement: %v", err)
	}
	guard, err := execution.NewGuard(engRepo, clock, audit)
	if err != nil {
		t.Fatalf("guard: %v", err)
	}
	ids := &reconSeqIDs{}
	ev, err := evidenceuc.NewService(memory.NewEvidenceStore(), blob.NewMemory(), audit, clock, ids)
	if err != nil {
		t.Fatalf("evidence: %v", err)
	}
	broker := logstream.NewBroker(0)
	svc, err := reconuc.NewService(guard, fakeReconRunner{}, memory.NewReconRunRepository(), ev, engRepo, broker, syncDispatcher{}, clock, ids,
		map[string]ports.ReconTool{"naabu": fakeNaabuTool{}}, time.Minute, 1<<20, false)
	if err != nil {
		t.Fatalf("recon service: %v", err)
	}
	svc.SetCapabilityRemediation(apiCapabilityRemediation)
	if queue != nil {
		svc.SetQueue(queue)
	}
	return &Router{log: discardLog(), recon: svc, logs: broker}
}

func TestStartNaabuRunFollowsTheExecutionMode(t *testing.T) {
	cases := []struct {
		name       string
		queued     bool
		target     string
		wantStatus int
		wantBody   string
		wantJob    bool
	}{
		{name: "dispatch-only API queues an in-scope run", queued: true, target: "example.com",
			wantStatus: http.StatusAccepted, wantJob: true},
		{name: "dispatch-only API refuses an out-of-scope target", queued: true, target: "not-mine.test",
			wantStatus: http.StatusForbidden, wantBody: "not in the engagement scope"},
		{name: "API that runs tools without a sandbox refuses and names the setting", target: "example.com",
			wantStatus: http.StatusForbidden, wantBody: apiCapabilityRemediation},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var q *memory.JobQueue
			var queue ports.JobQueue
			if tc.queued {
				q = memory.NewJobQueue(&reconSeqIDs{}, nil)
				queue = q
			}
			rt := newNaabuRouter(t, queue)
			rec := httptest.NewRecorder()
			rt.startReconRun(rec, startReq(`{"tool":"naabu","target":"`+tc.target+`"}`))
			if rec.Code != tc.wantStatus {
				t.Fatalf("status = %d, want %d: %s", rec.Code, tc.wantStatus, rec.Body.String())
			}
			if tc.wantBody != "" && !strings.Contains(rec.Body.String(), tc.wantBody) {
				t.Errorf("body %q does not contain %q", rec.Body.String(), tc.wantBody)
			}
			if tc.wantStatus == http.StatusAccepted {
				var run recon.Run
				if err := json.Unmarshal(rec.Body.Bytes(), &run); err != nil {
					t.Fatalf("decode: %v", err)
				}
				if run.Status != recon.StatusQueued {
					t.Errorf("run status = %s, want queued", run.Status)
				}
			}
			if q != nil {
				job, err := q.Claim(shared.WithTenant(context.Background(), shared.DefaultTenant), time.Minute)
				if err != nil {
					t.Fatalf("claim: %v", err)
				}
				if (job != nil) != tc.wantJob {
					t.Errorf("queued job = %+v, want job: %v", job, tc.wantJob)
				}
			}
		})
	}
}
