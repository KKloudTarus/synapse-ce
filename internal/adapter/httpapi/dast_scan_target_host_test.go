package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/agent"
	"github.com/KKloudTarus/synapse-ce/internal/domain/dastprobe"
	"github.com/KKloudTarus/synapse-ce/internal/domain/dastsession"
	"github.com/KKloudTarus/synapse-ce/internal/domain/engagement"
	"github.com/KKloudTarus/synapse-ce/internal/domain/judgment"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/persistence/memory"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/approval"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/dastcrawl"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/dastrunner"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/dastverifier"
	dastworkflowuc "github.com/KKloudTarus/synapse-ce/internal/usecase/dastworkflow"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/evidence"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/execution"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/safety"
)

type hostTestSession struct{ calls int }

func (s *hostTestSession) CrawlWithRate(context.Context, safety.AdmittedAction, string, string, dastsession.Config, dastcrawl.Input, dastcrawl.Limits, int, int) (dastcrawl.Result, error) {
	s.calls++
	return dastcrawl.Result{}, nil
}

type hostTestEvaluator struct{}

func (hostTestEvaluator) Evaluate([]ports.DASTObservation, []string) ([]ports.DASTFinding, error) {
	return nil, nil
}
func (hostTestEvaluator) VerifyProof(ports.DASTProof) error { return nil }

type hostTestJudgments struct{}

func (hostTestJudgments) Propose(context.Context, string, shared.ID, judgment.Capability, judgment.SubjectKind, shared.ID, judgment.Claim) (judgment.Judgment, error) {
	return judgment.Judgment{}, errors.New("not used")
}

type hostTestApplier struct{}

func (hostTestApplier) Apply(context.Context, shared.ID, dastverifier.Result) (judgment.Judgment, error) {
	return judgment.Judgment{}, errors.New("not used")
}

type hostTestRunner struct{}

func (hostTestRunner) Run(context.Context, ports.ToolSpec) (ports.ToolResult, error) {
	return ports.ToolResult{}, errors.New("not used")
}

// realScanWorkflow wires the production DAST scan use case (execution guard, safety gate, approval
// store, evidence) behind the handler. Only the helper session and the judgment sinks are fakes;
// none of them runs during a proposal.
func realScanWorkflow(t *testing.T) (*dastworkflowuc.Service, *memory.ApprovalStore, *hostTestSession) {
	t.Helper()
	now := time.Unix(1_700_100_000, 0).UTC()
	clock := fixedClock{now}
	eng, err := engagement.New("eng-1", "", "Acme", "Acme", now)
	if err != nil {
		t.Fatal(err)
	}
	eng.Status = engagement.StatusActive
	from, to := now.Add(-time.Hour), now.Add(time.Hour)
	if err := eng.SetAuthorizationWindow(&from, &to, "UTC", now); err != nil {
		t.Fatal(err)
	}
	eng.Scope = engagement.Scope{InScope: []engagement.Target{
		{Kind: engagement.TargetURL, Value: "http://203.0.113.50:8000/"},
		{Kind: engagement.TargetURL, Value: "http://[2001:db8::50]:8000/"},
		{Kind: engagement.TargetURL, Value: "http://app.example.test:8000/"},
	}}
	repo := memory.NewEngagementRepository()
	if err := repo.Create(context.Background(), eng); err != nil {
		t.Fatal(err)
	}
	audit := &fakeAudit{}
	ids := &seqIDs{}
	guard, err := execution.NewGuard(repo, clock, audit)
	if err != nil {
		t.Fatal(err)
	}
	store := memory.NewApprovalStore()
	approvals, err := approval.NewService(store, audit, clock, agent.ModeAuto, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	ev, err := evidence.NewService(memory.NewEvidenceStore(), nil, audit, clock, ids)
	if err != nil {
		t.Fatal(err)
	}
	gate, err := safety.NewGate(guard, approvals, ev)
	if err != nil {
		t.Fatal(err)
	}
	runner, err := dastrunner.NewService(hostTestRunner{}, ev, hostTestApplier{}, "curl", time.Second, 4096)
	if err != nil {
		t.Fatal(err)
	}
	wf, err := dastworkflowuc.NewService(gate, approvals, store, runner, ev, clock, ids)
	if err != nil {
		t.Fatal(err)
	}
	session := &hostTestSession{}
	if err := wf.SetScan(session, "synapse-dast-helper", ev, hostTestEvaluator{}, hostTestEvaluator{}, hostTestJudgments{}, hostTestApplier{}, dastworkflowuc.DefaultScanCeilings()); err != nil {
		t.Fatal(err)
	}
	return wf, store, session
}

func proposeScanBody(target string) string {
	return `{"target":"` + target + `","session":{"scheme":"bearer","credentials":[{"name":"token","reference":"login-token"}],"login_request":{"method":"GET","path":"/"},"success":{"status_code":200},"check_request":{"method":"GET","path":"/"}},"crawler":{}}`
}

// The issue's reproduction through the HTTP handler: an in-scope address target is answered with
// 400 and the host name message, for IPv4 and IPv6 alike, and nothing is queued for approval. A
// host name target on the same engagement is still accepted with 202.
func TestProposeDASTScanRefusesAddressTargetsOverHTTP(t *testing.T) {
	for _, tc := range []struct {
		name   string
		target string
		want   int
	}{
		{"IPv4 in scope", "http://203.0.113.50:8000/", http.StatusBadRequest},
		{"IPv6 in scope", "http://[2001:db8::50]:8000/", http.StatusBadRequest},
		{"host name in scope", "http://app.example.test:8000/", http.StatusAccepted},
	} {
		t.Run(tc.name, func(t *testing.T) {
			wf, store, session := realScanWorkflow(t)
			rt := &Router{log: discardLog()}
			rt.SetDASTScan(wf)
			req := httptest.NewRequest(http.MethodPost, "/api/v1/engagements/eng-1/dast/proposals", strings.NewReader(proposeScanBody(tc.target)))
			req.SetPathValue("id", "eng-1")
			req = req.WithContext(context.WithValue(req.Context(), principalKey, Principal{ID: "alice"}))
			rec := httptest.NewRecorder()
			rt.proposeDASTScan(rec, req)
			if rec.Code != tc.want {
				t.Fatalf("status=%d body=%s, want %d", rec.Code, rec.Body.String(), tc.want)
			}
			pending, err := store.Pending(context.Background(), "eng-1")
			if err != nil {
				t.Fatal(err)
			}
			if tc.want == http.StatusBadRequest {
				var body errorBody
				if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil || !strings.Contains(body.Error, dastprobe.HostNameRequiredMessage) {
					t.Fatalf("body=%s err=%v, want the host name message", rec.Body.String(), err)
				}
				if len(pending) != 0 {
					t.Fatalf("pending approvals=%d, want none", len(pending))
				}
			} else if len(pending) != 1 {
				t.Fatalf("pending approvals=%d, want the host name proposal", len(pending))
			}
			if session.calls != 0 {
				t.Fatalf("helper session calls=%d during a proposal", session.calls)
			}
		})
	}
}
