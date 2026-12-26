package httpapi

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/agent"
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
	evidenceuc "github.com/KKloudTarus/synapse-ce/internal/usecase/evidence"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/execution"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/safety"
)

const pendingEngagement = shared.ID("eng-pending")

type pendingIDs struct{ n int }

func (s *pendingIDs) NewID() shared.ID {
	s.n++
	return shared.ID(fmt.Sprintf("pending-%d", s.n))
}

// countingDASTSession stands in for the helper that contacts the target: every call is a request the
// target would have received.
type countingDASTSession struct{ calls int }

func (s *countingDASTSession) CrawlWithRate(context.Context, safety.AdmittedAction, string, string, dastsession.Config, dastcrawl.Input, dastcrawl.Limits, int, int) (dastcrawl.Result, error) {
	s.calls++
	return dastcrawl.Result{}, nil
}

// countingProbeRunner stands in for the safe HTTP probe tool.
type countingProbeRunner struct{ calls int }

func (r *countingProbeRunner) Run(context.Context, ports.ToolSpec) (ports.ToolResult, error) {
	r.calls++
	return ports.ToolResult{Stdout: []byte("HTTP/1.1 200 OK\r\n\r\nsynapse-canary"), ExitCode: 0}, nil
}

type noFindings struct{}

func (noFindings) Evaluate([]ports.DASTObservation, []string) ([]ports.DASTFinding, error) {
	return nil, nil
}
func (noFindings) VerifyProof(ports.DASTProof) error { return nil }

type unusedJudgments struct{}

func (unusedJudgments) Propose(context.Context, string, shared.ID, judgment.Capability, judgment.SubjectKind, shared.ID, judgment.Claim) (judgment.Judgment, error) {
	return judgment.Judgment{}, fmt.Errorf("%w: no judgment expected", shared.ErrValidation)
}

type unusedVerdicts struct{}

func (unusedVerdicts) Apply(context.Context, shared.ID, dastverifier.Result) (judgment.Judgment, error) {
	return judgment.Judgment{}, fmt.Errorf("%w: no verdict expected", shared.ErrValidation)
}

type pendingDASTHarness struct {
	rt        *Router
	session   *countingDASTSession
	runner    *countingProbeRunner
	evidence  *memory.EvidenceStore
	approvals *memory.ApprovalStore
}

// newPendingDASTHarness wires the real DAST workflow (engagement guard, approval service, gate and
// evidence vault) behind the router, with counting stand-ins only where a request would leave the
// server.
func newPendingDASTHarness(t *testing.T) pendingDASTHarness {
	t.Helper()
	now := time.Unix(1_700_100_000, 0).UTC()
	eng, err := engagement.New(pendingEngagement, "", "Acme", "Acme", now)
	if err != nil {
		t.Fatal(err)
	}
	eng.Status = engagement.StatusActive
	from, to := now.Add(-time.Hour), now.Add(time.Hour)
	if err := eng.SetAuthorizationWindow(&from, &to, "UTC", now); err != nil {
		t.Fatal(err)
	}
	eng.Scope = engagement.Scope{InScope: []engagement.Target{{Kind: engagement.TargetURL, Value: "https://app.example.test/"}}}
	repo := memory.NewEngagementRepository()
	if err := repo.Create(context.Background(), eng); err != nil {
		t.Fatal(err)
	}
	audit, clock, ids := &harnessAudit{}, fixedClock{t: now}, &pendingIDs{}
	guard, err := execution.NewGuard(repo, clock, audit)
	if err != nil {
		t.Fatal(err)
	}
	approvalStore := memory.NewApprovalStore()
	approvals, err := approval.NewService(approvalStore, audit, clock, agent.ModeAuto, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	evidenceStore := memory.NewEvidenceStore()
	vault, err := evidenceuc.NewService(evidenceStore, nil, audit, clock, ids)
	if err != nil {
		t.Fatal(err)
	}
	gate, err := safety.NewGate(guard, approvals, vault)
	if err != nil {
		t.Fatal(err)
	}
	runner := &countingProbeRunner{}
	probes, err := dastrunner.NewService(runner, vault, unusedVerdicts{}, "curl", time.Second, 4096)
	if err != nil {
		t.Fatal(err)
	}
	wf, err := dastworkflowuc.NewService(gate, approvals, approvalStore, probes, vault, clock, ids)
	if err != nil {
		t.Fatal(err)
	}
	session := &countingDASTSession{}
	if err := wf.SetScan(session, "synapse-dast-helper", vault, noFindings{}, noFindings{}, unusedJudgments{}, unusedVerdicts{}, dastworkflowuc.DefaultScanCeilings()); err != nil {
		t.Fatal(err)
	}
	rt := &Router{log: discardLog()}
	rt.SetDASTScan(wf)
	rt.SetDASTWorkflow(wf)
	return pendingDASTHarness{rt: rt, session: session, runner: runner, evidence: evidenceStore, approvals: approvalStore}
}

const pendingScanBody = `{"target":"https://app.example.test","session":{"scheme":"bearer","credentials":[{"name":"token","reference":"token"}],"login_request":{"method":"GET","path":"/"},"check_request":{"method":"GET","path":"/"},"success":{"status_code":200}}}`

const pendingProbeBody = `{"url":"https://app.example.test/search?q=synapse-canary","method":"GET","expected_status":200,"expected_body_contains":"synapse-canary","score_if_confirmed":85,"score_if_refuted":30,"version":2,"rationale":"safe canary"}`

func pendingRequest(path, body, actor string, values map[string]string) *http.Request {
	req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
	for key, value := range values {
		req.SetPathValue(key, value)
	}
	return req.WithContext(context.WithValue(req.Context(), principalKey, Principal{ID: actor, Role: "consultant"}))
}

func (h pendingDASTHarness) proposeScan(t *testing.T) string {
	t.Helper()
	rec := httptest.NewRecorder()
	h.rt.proposeDASTScan(rec, pendingRequest("/api/v1/engagements/eng-pending/dast/proposals", pendingScanBody, "alice", map[string]string{"id": pendingEngagement.String()}))
	if rec.Code != http.StatusAccepted {
		t.Fatalf("propose status=%d body=%s", rec.Code, rec.Body.String())
	}
	var out struct {
		Action struct {
			ID string `json:"id"`
		} `json:"action"`
		Decision struct {
			State string `json:"state"`
		} `json:"decision"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if out.Action.ID == "" || out.Decision.State != string(agent.ApprovalPending) {
		t.Fatalf("proposal = %s, want a pending action", rec.Body.String())
	}
	return out.Action.ID
}

func (h pendingDASTHarness) runScan(actionID string) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	h.rt.runDASTScan(rec, pendingRequest("/api/v1/engagements/eng-pending/dast/proposals/"+actionID+"/run", pendingScanBody, "alice", map[string]string{"id": pendingEngagement.String(), "aid": actionID}))
	return rec
}

func (h pendingDASTHarness) decide(t *testing.T, actionID string, approve bool) {
	t.Helper()
	rec := httptest.NewRecorder()
	body := fmt.Sprintf(`{"approve":%t,"reason":"reviewed"}`, approve)
	h.rt.decideRuntimeVerification(rec, pendingRequest("/api/v1/engagements/eng-pending/dast/approvals/"+actionID+"/decide", body, "bob", map[string]string{"id": pendingEngagement.String(), "aid": actionID}))
	if rec.Code != http.StatusOK {
		t.Fatalf("decide status=%d body=%s", rec.Code, rec.Body.String())
	}
}

func (h pendingDASTHarness) evidenceCount(t *testing.T) int {
	t.Helper()
	items, err := h.evidence.ListByEngagement(context.Background(), pendingEngagement)
	if err != nil {
		t.Fatal(err)
	}
	return len(items)
}

// assertPendingApprovalAnswer checks the reply for an undecided action: a 409 that names the missing
// approval and is not marked retryable, never the generic retryable 500.
func assertPendingApprovalAnswer(t *testing.T, rec *httptest.ResponseRecorder) {
	t.Helper()
	if rec.Code != http.StatusConflict {
		t.Fatalf("status=%d body=%s, want 409", rec.Code, rec.Body.String())
	}
	var body errorBody
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if body.Code != CodeConflict || body.Retryable || !strings.Contains(body.Error, "awaiting human approval") {
		t.Fatalf("body = %+v, want conflict, not retryable, naming the pending approval", body)
	}
	if rec.Header().Get("Retry-After") != "" {
		t.Fatalf("Retry-After = %q on a pending approval", rec.Header().Get("Retry-After"))
	}
}

// TestDASTScanRunOfAnUndecidedProposalReportsPendingApproval drives the real scan routes. Running a
// proposal nobody has decided must answer 409 with the reason, contact nothing and store nothing; an
// approved proposal still runs, and a denied one is still refused.
func TestDASTScanRunOfAnUndecidedProposalReportsPendingApproval(t *testing.T) {
	t.Run("undecided", func(t *testing.T) {
		h := newPendingDASTHarness(t)
		actionID := h.proposeScan(t)
		before := h.evidenceCount(t)
		for range 2 {
			assertPendingApprovalAnswer(t, h.runScan(actionID))
		}
		if h.session.calls != 0 {
			t.Fatalf("target contacted %d times for an undecided proposal", h.session.calls)
		}
		if after := h.evidenceCount(t); after != before {
			t.Fatalf("evidence grew from %d to %d for an undecided proposal", before, after)
		}
		_, decision, err := h.approvals.Get(context.Background(), shared.ID(actionID))
		if err != nil {
			t.Fatal(err)
		}
		if decision.State != agent.ApprovalPending {
			t.Fatalf("approval state = %s after a refused run, want still pending", decision.State)
		}
	})
	t.Run("approved control", func(t *testing.T) {
		h := newPendingDASTHarness(t)
		actionID := h.proposeScan(t)
		h.decide(t, actionID, true)
		rec := h.runScan(actionID)
		if rec.Code != http.StatusOK || h.session.calls != 1 {
			t.Fatalf("approved run status=%d session calls=%d body=%s", rec.Code, h.session.calls, rec.Body.String())
		}
	})
	t.Run("denied control", func(t *testing.T) {
		h := newPendingDASTHarness(t)
		actionID := h.proposeScan(t)
		h.decide(t, actionID, false)
		before := h.evidenceCount(t)
		rec := h.runScan(actionID)
		if rec.Code != http.StatusForbidden || h.session.calls != 0 {
			t.Fatalf("denied run status=%d session calls=%d body=%s", rec.Code, h.session.calls, rec.Body.String())
		}
		if after := h.evidenceCount(t); after != before {
			t.Fatalf("evidence grew from %d to %d for a denied proposal", before, after)
		}
	})
}

// TestRuntimeVerificationRunOfAnUndecidedProposalReportsPendingApproval checks the other route that
// runs an approved DAST action, the synchronous runtime verification run: an undecided proposal gets
// the same 409 and the probe tool never runs.
func TestRuntimeVerificationRunOfAnUndecidedProposalReportsPendingApproval(t *testing.T) {
	h := newPendingDASTHarness(t)
	values := map[string]string{"id": pendingEngagement.String(), "jid": "j-1"}
	rec := httptest.NewRecorder()
	h.rt.proposeRuntimeVerification(rec, pendingRequest("/api/v1/engagements/eng-pending/judgments/j-1/runtime-verification/proposals", pendingProbeBody, "alice", values))
	if rec.Code != http.StatusAccepted {
		t.Fatalf("propose status=%d body=%s", rec.Code, rec.Body.String())
	}
	var out struct {
		Action struct {
			ID string `json:"id"`
		} `json:"action"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil || out.Action.ID == "" {
		t.Fatalf("proposal = %s (%v)", rec.Body.String(), err)
	}
	before := h.evidenceCount(t)
	values["aid"] = out.Action.ID
	rec = httptest.NewRecorder()
	h.rt.runRuntimeVerification(rec, pendingRequest("/api/v1/engagements/eng-pending/judgments/j-1/runtime-verification/proposals/"+out.Action.ID+"/run", pendingProbeBody, "alice", values))
	assertPendingApprovalAnswer(t, rec)
	if h.runner.calls != 0 {
		t.Fatalf("probe tool ran %d times for an undecided proposal", h.runner.calls)
	}
	if after := h.evidenceCount(t); after != before {
		t.Fatalf("evidence grew from %d to %d for an undecided proposal", before, after)
	}
}

// TestWriteErrorMapsPendingApprovalOnEveryRoute pins the shared mapping: any handler that hands a
// pending approval to writeError, wrapped or bare, answers 409 instead of 500.
func TestWriteErrorMapsPendingApprovalOnEveryRoute(t *testing.T) {
	for _, err := range []error{safety.ErrPendingApproval, fmt.Errorf("admit: %w", safety.ErrPendingApproval)} {
		rec := httptest.NewRecorder()
		writeError(rec, discardLog(), err)
		assertPendingApprovalAnswer(t, rec)
	}
}
