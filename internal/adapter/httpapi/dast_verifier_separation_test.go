package httpapi

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/domain/agent"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
)

func (h pendingDASTHarness) proposeProbe(t *testing.T, actor string) string {
	t.Helper()
	rec := httptest.NewRecorder()
	values := map[string]string{"id": pendingEngagement.String(), "jid": "j-1"}
	h.rt.proposeRuntimeVerification(rec, pendingRequest("/api/v1/engagements/eng-pending/judgments/j-1/runtime-verification/proposals", pendingProbeBody, actor, values))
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
	return out.Action.ID
}

func (h pendingDASTHarness) decideProbe(actionID, actor string) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	values := map[string]string{"id": pendingEngagement.String(), "aid": actionID}
	h.rt.decideRuntimeVerification(rec, pendingRequest("/api/v1/engagements/eng-pending/dast/approvals/"+actionID+"/decide", `{"approve":true,"reason":"reviewed"}`, actor, values))
	return rec
}

func (h pendingDASTHarness) runProbe(actionID string) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	values := map[string]string{"id": pendingEngagement.String(), "jid": "j-1", "aid": actionID}
	h.rt.runRuntimeVerification(rec, pendingRequest("/api/v1/engagements/eng-pending/judgments/j-1/runtime-verification/proposals/"+actionID+"/run", pendingProbeBody, "alice", values))
	return rec
}

// TestRuntimeVerificationProposerCannotApproveOwnProbe drives the decide and run routes over the real
// workflow: the proposer's approval is refused with 403 and records nothing, a retry is refused the
// same way, the run that follows sends no packet, and another person's approval clears the run.
func TestRuntimeVerificationProposerCannotApproveOwnProbe(t *testing.T) {
	h := newPendingDASTHarness(t)
	actionID := h.proposeProbe(t, "alice")

	for attempt := 0; attempt < 2; attempt++ {
		rec := h.decideProbe(actionID, "alice")
		if rec.Code != http.StatusForbidden {
			t.Fatalf("attempt %d: self-approval status=%d body=%s", attempt, rec.Code, rec.Body.String())
		}
	}
	if _, dec, err := h.approvals.Get(t.Context(), shared.ID(actionID)); err != nil || dec.State != agent.ApprovalPending {
		t.Fatalf("refused self-approval recorded a decision: %+v err=%v", dec, err)
	}
	before := h.evidenceCount(t)
	assertPendingApprovalAnswer(t, h.runProbe(actionID))
	if h.runner.calls != 0 {
		t.Fatalf("probe tool ran %d times after a refused self-approval", h.runner.calls)
	}
	if after := h.evidenceCount(t); after != before {
		t.Fatalf("evidence grew from %d to %d after a refused self-approval", before, after)
	}

	rec := h.decideProbe(actionID, "bob")
	if rec.Code != http.StatusOK {
		t.Fatalf("approval by another person status=%d body=%s", rec.Code, rec.Body.String())
	}
	var dec agent.ApprovalDecision
	if err := json.Unmarshal(rec.Body.Bytes(), &dec); err != nil || dec.State != agent.ApprovalApproved || dec.DecidedBy != "bob" {
		t.Fatalf("decision = %s (%v)", rec.Body.String(), err)
	}
	// The harness target does not resolve, so the run stops at the probe's own address check. The
	// point here is that the approval no longer blocks it: neither 403 nor 409 comes back.
	run := h.runProbe(actionID)
	if run.Code == http.StatusForbidden || run.Code == http.StatusConflict {
		t.Fatalf("run after a distinct approval status=%d body=%s", run.Code, run.Body.String())
	}
}
