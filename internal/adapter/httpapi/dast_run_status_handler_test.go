package httpapi

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/dastrun"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/dastrunner"
)

type outcomeDASTRuns struct {
	run     dastrun.Run
	outcome dastrun.Outcome
	tenant  shared.ID
}

func (o *outcomeDASTRuns) Submit(context.Context, shared.ID, shared.ID, string, dastrunner.Probe) (dastrun.Run, error) {
	return dastrun.Run{}, fmt.Errorf("%w: not used", shared.ErrForbidden)
}
func (o *outcomeDASTRuns) GetRun(_ context.Context, tenantID, _ shared.ID) (dastrun.Run, error) {
	o.tenant = tenantID
	return o.run, nil
}
func (o *outcomeDASTRuns) GetRunStatus(_ context.Context, tenantID, _ shared.ID) (dastrun.Run, dastrun.Outcome, error) {
	o.tenant = tenantID
	return o.run, o.outcome, nil
}

// The status route returns the run record unchanged plus the outcome its custody supports, read for the
// caller's tenant; a run from another engagement is not found.
func TestGetDASTRunReturnsCustodyOutcome(t *testing.T) {
	finished := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	runs := &outcomeDASTRuns{
		run:     dastrun.Run{ID: "r1", TenantID: "tenantA", EngagementID: "engA", ActionID: "act-1", Actor: "alice", Status: dastrun.RunFailed, ErrorCode: "interrupted", StartedAt: finished, FinishedAt: &finished},
		outcome: dastrun.Outcome{State: dastrun.OutcomeUnresolved, Reason: dastrun.ReasonConsumedNoResult, ReceiptID: "r1-approval-consumed"},
	}
	rt := &Router{log: discardLog()}
	rt.SetDASTRunner(runs)
	for _, tc := range []struct {
		name       string
		engagement string
		status     int
	}{
		{"own engagement", "engA", http.StatusOK},
		{"other engagement", "engB", http.StatusNotFound},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "/api/v1/engagements/"+tc.engagement+"/dast/runs/r1", nil)
			req.SetPathValue("id", tc.engagement)
			req.SetPathValue("rid", "r1")
			req = req.WithContext(context.WithValue(req.Context(), principalKey, Principal{ID: "carol", Role: "readonly", TenantID: "tenantA"}))
			rec := httptest.NewRecorder()
			rt.getDASTRun(rec, req)
			if rec.Code != tc.status {
				t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
			}
			if runs.tenant != "tenantA" {
				t.Fatalf("read for tenant %q", runs.tenant)
			}
			if tc.status != http.StatusOK {
				return
			}
			var body map[string]any
			if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
				t.Fatal(err)
			}
			if body["status"] != "failed" || body["error_code"] != "interrupted" || body["id"] != "r1" {
				t.Fatalf("run record fields changed: %v", body)
			}
			outcome, _ := body["outcome"].(map[string]any)
			if outcome["state"] != "unresolved" || outcome["reason"] != "consumed_without_result" || outcome["receipt_id"] != "r1-approval-consumed" {
				t.Fatalf("outcome = %v", body["outcome"])
			}
			if _, ok := outcome["result_evidence_id"]; ok {
				t.Fatalf("absent verdict serialized: %v", outcome)
			}
		})
	}
}
