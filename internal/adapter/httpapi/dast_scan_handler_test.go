package httpapi

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/agent"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	dastworkflowuc "github.com/KKloudTarus/synapse-ce/internal/usecase/dastworkflow"
)

type recordingDASTScan struct{ proposed dastworkflowuc.ScanConfig }

func (s *recordingDASTScan) ProposeScan(_ context.Context, _ string, _ shared.ID, c dastworkflowuc.ScanConfig) (dastworkflowuc.Proposal, error) {
	s.proposed = c
	return dastworkflowuc.Proposal{}, nil
}
func (s *recordingDASTScan) Decide(context.Context, string, shared.ID, shared.ID, bool, string) (agent.ApprovalDecision, error) {
	return agent.ApprovalDecision{}, nil
}
func (s *recordingDASTScan) RunScan(context.Context, string, shared.ID, shared.ID, dastworkflowuc.ScanConfig) (dastworkflowuc.ScanResult, error) {
	return dastworkflowuc.ScanResult{}, nil
}

func TestDASTScanHandlerRejectsSecretsAndUnknownFields(t *testing.T) {
	for _, body := range []string{
		`{"target":"https://app.test","unknown":true}`,
		`{"target":"https://app.test","session":{"credentials":[{"name":"token","reference":"{{secret:token}}"}]}}`,
	} {
		rt := &Router{log: discardLog()}
		req := httptest.NewRequest(http.MethodPost, "/api/v1/engagements/e/dast/proposals", strings.NewReader(body))
		req.SetPathValue("id", "e")
		rec := httptest.NewRecorder()
		rt.proposeDASTScan(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
		}
	}
}

func TestDASTScanHandlerMapsActiveChecks(t *testing.T) {
	scan := &recordingDASTScan{}
	rt := &Router{log: discardLog()}
	rt.SetDASTScan(scan)
	body := `{"target":"https://app.test","crawler":{},"active":{"check_ids":["xss-reflected","sqli-error"],"max_requests":50,"max_requests_per_parameter":8,"max_response_bytes":4096,"request_timeout":"5s","wall_clock":"2m","submit_post_forms":true}}`
	req := httptest.NewRequest(http.MethodPost, "/api/v1/engagements/e/dast/proposals", strings.NewReader(body))
	req.SetPathValue("id", "e")
	req = req.WithContext(context.WithValue(req.Context(), principalKey, Principal{ID: "alice"}))
	rec := httptest.NewRecorder()
	rt.proposeDASTScan(rec, req)
	active := scan.proposed.Active
	if rec.Code != http.StatusAccepted || active == nil || len(active.CheckIDs) != 2 || active.MaxRequests != 50 || active.MaxRequestsPerParameter != 8 ||
		active.MaxResponseBytes != 4096 || active.RequestTimeout != 5*time.Second || active.WallClock != 2*time.Minute || !active.SubmitPostForms {
		t.Fatalf("status=%d active=%+v", rec.Code, active)
	}
	for _, bad := range []string{
		`{"target":"https://app.test","active":{"check_ids":["xss-reflected"],"request_timeout":"soon"}}`,
		`{"target":"https://app.test","active":{"check_ids":["xss-reflected"],"payloads":["<script>"]}}`,
	} {
		req := httptest.NewRequest(http.MethodPost, "/api/v1/engagements/e/dast/proposals", strings.NewReader(bad))
		req.SetPathValue("id", "e")
		rec := httptest.NewRecorder()
		rt.proposeDASTScan(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("body %s status=%d", bad, rec.Code)
		}
	}
}

func TestDASTScanHandlerMapsVaultReferences(t *testing.T) {
	scan := &recordingDASTScan{}
	rt := &Router{log: discardLog()}
	rt.SetDASTScan(scan)
	body := `{"target":"https://app.test","session":{"scheme":"bearer","credentials":[{"name":"token","reference":"login-token"}],"login_request":{"method":"GET","path":"/"},"success":{"status_code":200},"check_request":{"method":"GET","path":"/"}},"crawler":{}}`
	req := httptest.NewRequest(http.MethodPost, "/api/v1/engagements/e/dast/proposals", strings.NewReader(body))
	req.SetPathValue("id", "e")
	req = req.WithContext(context.WithValue(req.Context(), principalKey, Principal{ID: "alice"}))
	rec := httptest.NewRecorder()
	rt.proposeDASTScan(rec, req)
	if rec.Code != http.StatusAccepted || len(scan.proposed.Session.Credentials) != 1 || scan.proposed.Session.Credentials[0].Reference != "login-token" {
		t.Fatalf("status=%d proposed=%+v", rec.Code, scan.proposed)
	}
}
