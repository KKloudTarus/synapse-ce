package httpapi

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/agent"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	dastworkflowuc "github.com/KKloudTarus/synapse-ce/internal/usecase/dastworkflow"
)

type recordingDASTScan struct {
	proposed dastworkflowuc.ScanConfig
	result   dastworkflowuc.ScanResult
}

func (s *recordingDASTScan) ProposeScan(_ context.Context, _ string, _ shared.ID, c dastworkflowuc.ScanConfig) (dastworkflowuc.Proposal, error) {
	s.proposed = c
	return dastworkflowuc.Proposal{}, nil
}
func (s *recordingDASTScan) Decide(context.Context, string, shared.ID, shared.ID, bool, string) (agent.ApprovalDecision, error) {
	return agent.ApprovalDecision{}, nil
}
func (s *recordingDASTScan) RunScan(context.Context, string, shared.ID, shared.ID, dastworkflowuc.ScanConfig) (dastworkflowuc.ScanResult, error) {
	return s.result, nil
}

func TestDASTScanResultProjectsBothRecordedPhases(t *testing.T) {
	for _, tc := range []struct {
		name, passive, active, reason string
		result                        dastworkflowuc.ScanResult
	}{
		{"both complete", "complete", "complete", "", dastworkflowuc.ScanResult{Active: &dastworkflowuc.ActiveScanResult{}}},
		{"passive incomplete", "incomplete", "complete", "wall_clock", dastworkflowuc.ScanResult{Incomplete: true, Reason: "wall_clock", Active: &dastworkflowuc.ActiveScanResult{}}},
		{"active incomplete", "complete", "incomplete", "request_budget", dastworkflowuc.ScanResult{Active: &dastworkflowuc.ActiveScanResult{Incomplete: true, Reason: "request_budget"}}},
		{"active not requested", "complete", "not_requested", "", dastworkflowuc.ScanResult{}},
		{"unrecognized detail", "complete", "incomplete", "unrecognized", dastworkflowuc.ScanResult{Active: &dastworkflowuc.ActiveScanResult{Incomplete: true, Reason: strings.Repeat("detail", 100)}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tc.result.Digest = "stored-fixture"
			rt := &Router{log: discardLog()}
			rt.SetDASTScan(&recordingDASTScan{result: tc.result})
			req := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(`{"target":"https://fixture.invalid"}`))
			rec := httptest.NewRecorder()
			rt.runDASTScan(rec, req)
			if rec.Code != http.StatusOK {
				t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
			}
			var got struct {
				Digest     string `json:"config_sha256"`
				Incomplete bool   `json:"incomplete"`
				Reason     string `json:"reason"`
				Phases     map[string]struct {
					State, Reason string
				} `json:"phase_status"`
				Active *struct{ Reason string } `json:"active"`
			}
			if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
				t.Fatal(err)
			}
			if got.Digest != tc.result.Digest || got.Incomplete != (tc.reason != "") || got.Reason != tc.reason ||
				got.Phases["passive"].State != tc.passive || got.Phases["active"].State != tc.active {
				t.Fatalf("unexpected result projection: %+v", got)
			}
			for _, name := range []string{"passive", "active"} {
				phase := got.Phases[name]
				if phase.State == "incomplete" && phase.Reason != tc.reason {
					t.Errorf("%s phase reason = %q, want %q", name, phase.Reason, tc.reason)
				}
			}
			if tc.active == "incomplete" && (got.Active == nil || got.Active.Reason != tc.reason) {
				t.Fatalf("nested outcome reason is inconsistent: %+v", got.Active)
			}
		})
	}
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
