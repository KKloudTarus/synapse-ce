package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/responsesaga"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	userdom "github.com/KKloudTarus/synapse-ce/internal/domain/user"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/persistence/memory"
	"github.com/KKloudTarus/synapse-ce/internal/platform/logging"
	offensiveuc "github.com/KKloudTarus/synapse-ce/internal/usecase/offensivepolicy"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

type fakeHaltStatus struct {
	status ports.ResponseHaltStatus
	err    error
	tenant shared.ID
}

func (f *fakeHaltStatus) HaltStatus(_ context.Context, tenantID shared.ID) (ports.ResponseHaltStatus, error) {
	f.tenant = tenantID
	return f.status, f.err
}

// fakeResponseSvcWithHaltStatus is a response service that can also read its halt state back.
type fakeResponseSvcWithHaltStatus struct {
	*fakeResponseSvc
	*fakeHaltStatus
}

var pendingPrior = []ports.ResponsePendingVerification{{ActionID: "prior", State: responsesaga.StateVerifying}}

// TestHaltBodyCarriesResponseDispatchBesideTheAggregate: a halt whose only shortfall is a
// command awaiting verification keeps the 500 and halted=false contract, and the body says response
// dispatch is durably halted and names the pending command.
func TestHaltBodyCarriesResponseDispatchBesideTheAggregate(t *testing.T) {
	tests := []struct {
		name         string
		result       offensiveuc.HaltResult
		err          error
		wantCode     int
		wantHalted   bool
		wantDispatch string
		wantPending  []string
	}{
		{
			name: "pending verification",
			result: offensiveuc.HaltResult{
				ResponseDispatchHalt: ports.ResponseDispatchHaltConfirmed, ResponseHaltGeneration: 4, ResponsesHalted: 2,
				ResponsesPendingVerification: pendingPrior, ResponseVerificationKnown: true,
				ResponseHaltError: "saturated: response dispatch halt confirmed at generation 4; 1 command(s) await independent verification",
			},
			err:          errors.New("halt failed"),
			wantCode:     http.StatusInternalServerError,
			wantDispatch: "confirmed",
			wantPending:  []string{"prior"},
		},
		{
			name:         "unconfirmed fence",
			result:       offensiveuc.HaltResult{ResponseDispatchHalt: ports.ResponseDispatchHaltUnknown, ResponseHaltError: "advance failed"},
			err:          errors.New("halt failed"),
			wantCode:     http.StatusInternalServerError,
			wantDispatch: "unknown",
			wantPending:  []string{},
		},
		{
			name:         "clean",
			result:       offensiveuc.HaltResult{ResponseDispatchHalt: ports.ResponseDispatchHaltConfirmed, ResponseHaltGeneration: 1, ResponsesHalted: 1, ResponseVerificationKnown: true},
			wantCode:     http.StatusOK,
			wantHalted:   true,
			wantDispatch: "confirmed",
			wantPending:  []string{},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			tc.result.RequestedAt, tc.result.CompletedAt = time.Now().UTC(), time.Now().UTC()
			rt := &Router{log: logging.New("error")}
			rt.SetOffensiveKillSwitch(&fakeHalt{result: tc.result, err: tc.err})
			w := haltRequestFor(t, rt, "operator", "admin", `{"reason":"stop"}`)
			if w.Code != tc.wantCode {
				t.Fatalf("code=%d body=%s", w.Code, w.Body.String())
			}
			var body haltResponse
			if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
				t.Fatal(err)
			}
			if body.Halted != tc.wantHalted || body.ResponseHalt == nil || body.ResponseHalt.DispatchHalt != tc.wantDispatch {
				t.Fatalf("body=%s", w.Body.String())
			}
			got := make([]string, 0)
			for _, p := range body.ResponseHalt.PendingVerification {
				got = append(got, p.ActionID)
			}
			if len(got) != len(tc.wantPending) || (len(got) == 1 && got[0] != tc.wantPending[0]) {
				t.Fatalf("pending=%v, want %v", got, tc.wantPending)
			}
			if body.ResponseHalt.Generation != tc.result.ResponseHaltGeneration || body.ResponseHalt.Halted != tc.result.ResponsesHalted {
				t.Fatalf("response_halt=%+v", body.ResponseHalt)
			}
		})
	}
}

// TestHaltBodyOmitsResponseHaltWithoutTheLayer: no response layer reads as absent from the body, never
// as a confirmed fence.
func TestHaltBodyOmitsResponseHaltWithoutTheLayer(t *testing.T) {
	rt := &Router{log: logging.New("error")}
	rt.SetOffensiveKillSwitch(&fakeHalt{result: offensiveuc.HaltResult{RequestedAt: time.Now().UTC()}})
	w := haltRequestFor(t, rt, "operator", "admin", `{"reason":"stop"}`)
	var raw map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &raw); err != nil {
		t.Fatal(err)
	}
	if _, ok := raw["response_halt"]; ok {
		t.Fatalf("body reports a response layer that is not wired: %s", w.Body.String())
	}
}

// earlierPendingHalter answers like the response service for a tenant whose only unresolved command
// predates the halt in a direction the halt does not touch (the response package pins that report in
// TestEarlierUnresolvedVerificationKeepsTheAggregate). Each call confirms the next generation.
type earlierPendingHalter struct{ generation int64 }

var earlierPending = []ports.ResponsePendingVerification{{ActionID: "prior", State: responsesaga.StateVerificationUnknown}}

func (h *earlierPendingHalter) HaltResponsesReport(context.Context, shared.ID, string, string) (ports.ResponseHaltReport, error) {
	h.generation++
	return ports.ResponseHaltReport{
		DispatchHalt: ports.ResponseDispatchHaltConfirmed, Generation: h.generation,
		VerificationKnown: true, PendingVerification: earlierPending,
	}, nil
}

type recordingHaltAudit struct{ entries []ports.AuditEntry }

func (a *recordingHaltAudit) Record(_ context.Context, e ports.AuditEntry) error {
	a.entries = append(a.entries, e)
	return nil
}

// TestHaltEarlierPendingKeepsTheAggregate drives the real kill switch through the halt route twice. The
// aggregate an existing client reads stays what it was before the report existed (200, halted true,
// response halt error absent from the audit), while response_halt and the readback still list the
// earlier unresolved command.
func TestHaltEarlierPendingKeepsTheAggregate(t *testing.T) {
	audit := &recordingHaltAudit{}
	ks, err := offensiveuc.NewKillSwitch(memory.NewWorkOrderStore(), audit, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	halter := &earlierPendingHalter{}
	ks.SetResponseHalter(halter)
	reader := &fakeHaltStatus{}
	rt := &Router{log: logging.New("error"), responseHaltStatus: reader}
	rt.SetOffensiveKillSwitch(ks)
	wantPending := responsePendingVerifyDTO{ActionID: "prior", State: string(responsesaga.StateVerificationUnknown)}
	for request := int64(1); request <= 2; request++ {
		w := haltRequestFor(t, rt, "operator", "admin", `{"reason":"stop"}`)
		if w.Code != http.StatusOK {
			t.Fatalf("request %d: code=%d body=%s", request, w.Code, w.Body.String())
		}
		var body haltResponse
		if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
			t.Fatal(err)
		}
		rh := body.ResponseHalt
		if !body.Halted || rh == nil || rh.DispatchHalt != "confirmed" || rh.Generation != request || rh.Halted != 0 ||
			rh.Failures != 0 || !rh.VerificationKnown {
			t.Fatalf("request %d: body=%s", request, w.Body.String())
		}
		if len(rh.PendingVerification) != 1 || rh.PendingVerification[0] != wantPending {
			t.Fatalf("request %d: pending=%+v, want %+v", request, rh.PendingVerification, wantPending)
		}
		if got := len(audit.entries); got != int(request) {
			t.Fatalf("request %d: audit entries=%d", request, got)
		}
		meta := audit.entries[request-1].Metadata
		if _, failed := meta["response_halt_error"]; failed || meta["responses_pending_verification"] != "1" {
			t.Fatalf("request %d: audit metadata=%v", request, meta)
		}
		// The readback shows the same command after the halt.
		reader.status = ports.ResponseHaltStatus{
			DispatchHalt: ports.ResponseDispatchHaltConfirmed, Generation: request, VerificationKnown: true, PendingVerification: earlierPending,
		}
		sw := haltStatusRequest(rt, "readonly")
		if sw.Code != http.StatusOK {
			t.Fatalf("request %d: readback code=%d body=%s", request, sw.Code, sw.Body.String())
		}
		var status responseHaltStatusDTO
		if err := json.Unmarshal(sw.Body.Bytes(), &status); err != nil {
			t.Fatal(err)
		}
		if status.Generation != request || !status.VerificationKnown || len(status.PendingVerification) != 1 || status.PendingVerification[0] != wantPending {
			t.Fatalf("request %d: readback=%s", request, sw.Body.String())
		}
	}
}

func haltStatusRequest(rt *Router, role string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodGet, "/api/v1/blueteam/response/halt", nil)
	req = req.WithContext(context.WithValue(req.Context(), principalKey, testPrincipal("viewer", role, "tenant-a")))
	w := httptest.NewRecorder()
	rt.authz(userdom.PermView, rt.getResponseHaltStatus)(w, req)
	return w
}

// TestResponseHaltStatusReadback: the readback returns the stored fence and pending commands, and an
// unavailable read answers 503 without asserting a halt or its absence.
func TestResponseHaltStatusReadback(t *testing.T) {
	unavailable := errors.New("database unavailable")
	tests := []struct {
		name            string
		reader          *fakeHaltStatus
		wantCode        int
		wantDispatch    string
		wantVerifyKnown bool
		wantPending     int
	}{
		{
			name:            "confirmed with pending verification",
			reader:          &fakeHaltStatus{status: ports.ResponseHaltStatus{DispatchHalt: ports.ResponseDispatchHaltConfirmed, Generation: 3, VerificationKnown: true, PendingVerification: pendingPrior}},
			wantCode:        http.StatusOK,
			wantDispatch:    "confirmed",
			wantVerifyKnown: true,
			wantPending:     1,
		},
		{
			name:            "never halted",
			reader:          &fakeHaltStatus{status: ports.ResponseHaltStatus{DispatchHalt: ports.ResponseDispatchHaltAbsent, VerificationKnown: true}},
			wantCode:        http.StatusOK,
			wantDispatch:    "absent",
			wantVerifyKnown: true,
		},
		{
			name:         "generation read unavailable",
			reader:       &fakeHaltStatus{status: ports.ResponseHaltStatus{DispatchHalt: ports.ResponseDispatchHaltUnknown}, err: unavailable},
			wantCode:     http.StatusServiceUnavailable,
			wantDispatch: "unknown",
		},
		{
			name:         "reader returns no state with its error",
			reader:       &fakeHaltStatus{err: unavailable},
			wantCode:     http.StatusServiceUnavailable,
			wantDispatch: "unknown",
		},
		{
			name: "journal read unavailable",
			reader: &fakeHaltStatus{
				status: ports.ResponseHaltStatus{DispatchHalt: ports.ResponseDispatchHaltConfirmed, Generation: 3, VerificationKnown: true},
				err:    unavailable,
			},
			wantCode:     http.StatusServiceUnavailable,
			wantDispatch: "confirmed",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			rt := &Router{log: logging.New("error"), responseHaltStatus: tc.reader}
			w := haltStatusRequest(rt, "readonly")
			if w.Code != tc.wantCode {
				t.Fatalf("code=%d body=%s", w.Code, w.Body.String())
			}
			var body responseHaltStatusDTO
			if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
				t.Fatal(err)
			}
			if body.DispatchHalt != tc.wantDispatch || body.VerificationKnown != tc.wantVerifyKnown || len(body.PendingVerification) != tc.wantPending {
				t.Fatalf("body=%s", w.Body.String())
			}
			if tc.reader.err != nil && body.Error == "" {
				t.Fatal("a failed read must say so")
			}
			if tc.reader.tenant != "tenant-a" {
				t.Fatalf("status read for tenant %q", tc.reader.tenant)
			}
		})
	}
}

// TestResponseHaltStatusPermissions: any human who can view the console reads the halt state; a machine
// principal on the human plane cannot.
func TestResponseHaltStatusPermissions(t *testing.T) {
	for role, want := range map[string]int{
		"admin":      http.StatusOK,
		"consultant": http.StatusOK,
		"reviewer":   http.StatusOK,
		"readonly":   http.StatusOK,
		"agent":      http.StatusForbidden,
	} {
		t.Run(role, func(t *testing.T) {
			rt := &Router{log: logging.New("error"), responseHaltStatus: &fakeHaltStatus{status: ports.ResponseHaltStatus{DispatchHalt: ports.ResponseDispatchHaltAbsent, VerificationKnown: true}}}
			if w := haltStatusRequest(rt, role); w.Code != want {
				t.Fatalf("role %s: code=%d, want %d", role, w.Code, want)
			}
		})
	}
}

// TestResponseHaltStatusRouteWiring: the readback registers only for a service that can read its halt
// state, and is served through the router.
func TestResponseHaltStatusRouteWiring(t *testing.T) {
	plain := &Router{log: logging.New("error")}
	plain.SetResponse(&fakeResponseSvc{}, oneID{id: "act-1"})
	if plain.responseHaltStatus != nil {
		t.Fatal("a service without HaltStatus wired the readback route")
	}
	rt, _ := responseRouter(t)
	reader := &fakeHaltStatus{status: ports.ResponseHaltStatus{DispatchHalt: ports.ResponseDispatchHaltConfirmed, Generation: 1, VerificationKnown: true, PendingVerification: pendingPrior}}
	rt.SetResponse(fakeResponseSvcWithHaltStatus{fakeResponseSvc: &fakeResponseSvc{}, fakeHaltStatus: reader}, oneID{id: "act-1"})
	if rt.responseHaltStatus == nil {
		t.Fatal("a service with HaltStatus did not wire the readback route")
	}
	req := withPrincipal(httptest.NewRequest(http.MethodGet, "/api/v1/blueteam/response/halt", nil), "viewer", "readonly")
	w := httptest.NewRecorder()
	rt.routes().ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("routed status code=%d body=%s", w.Code, w.Body.String())
	}
}
