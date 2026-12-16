package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/domain/responsesaga"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
)

// A response operation the persisted halt refused is a documented 409 conflict on every governed
// route. A storage failure while settling it stays an internal error, so the operator can tell a
// confirmed halt from an outcome nobody could persist.
func TestResponseHaltConflictIsDistinctFromStorageFailure(t *testing.T) {
	haltConflict := fmt.Errorf("%w: this request did not dispatch response act-1 because tenant response dispatch is halted; no execution attempt is journaled for it and it is cancelled (%w)", shared.ErrConflict, responsesaga.ErrHaltLatched)
	reversalConflict := fmt.Errorf("%w: this request did not dispatch reversal act-1 because tenant response dispatch is halted; no rollback attempt is journaled for it and this request left the action's state unchanged (%w)", shared.ErrConflict, responsesaga.ErrHaltLatched)
	overlapConflict := fmt.Errorf("%w: this request did not dispatch response act-1 because tenant response dispatch is halted; the journal already holds an execution attempt for it in state command_failed, left unchanged, and the action's stored state is cancelled (%w)", shared.ErrConflict, responsesaga.ErrStaleHaltGeneration)
	storageFailure := fmt.Errorf("cancel response act-1 after the halt fence refused dispatch (%v): %w", responsesaga.ErrHaltLatched, errors.New("store unavailable"))
	routes := []struct {
		name string
		path string
		body string
		id   string
		set  func(*fakeResponseSvc, error)
		call func(*Router) http.HandlerFunc
	}{
		{name: "decide", path: "/api/v1/blueteam/response/act-1/decide", body: `{"approve":true}`, id: "act-1",
			set: func(f *fakeResponseSvc, err error) { f.decideErr = err }, call: func(rt *Router) http.HandlerFunc { return rt.decideResponse }},
		{name: "apply", path: "/api/v1/blueteam/engagements/eng-1/response/apply", body: `{"kind":"stop_process","target":"asset-9"}`, id: "eng-1",
			set: func(f *fakeResponseSvc, err error) { f.applyErr = err }, call: func(rt *Router) http.HandlerFunc { return rt.applyResponse }},
		{name: "revert", path: "/api/v1/blueteam/response/act-1/revert", body: `{"target":"asset-9"}`, id: "act-1",
			set: func(f *fakeResponseSvc, err error) { f.revertErr = err }, call: func(rt *Router) http.HandlerFunc { return rt.revertResponse }},
	}
	for _, route := range routes {
		for _, tc := range []struct {
			name     string
			err      error
			wantCode int
			wantBody string
		}{
			{name: "halt conflict", err: haltConflict, wantCode: http.StatusConflict, wantBody: "no execution attempt is journaled for it and it is cancelled"},
			{name: "reversal halt conflict", err: reversalConflict, wantCode: http.StatusConflict, wantBody: "no rollback attempt is journaled for it"},
			{name: "overlapping halt conflict", err: overlapConflict, wantCode: http.StatusConflict, wantBody: "already holds an execution attempt for it in state command_failed"},
			{name: "storage failure", err: storageFailure, wantCode: http.StatusInternalServerError, wantBody: "internal error"},
		} {
			t.Run(route.name+"/"+tc.name, func(t *testing.T) {
				rt, fake := responseRouter(t)
				route.set(fake, tc.err)
				req := httptest.NewRequest(http.MethodPost, route.path, strings.NewReader(route.body))
				req.SetPathValue("id", route.id)
				req = req.WithContext(context.WithValue(req.Context(), principalKey, Principal{ID: "reviewer-1", Role: "reviewer"}))
				rec := httptest.NewRecorder()
				route.call(rt)(rec, req)
				if rec.Code != tc.wantCode {
					t.Fatalf("code=%d want=%d body=%s", rec.Code, tc.wantCode, rec.Body.String())
				}
				var body errorBody
				if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
					t.Fatal(err)
				}
				if !strings.Contains(body.Error, tc.wantBody) {
					t.Fatalf("error=%q, want it to contain %q", body.Error, tc.wantBody)
				}
				if tc.wantCode == http.StatusConflict && (body.Code != CodeConflict || body.Retryable) {
					t.Fatalf("halt conflict body = %+v, want a non-retryable conflict", body)
				}
			})
		}
	}
}
