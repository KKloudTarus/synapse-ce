package httpapi

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestImportedPartialAnalysesSayWhatIsMissing(t *testing.T) {
	const (
		changedLines = `{"result":{"code_quality":{"rating":{"gaps":[{"dimension":"security","missing":[{"check":"static_analysis","status":"unavailable","reason":"changed_lines"}]}]}}}}`
		capped       = `{"result":{"engine_outcomes":[{"engine":"sast","required":true,"execution":"completed","coverage":"partial","reason":"truncated"}]}}`
		marker       = `"changed_lines_only":true`
		gap          = `"check":"static_analysis","status":"failed","reason":"truncated"`
	)
	// Each case has its own server: the test router gives every import the same analysis ID.
	server := func() func(method, path, body string, want int) string {
		handler := newImportRouter(t).Handler()
		return func(method, path, body string, want int) string {
			t.Helper()
			req := httptest.NewRequest(method, "/api/v1/projects/app"+path, strings.NewReader(body))
			req.Header.Set("Authorization", "Bearer ci")
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)
			if rec.Code != want {
				t.Fatalf("%s %s: %d %s", method, path, rec.Code, rec.Body.String())
			}
			return rec.Body.String()
		}
	}

	do := server()
	if got := do(http.MethodPost, "/analyses/import", changedLines, http.StatusCreated); !strings.Contains(got, marker) {
		t.Fatalf("changed-lines response lacks the marker: %s", got)
	}
	if got := do(http.MethodGet, "/overview", "", http.StatusOK); !strings.Contains(got, `"not_analyzed"`) {
		t.Fatalf("a changed-lines analysis became the Project overview: %s", got)
	}
	do = server()
	if got := do(http.MethodPost, "/analyses/import", capped, http.StatusCreated); strings.Contains(got, marker) || !strings.Contains(got, gap) {
		t.Fatalf("capped response: %s", got)
	}
	if got := do(http.MethodGet, "/overview", "", http.StatusOK); !strings.Contains(got, gap) || !strings.Contains(got, `"incomplete"`) {
		t.Fatalf("the overview does not say the counts are a lower bound: %s", got)
	}
}
