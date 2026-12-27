package dastsession

import (
	"context"
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/domain/dastcheck"
	"github.com/KKloudTarus/synapse-ce/internal/domain/dastsurface"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

// TestSealedSessionReadBackPreservesPolicyUncertainty verifies that a sealed
// dast_authenticated_session record retains sanitized HSTS and Set-Cookie status tokens
// across JSON serialization and read-back without leaking URL secrets or body excerpts.
func TestSealedSessionReadBackPreservesPolicyUncertainty(t *testing.T) {
	const (
		inertSecret = "inert-session-secret-6c4b"
		inertBody   = "inert-response-body-excerpt-2a9e"
	)
	req := dastsurface.Request{
		Method:       "GET",
		URL:          "https://203.0.113.10/login;jsessionid=" + inertSecret,
		ExecutionURL: "https://203.0.113.10/login;jsessionid=" + inertSecret + "?token=" + inertSecret,
	}
	outcome := ports.DASTOutcome{
		Observations: []ports.DASTObservation{{
			Method:          "GET",
			URL:             req.ExecutionURL,
			Status:          200,
			BodySHA256:      strings.Repeat("b", 64),
			BodyBytes:       len(inertBody),
			BodyExcerpt:     inertBody,
			HeadersCaptured: true,
			Headers: []string{
				"Strict-Transport-Security: conflicting",
				"Set-Cookie: secure;httponly;samesite=strict;conflicting",
				"Set-Cookie: httponly;samesite=strict;conflicting",
			},
		}},
		Surface:  dastsurface.Surface{Requests: []dastsurface.Request{req}},
		Coverage: dastsurface.Coverage{Entries: []dastsurface.CoverageEntry{{Request: req, Status: dastsurface.CoverageRequested}}},
	}
	service, admitted, _, _ := sessionFixture(t, outcomeEngine{outcome})
	if _, err := service.ExecuteWithBinding(context.Background(), admitted, testHelperBin, testConfigDigest, validSession(), nil); err != nil {
		t.Fatal(err)
	}
	items, err := service.evidence.List(context.Background(), "eng-1")
	if err != nil {
		t.Fatal(err)
	}
	found := 0
	for _, item := range items {
		if item.Kind != evidenceKindSession {
			continue
		}
		found++
		raw := string(item.Content)
		if strings.Contains(raw, inertSecret) || strings.Contains(raw, inertBody) {
			t.Fatalf("sealed session leaked private data: %s", raw)
		}
		var restored ports.DASTOutcome
		if err := json.Unmarshal(item.Content, &restored); err != nil {
			t.Fatal(err)
		}
		if len(restored.Observations) != 1 {
			t.Fatalf("observations = %d, want 1", len(restored.Observations))
		}
		obs := restored.Observations[0]
		got := dastcheck.SummarizePolicy([]dastcheck.PolicyStatus{
			dastcheck.InterpretPolicy(obs.URL, obs.HeadersCaptured, obs.Headers),
		})
		want := []dastcheck.PolicyStatus{{
			Endpoint:     "https://203.0.113.10/login",
			HSTS:         dastcheck.PolicyConflicting,
			Cookies:      dastcheck.PolicyConflicting,
			CookieStates: map[dastcheck.PolicyState]int{dastcheck.PolicyConflicting: 2},
		}}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("restored policy status = %+v, want %+v", got, want)
		}
		// Repeated serialization of the restored outcome must stay byte-identical.
		again, err := json.Marshal(restored)
		if err != nil {
			t.Fatal(err)
		}
		if string(again) != raw {
			t.Fatalf("repeated session serialization drifted:\nfirst:  %s\nsecond: %s", raw, again)
		}
	}
	if found != 1 {
		t.Fatalf("sealed session records = %d, want 1", found)
	}
}
