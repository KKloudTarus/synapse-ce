package dastchecks

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

// proofFixture is one sanitized, offline proof record. Every fixture carries a hash computed over
// its own fields, so a rejection can only come from the metadata contradicting itself, never from
// tampering.
type proofFixture struct {
	id         string
	family     string
	consistent bool
	proof      ports.DASTProof
}

func sealedProof(version int, check, endpoint, method string, status int, body string, captured bool, signature string, headers []string, tokens ...string) ports.DASTProof {
	return newVersionedFinding(version, check, endpoint,
		ports.DASTObservation{Method: method, Status: status, BodySHA256: body, HeadersCaptured: captured},
		signature, headers, tokens...).Proof
}

func proofConsistencyPanel() []proofFixture {
	served := strings.Repeat("a", 64)
	return []proofFixture{
		// Internally consistent controls, one per family.
		{"hdr-ok", "headers", true, sealedProof(2, "security-headers", "https://app.test/", "GET", 200, served, true, "missing:strict-transport-security", nil)},
		{"hdr-v1-unknown-capture", "headers", true, sealedProof(1, "security-headers", "https://app.test/legacy", "GET", 200, served, false, "missing:strict-transport-security", nil)},
		{"cookie-ok", "cookie", true, sealedProof(2, "cookie-security-flags", "https://app.test/", "GET", 200, served, true, "missing_cookie_flag", []string{"set-cookie"})},
		{"cookie-v1-unknown-capture", "cookie", true, sealedProof(1, "cookie-security-flags", "https://app.test/legacy", "GET", 200, served, false, "missing_cookie_flag", []string{"set-cookie"})},
		{"artifact-ok", "artifact", true, sealedProof(3, "sensitive-public-artifact", "https://app.test/.well-known/source", "GET", 200, served, true, "public_artifact", nil, "well_known_path", "body:source")},
		{"artifact-v2-path-only-empty", "artifact", true, sealedProof(2, "sensitive-public-artifact", "https://app.test/empty.js.map", "GET", 200, emptyBodySHA256, true, "public_artifact", nil, "source_map_path")},
		{"auth-body-ok", "auth", true, sealedProof(2, "auth-configured-weakness", "https://app.test/login", "GET", 200, served, true, "configured_auth_weakness", nil, "body:synapse-auth-weakness")},
		{"auth-header-ok", "auth", true, sealedProof(2, "auth-configured-weakness", "https://app.test/login", "GET", 200, served, true, "configured_auth_weakness", nil, "header:x-synapse-auth-weakness")},
		{"auth-header-head-ok", "auth", true, sealedProof(2, "auth-configured-weakness", "https://app.test/login", "HEAD", 200, emptyBodySHA256, true, "configured_auth_weakness", nil, "header:x-synapse-auth-weakness")},

		// Records whose own fields contradict the claim they carry.
		{"hdr-digest-not-hex", "headers", false, sealedProof(2, "security-headers", "https://app.test/", "GET", 200, strings.Repeat("z", 64), true, "missing:strict-transport-security", nil)},
		{"cookie-uncaptured", "cookie", false, sealedProof(2, "cookie-security-flags", "https://app.test/", "GET", 200, served, false, "missing_cookie_flag", []string{"set-cookie"})},
		{"artifact-v2-body-claim-empty", "artifact", false, sealedProof(2, "sensitive-public-artifact", "https://app.test/.well-known/private", "GET", 200, emptyBodySHA256, true, "public_artifact", nil, "well_known_path", "body:private")},
		{"artifact-v2-body-claim-no-content", "artifact", false, sealedProof(2, "sensitive-public-artifact", "https://app.test/.well-known/source", "GET", 204, served, true, "public_artifact", nil, "well_known_path", "body:source")},
		{"auth-body-claim-empty", "auth", false, sealedProof(2, "auth-configured-weakness", "https://app.test/login", "GET", 200, emptyBodySHA256, true, "configured_auth_weakness", nil, "body:synapse-auth-weakness")},
		{"auth-body-claim-head", "auth", false, sealedProof(2, "auth-configured-weakness", "https://app.test/login", "HEAD", 200, served, true, "configured_auth_weakness", nil, "body:synapse-auth-weakness")},
		{"auth-body-claim-not-modified", "auth", false, sealedProof(2, "auth-configured-weakness", "https://app.test/login", "GET", 304, served, true, "configured_auth_weakness", nil, "body:synapse-auth-weakness")},
		{"auth-header-uncaptured", "auth", false, sealedProof(2, "auth-configured-weakness", "https://app.test/login", "GET", 200, served, false, "configured_auth_weakness", nil, "header:x-synapse-auth-weakness")},
	}
}

// TestProofConsistencyPanel replays the sanitized panel offline. Each repetition is counted on its
// own so a nondeterministic verdict shows up as a differing repetition, never as an averaged count.
func TestProofConsistencyPanel(t *testing.T) {
	panel := proofConsistencyPanel()
	type tally struct{ accepted, rejected int }
	const repetitions = 3
	var runs [repetitions]map[string]tally
	for rep := range repetitions {
		runs[rep] = map[string]tally{}
		evaluator := NewEvaluator()
		for _, fx := range panel {
			raw, err := json.Marshal(fx.proof)
			if err != nil {
				t.Fatal(err)
			}
			var stored ports.DASTProof
			if err := json.Unmarshal(raw, &stored); err != nil {
				t.Fatal(err)
			}
			err = evaluator.VerifyProof(stored)
			counts := runs[rep][fx.family]
			if err == nil {
				counts.accepted++
			} else {
				counts.rejected++
				if !errors.Is(err, shared.ErrValidation) || !strings.Contains(err.Error(), "DAST") {
					t.Fatalf("rep %d %s: rejection must be an explicit validation reason, got %v", rep, fx.id, err)
				}
			}
			runs[rep][fx.family] = counts
			if (err == nil) != fx.consistent {
				t.Errorf("rep %d %s: verified=%v want %v (%v)", rep, fx.id, err == nil, fx.consistent, err)
			}
			again, _ := json.Marshal(stored)
			if string(again) != string(raw) {
				t.Fatalf("rep %d %s: verification changed the stored record", rep, fx.id)
			}
		}
	}
	want := map[string]tally{
		"headers":  {accepted: 2, rejected: 1},
		"cookie":   {accepted: 2, rejected: 1},
		"artifact": {accepted: 2, rejected: 2},
		"auth":     {accepted: 3, rejected: 4},
	}
	for rep, got := range runs {
		for family, w := range want {
			if got[family] != w {
				t.Errorf("rep %d family %s: accepted/rejected=%d/%d want %d/%d", rep, family, got[family].accepted, got[family].rejected, w.accepted, w.rejected)
			}
		}
	}
}

// TestEvaluateWithholdsBodyClaimsAResponseCannotCarry evaluates responses that carry no body by
// definition, even when the client still recorded an excerpt (a 205, a 101 upgrade), and asserts
// every emitted proof survives the same verification the scan applies before confirming.
func TestEvaluateWithholdsBodyClaimsAResponseCannotCarry(t *testing.T) {
	served := strings.Repeat("a", 64)
	checks := []string{"security-headers", "cookie-security-flags", "sensitive-public-artifact", "auth-configured-weakness"}
	excerpt := "<p>synapse-auth-weakness source private</p>"
	evaluator := NewEvaluator()
	for _, tc := range []struct {
		method string
		status int
		digest string
	}{
		{"GET", 205, served}, {"GET", 101, served}, {"HEAD", 200, served}, {"GET", 204, served},
		{"GET", 304, served}, {"GET", 200, emptyBodySHA256},
	} {
		for _, path := range []string{"/login", "/.well-known/source", "/.well-known/private"} {
			findings, err := evaluator.Evaluate([]ports.DASTObservation{{
				Method: tc.method, URL: "https://app.test" + path, Status: tc.status, BodySHA256: tc.digest,
				BodyExcerpt: excerpt, HeadersCaptured: true,
			}}, checks)
			if err != nil {
				t.Fatal(err)
			}
			for _, f := range findings {
				raw, err := json.Marshal(f.Proof)
				if err != nil {
					t.Fatal(err)
				}
				var sealed ports.DASTProof
				if err := json.Unmarshal(raw, &sealed); err != nil {
					t.Fatal(err)
				}
				if err := evaluator.VerifyProof(sealed); err != nil {
					t.Errorf("%s %d %s: emitted %s proof fails verification: %v", tc.method, tc.status, path, f.CheckID, err)
				}
				for _, token := range f.Proof.Observation.PredicateTokens {
					if strings.HasPrefix(token, "body:") {
						t.Errorf("%s %d %s: emitted body claim %q", tc.method, tc.status, path, token)
					}
				}
			}
		}
	}

	// Control: a served 200 still yields the body claims, so the assertions above are not vacuous.
	for path, check := range map[string]string{"/login": "auth-configured-weakness", "/.well-known/source": "sensitive-public-artifact"} {
		findings, err := evaluator.Evaluate([]ports.DASTObservation{{
			Method: "GET", URL: "https://app.test" + path, Status: 200, BodySHA256: served, BodyExcerpt: excerpt, HeadersCaptured: true,
		}}, checks)
		if err != nil {
			t.Fatal(err)
		}
		found := false
		for _, f := range findings {
			if f.CheckID == check {
				found = true
				if err := evaluator.VerifyProof(f.Proof); err != nil {
					t.Errorf("served %s proof fails verification: %v", check, err)
				}
			}
		}
		if !found {
			t.Errorf("served 200 at %s emitted no %s finding", path, check)
		}
	}
}
