package dastchecks

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

func observed(url string, status int, captured bool, body string, headers ...string) ports.DASTObservation {
	return ports.DASTObservation{
		Method: "GET", URL: url, Status: status, BodySHA256: strings.Repeat("a", 64),
		BodyExcerpt: body, Headers: headers, HeadersCaptured: captured,
	}
}

func firedChecks(t *testing.T, o ports.DASTObservation) map[string]bool {
	t.Helper()
	findings, err := NewEvaluator().Evaluate([]ports.DASTObservation{o}, nil)
	if err != nil {
		t.Fatalf("evaluate: %v", err)
	}
	out := map[string]bool{}
	for _, finding := range findings {
		out[finding.CheckID] = true
		if err := NewEvaluator().VerifyProof(finding.Proof); err != nil {
			t.Fatalf("every emitted finding must carry a verifiable proof: %v", err)
		}
	}
	return out
}

// TestCookieAttributesAreParsedNotSearched is the regression for the audited false negative: the
// predicate searched the whole header, so a cookie whose value spelled an attribute name passed as
// if the attribute were set.
func TestCookieAttributesAreParsedNotSearched(t *testing.T) {
	const sts = "strict-transport-security: max-age=31536000"
	for _, tc := range []struct {
		name   string
		cookie string
		want   bool
	}{
		{"no attributes", "set-cookie: sid=abc123", true},
		{"value is the word secure, attribute absent", "set-cookie: sid=secure; httponly; samesite=strict", true},
		{"value is the word secure, attribute absent, mixed case", "set-cookie: sid=secure; HttpOnly; SameSite=Strict", true},
		{"value contains the words", "set-cookie: sid=secure-httponly-samesite=strict", true},
		{"secure cookie name cannot supply missing secure", "set-cookie: secure=abc123; HttpOnly; SameSite=Strict", true},
		{"httponly cookie name cannot supply missing httponly", "set-cookie: httponly=abc123; Secure; SameSite=Strict", true},
		{"samesite cookie name cannot supply missing samesite", "set-cookie: samesite=abc123; Secure; HttpOnly", true},
		{"secure cookie name with attributes", "set-cookie: secure=abc123; Secure; HttpOnly; SameSite=Strict", false},
		{"httponly cookie name with attributes", "set-cookie: httponly=abc123; Secure; HttpOnly; SameSite=Strict", false},
		{"samesite cookie name with attributes", "set-cookie: samesite=abc123; Secure; HttpOnly; SameSite=Strict", false},
		{"missing samesite", "set-cookie: sid=abc123; Secure; HttpOnly", true},
		{"missing httponly", "set-cookie: sid=abc123; Secure; SameSite=Lax", true},
		{"all three present", "set-cookie: sid=abc123; Secure; HttpOnly; SameSite=Strict", false},
		{"attribute order and spacing", "set-cookie: sid=abc123;SameSite=None;  secure ;HttpOnly", false},
		{"helper redacted form", "set-cookie: secure;httponly;samesite", false},
		{"helper redacted form missing secure", "set-cookie: httponly;samesite", true},
		{"helper status form", "set-cookie: secure;httponly;samesite=lax", false},
		{"helper status form missing httponly", "set-cookie: secure;samesite=strict", true},
		{"helper status form samesite only", "set-cookie: samesite=strict", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fired := firedChecks(t, observed("https://app.test/c", 200, true, "", sts, tc.cookie))
			if fired["cookie-security-flags"] != tc.want {
				t.Fatalf("cookie finding = %v, want %v for %q", fired["cookie-security-flags"], tc.want, tc.cookie)
			}
			findings, err := NewEvaluator().Evaluate([]ports.DASTObservation{observed("https://app.test/c", 200, true, "", sts, tc.cookie)}, []string{"cookie-security-flags"})
			if err != nil {
				t.Fatal(err)
			}
			if (len(findings) == 1) != tc.want {
				t.Fatalf("selected cookie finding count = %d, want finding %v", len(findings), tc.want)
			}
			for _, finding := range findings {
				if finding.CheckID != "cookie-security-flags" || NewEvaluator().VerifyProof(finding.Proof) != nil {
					t.Fatalf("invalid selected cookie proof: %+v", finding)
				}
			}
		})
	}
}

// TestPublicArtifactNeedsAServedResponse is the regression for the audited false positive: a .map
// path reported a published artifact even when the server answered 404.
func TestPublicArtifactNeedsAServedResponse(t *testing.T) {
	const sourceMap = `{"version":3,"sources":["src/app.ts"],"mappings":"AAAA"}`
	for _, tc := range []struct {
		name   string
		status int
		body   string
		want   bool
	}{
		{"served source map", 200, sourceMap, true},
		{"successful but empty", 200, "", false},
		{"no content", 204, "", false},
		{"reset content", 205, "", false},
		{"not found", 404, "not found", false},
		{"server error", 500, "", false},
		{"redirect", 302, "", false},
		{"served html error page", 200, "<!doctype html><html><body>app</body></html>", false},
		{"html fallback page embedding source-map keys", 200, `<!doctype html><html><body><video data-setup='{"sources":[{"src":"/a.mp4"}]}'></video><script>{"mappings":""}</script></body></html>`, false},
		{"json object that is not first in the body", 200, "not found " + sourceMap, false},
		{"json error naming sources", 200, `{"errors":[{"status":404,"resource":"sources"}]}`, false},
		{"json error with null mappings", 200, `{"status":"error","mappings":null}`, false},
		{"mappings without a version key", 200, `{"sources":["src/app.ts"],"mappings":"AAAA"}`, false},
		{"source map with spaced keys", 200, `{ "version" : 3, "sources" : ["src/app.ts"], "mappings" : "AAAA" }`, true},
		{"source map behind the xssi prefix", 200, ")]}'\n" + sourceMap, true},
		{"source map with a byte order mark and leading whitespace", 200, "\ufeff\n  " + sourceMap, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fired := firedChecks(t, observed("https://app.test/app.js.map", tc.status, true, tc.body, "strict-transport-security: max-age=1"))
			if fired["sensitive-public-artifact"] != tc.want {
				t.Fatalf("artifact finding = %v, want %v (status %d)", fired["sensitive-public-artifact"], tc.want, tc.status)
			}
		})
	}
}

// TestMissingHeaderNeedsCapturedHeaders separates an observed missing header from evidence that was
// never collected. The second must not be reported, and must not be read as a secure response.
func TestMissingHeaderNeedsCapturedHeaders(t *testing.T) {
	captured := firedChecks(t, observed("https://app.test/a", 200, true, "", "content-type: text/html"))
	if !captured["security-headers"] {
		t.Fatalf("a captured response without HSTS must report the missing header")
	}
	capturedEmpty := firedChecks(t, observed("https://app.test/b", 200, true, ""))
	if !capturedEmpty["security-headers"] {
		t.Fatalf("a captured response that carried no header at all is still an observed missing header")
	}
	uncaptured := firedChecks(t, observed("https://app.test/c", 200, false, ""))
	if uncaptured["security-headers"] {
		t.Fatalf("an observation with no captured headers cannot claim a missing header")
	}
}

// TestProofVersionsStayVerifiable keeps stored evidence readable across the predicate correction: a
// version-1 proof verifies against its own recorded content, and a version-2 proof binds the
// capture fact so it cannot be flipped after sealing.
func TestProofVersionsStayVerifiable(t *testing.T) {
	evaluator := NewEvaluator()
	legacy := newVersionedFinding(1, "security-headers", "https://app.test/legacy",
		ports.DASTObservation{Method: "GET", Status: 200, BodySHA256: strings.Repeat("a", 64)},
		"missing:strict-transport-security", nil)

	current := newFinding("security-headers", "https://app.test/current",
		ports.DASTObservation{Method: "GET", Status: 200, BodySHA256: strings.Repeat("b", 64), HeadersCaptured: true},
		"missing:strict-transport-security", nil)
	for _, proof := range []ports.DASTProof{legacy.Proof, current.Proof} {
		sealed, err := json.Marshal(proof)
		if err != nil {
			t.Fatal(err)
		}
		var restored ports.DASTProof
		if err := json.Unmarshal(sealed, &restored); err != nil {
			t.Fatal(err)
		}
		if err := evaluator.VerifyProof(restored); err != nil {
			t.Fatalf("stored version-%d proof must remain verifiable after JSON decoding: %v", proof.Version, err)
		}
	}
	tampered := current.Proof
	tampered.Observation.HeadersCaptured = false
	if err := evaluator.VerifyProof(tampered); err == nil {
		t.Fatalf("flipping the capture fact after sealing must fail verification")
	}
	unserved := newFinding("sensitive-public-artifact", "https://app.test/x.js.map",
		ports.DASTObservation{Method: "GET", Status: 404, BodySHA256: strings.Repeat("c", 64), HeadersCaptured: true},
		"public_artifact", nil, "source_map_path")
	if err := evaluator.VerifyProof(unserved.Proof); err == nil {
		t.Fatalf("a current artifact proof recording an unserved response must fail verification")
	}
}

// A well-known path that was NOT served is not a published artifact. Emitting the finding anyway produced
// a version-2 proof the verifier rejects as recording an unserved response, and the consumer treats an
// unverifiable proof as a fatal error after the approved action has already been spent. firedChecks
// verifies every emitted proof, so this case also guards the emitter against drifting from the verifier.
func TestWellKnownArtifactRequiresAServedResponse(t *testing.T) {
	for _, tc := range []struct {
		name string
		o    ports.DASTObservation
		want bool
	}{
		{"private body, not found", observed("https://app.test/.well-known/private", 404, true, "private"), false},
		{"private body, served", observed("https://app.test/.well-known/private", 200, true, "private"), true},
		{"source body, not found", observed("https://app.test/.well-known/source", 404, true, "source"), false},
		{"source body, served", observed("https://app.test/.well-known/source", 200, true, "source"), true},
		{"private body, gone", observed("https://app.test/.well-known/private", 410, true, "private"), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := firedChecks(t, tc.o)["sensitive-public-artifact"]; got != tc.want {
				t.Fatalf("public-artifact reported=%v, want %v", got, tc.want)
			}
		})
	}
}

func TestArtifactProofRequiresNonemptyServedContent(t *testing.T) {
	for _, tc := range []struct {
		name    string
		version int
		status  int
		hash    string
		valid   bool
	}{
		{"served current proof", artifactProofVersion, 200, strings.Repeat("a", 64), true},
		{"empty current proof", artifactProofVersion, 200, emptyBodySHA256, false},
		{"uppercase empty digest", artifactProofVersion, 200, strings.ToUpper(emptyBodySHA256), false},
		{"no-content current proof", artifactProofVersion, 204, strings.Repeat("a", 64), false},
		{"reset-content current proof", artifactProofVersion, 205, strings.Repeat("a", 64), false},
		{"stored v2 empty response", 2, 200, emptyBodySHA256, true},
		{"stored v2 no-content response", 2, 204, emptyBodySHA256, true},
		{"stored v2 unserved response", 2, 404, emptyBodySHA256, false},
		{"stored v1 empty response", 1, 200, emptyBodySHA256, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			finding := newVersionedFinding(tc.version, "sensitive-public-artifact", "https://app.test/app.js.map",
				ports.DASTObservation{Method: "GET", Status: tc.status, BodySHA256: tc.hash, HeadersCaptured: true},
				"public_artifact", nil, "source_map_path")
			if err := NewEvaluator().VerifyProof(finding.Proof); (err == nil) != tc.valid {
				t.Fatalf("proof validity=%v want=%v: %v", err == nil, tc.valid, err)
			}
		})
	}
}

func TestStoredV2ArtifactProofRemainsVerifiable(t *testing.T) {
	// Emitted by the base evaluator for an empty 200 source-map response.
	const stored = `{
		"check_id": "sensitive-public-artifact",
		"version": 2,
		"normalized_endpoint": "https://app.test/empty.js.map",
		"observation": {
			"method": "GET",
			"status": 200,
			"body_sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
			"headers_captured": true,
			"signature": "public_artifact",
			"predicate_tokens": ["source_map_path"]
		},
		"hash": "7418f381f26c5eea57171ed665a46526546f1ee5835cd5455c72e39a470169dc"
	}`
	var proof ports.DASTProof
	if err := json.Unmarshal([]byte(stored), &proof); err != nil {
		t.Fatal(err)
	}
	if err := NewEvaluator().VerifyProof(proof); err != nil {
		t.Fatalf("stored v2 artifact proof must remain verifiable: %v", err)
	}
}

func TestArtifactProofVersionIsBoundToHash(t *testing.T) {
	endpoint := "https://app.test/app.js.map"
	finding := newFinding("sensitive-public-artifact", endpoint,
		ports.DASTObservation{Method: "GET", Status: 200, BodySHA256: strings.Repeat("a", 64)},
		"public_artifact", nil, "source_map_path")
	proof := finding.Proof
	evaluator := NewEvaluator()
	if err := evaluator.VerifyProof(proof); err != nil {
		t.Fatalf("new artifact proof must verify: %v", err)
	}
	proof.Version = 2
	if err := evaluator.VerifyProof(proof); err == nil {
		t.Fatal("changing an artifact proof's version must invalidate its hash")
	}
}

func TestConfiguredAuthMarkerRequiresExactHeaderName(t *testing.T) {
	for _, tc := range []struct {
		header string
		want   bool
	}{
		{"X-Synapse-Auth-Weakness", true},
		{"x-synapse-auth-weakness: configured", true},
		{"X-Synapse-Auth-Weakness-Other: configured", false},
		{"X-Other: x-synapse-auth-weakness", false},
	} {
		t.Run(tc.header, func(t *testing.T) {
			fired := firedChecks(t, observed("https://app.test/login", 200, true, "", tc.header))
			if fired["auth-configured-weakness"] != tc.want {
				t.Fatalf("header %q configured weakness=%v want=%v", tc.header, fired["auth-configured-weakness"], tc.want)
			}
		})
	}
}

// TestHSTSStatusTokensKeepTheMissingHeaderPredicate pins that the helper's HSTS state tokens
// change only what a report can read, not when the missing-header check fires.
func TestHSTSStatusTokensKeepTheMissingHeaderPredicate(t *testing.T) {
	for _, tc := range []struct {
		header string
		want   bool
	}{
		{"strict-transport-security: valid", false},
		{"strict-transport-security: disabled", false},
		{"strict-transport-security: malformed", false},
		{"strict-transport-security", false},
		{"x-frame-options: deny", true},
	} {
		fired := firedChecks(t, observed("https://app.test/h", 200, true, "", tc.header))
		if fired["security-headers"] != tc.want {
			t.Fatalf("security-headers fired = %v, want %v for %q", fired["security-headers"], tc.want, tc.header)
		}
	}
}
