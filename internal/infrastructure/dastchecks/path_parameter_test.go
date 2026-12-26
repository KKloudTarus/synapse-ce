package dastchecks

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

func TestPassiveProofDropsPathParameters(t *testing.T) {
	evaluator := NewEvaluator()
	findings, err := evaluator.Evaluate([]ports.DASTObservation{{
		Method: "GET", URL: "http://app.test/a;jsessionid=INERTSECRET", Status: 200, BodySHA256: strings.Repeat("a", 64), HeadersCaptured: true,
	}}, nil)
	if err != nil || len(findings) != 1 {
		t.Fatalf("findings=%+v err=%v", findings, err)
	}
	raw, err := json.Marshal(findings)
	if err != nil {
		t.Fatal(err)
	}
	if findings[0].Endpoint != "http://app.test/a" || strings.Contains(string(raw), "INERTSECRET") {
		t.Fatalf("finding kept the path parameter: %s", raw)
	}
	if err := evaluator.VerifyProof(findings[0].Proof); err != nil {
		t.Fatal(err)
	}
	// A proof sealed while endpoints still kept their parameters must verify unchanged.
	stored := newFinding("security-headers", "http://app.test/a;jsessionid=INERTSECRET",
		ports.DASTObservation{Method: "GET", Status: 200, BodySHA256: strings.Repeat("a", 64), HeadersCaptured: true}, "missing:strict-transport-security", nil)
	if err := evaluator.VerifyProof(stored.Proof); err != nil {
		t.Fatalf("stored proof no longer verifies: %v", err)
	}
}

// An encoded semicolon in a file name is not a parameter, so it must not hide a published source map.
func TestSourceMapFindingWithSemicolonInURL(t *testing.T) {
	evaluator := NewEvaluator()
	for raw, want := range map[string]string{
		"https://app.test/dl/report%3Bv2.js.map":                         "https://app.test/dl/report%3Bv2.js.map",
		"https://app.test/dl/report%3Bv2.js.map;jsessionid=INERTSECRET":  "https://app.test/dl/report%3Bv2.js.map",
		"https://app.test/app.js.map%3Bjsessionid%3DINERTSECRET?v=INERT": "https://app.test/app.js.map",
		"https://app.test/js/app;v=INERT.js.map":                         "https://app.test/js/app;%5BREDACTED%5D.map",
		"https://app.test/js/app%3Bv=INERT.JS.MAP":                       "https://app.test/js/app;%5BREDACTED%5D.map",
	} {
		findings, err := evaluator.Evaluate([]ports.DASTObservation{{
			Method: "GET", URL: raw, Status: 200, BodySHA256: strings.Repeat("a", 64), BodyExcerpt: `{"version":3,"mappings":"AA"}`,
		}}, []string{"sensitive-public-artifact"})
		if err != nil || len(findings) != 1 || findings[0].Endpoint != want {
			t.Fatalf("%s: findings=%+v err=%v, want endpoint %s", raw, findings, err, want)
		}
		if err := evaluator.VerifyProof(findings[0].Proof); err != nil {
			t.Fatalf("%s: %v", raw, err)
		}
	}
}
