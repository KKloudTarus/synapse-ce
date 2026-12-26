package dastchecks

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

// TestArtifactProofRejectsHeadBodyClaim pins that a version-3 source-map proof claiming a body
// carried by a HEAD response fails verification, matching Evaluate, while a consistent GET proof
// and the legacy v2 path-only-empty and v1 records still verify.
func TestArtifactProofRejectsHeadBodyClaim(t *testing.T) {
	served := strings.Repeat("a", 64)
	const endpoint = "https://app.test/app.js.map"
	fixtures := []struct {
		id         string
		family     string
		consistent bool
		proof      ports.DASTProof
	}{
		{"v3-head-body", "v3-head", false, sealedProof(3, "sensitive-public-artifact", endpoint, "HEAD", 200, served, true, "public_artifact", nil, "source_map_path")},
		{"v3-get-body", "v3-get", true, sealedProof(3, "sensitive-public-artifact", endpoint, "GET", 200, served, true, "public_artifact", nil, "source_map_path")},
		{"v2-path-only-empty", "v2-legacy", true, sealedProof(2, "sensitive-public-artifact", endpoint, "GET", 200, emptyBodySHA256, true, "public_artifact", nil, "source_map_path")},
		{"v1-unknown-capture", "v1-legacy", true, sealedProof(1, "sensitive-public-artifact", endpoint, "GET", 200, served, false, "public_artifact", nil, "source_map_path")},
	}
	type tally struct{ accepted, rejected int }
	const repetitions = 3
	runs := make([]map[string]tally, repetitions)
	records := make([]map[string]string, repetitions)
	for rep := range repetitions {
		runs[rep] = map[string]tally{}
		records[rep] = map[string]string{}
		evaluator := NewEvaluator()
		for _, fx := range fixtures {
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
				if !errors.Is(err, shared.ErrValidation) {
					t.Fatalf("rep %d %s: rejection must be shared.ErrValidation, got %v", rep, fx.id, err)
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
			records[rep][fx.id] = string(again)
		}
	}
	want := map[string]tally{
		"v3-head":   {accepted: 0, rejected: 1},
		"v3-get":    {accepted: 1, rejected: 0},
		"v2-legacy": {accepted: 1, rejected: 0},
		"v1-legacy": {accepted: 1, rejected: 0},
	}
	for rep := range runs {
		for family, w := range want {
			if runs[rep][family] != w {
				t.Errorf("rep %d family %s: accepted/rejected=%d/%d want %d/%d", rep, family, runs[rep][family].accepted, runs[rep][family].rejected, w.accepted, w.rejected)
			}
		}
		if rep > 0 {
			for id, record := range records[rep] {
				if record != records[0][id] {
					t.Errorf("rep %d %s: stored record differs from rep 0", rep, id)
				}
			}
		}
	}
}
