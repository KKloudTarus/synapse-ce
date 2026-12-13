package sca

import (
	"bytes"
	"encoding/json"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/sbom"
)

func TestCycloneDXDeclaredEvidenceRoundTrip(t *testing.T) {
	input, err := os.ReadFile("testdata/component-evidence.cdx.json")
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := parseCycloneDX(input)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range parsed.Components {
		if c.Location != "" || len(c.Locations) != 0 || c.SHA1 != "" || len(c.Checksums) != 0 || sbom.HasChecksum(c) {
			t.Fatalf("supplied evidence became a local observation on %s", c.PURL)
		}
	}

	// A stored result has only the normalized component fields, never the original BOM bytes.
	data, err := json.Marshal(parsed.Components)
	if err != nil {
		t.Fatal(err)
	}
	doc := &sbom.SBOM{Dependencies: parsed.Dependencies}
	if err := json.Unmarshal(data, &doc.Components); err != nil {
		t.Fatal(err)
	}
	created := time.Unix(100, 0).UTC()
	export := func() []byte {
		t.Helper()
		out, err := MarshalCycloneDX(doc, parsed.TargetRef, created)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	out := export()
	if !bytes.Equal(out, export()) {
		t.Fatal("fixed-time export changed")
	}

	// Compare the submitted and emitted JSON independently of the import and export types.
	type assertion struct {
		PURL     string              `json:"purl"`
		Hashes   []map[string]string `json:"hashes"`
		Evidence map[string]any      `json:"evidence"`
	}
	byPackage := func(data []byte) map[string]assertion {
		t.Helper()
		var bom struct {
			Components []assertion `json:"components"`
		}
		if err := json.Unmarshal(data, &bom); err != nil {
			t.Fatal(err)
		}
		items := make(map[string]assertion)
		for _, c := range bom.Components {
			if _, duplicate := items[c.PURL]; duplicate || c.PURL == "" {
				t.Fatalf("unexpected PURL %q", c.PURL)
			}
			items[c.PURL] = c
		}
		return items
	}
	want, got := byPackage(input), byPackage(out)
	// The fixture repeats the first path on stem. Its other locations are distinct.
	want["pkg:npm/stem@1"].Evidence["occurrences"] = []any{
		map[string]any{"location": "one/stem.bundle"},
		map[string]any{"location": "two/stem.bundle"},
	}
	if len(got) != len(want) {
		t.Fatalf("got %d components, want %d", len(got), len(want))
	}
	for purl, expected := range want {
		if !reflect.DeepEqual(got[purl], expected) {
			t.Errorf("%s assertions = %+v, want %+v", purl, got[purl], expected)
		}
	}
}

func TestCycloneDXDeclaredEvidenceLegacyAndInvalid(t *testing.T) {
	digest := strings.Repeat("b", 64)
	for _, tc := range []struct {
		spec, fields    string
		hashes, methods int
	}{
		{"1.4", `"hashes":[{"alg":"SHA-256","content":"` + digest + `"}]`, 1, 0},
		{"1.5", `"evidence":{"identity":{"field":"name","methods":[{"technique":"filename","confidence":0}]}}`, 0, 1},
		{"1.6", `"hashes":[{"alg":"other","content":"` + digest + `"},{"alg":"SHA_256","content":"` + digest + `"},{"alg":"SHA-512","content":"` + digest + `"}]`, 0, 0},
		{"1.6", `"evidence":{"identity":[{"field":"name","methods":[{"technique":"filename"},{"technique":"other","confidence":1.5},{"technique":"bogus","confidence":0.5}]}]}`, 0, 0},
	} {
		input := []byte(`{"bomFormat":"CycloneDX","specVersion":"` + tc.spec + `","components":[{"name":"seed",` + tc.fields + `}]}`)
		comps, err := ParseCycloneDXComponents(input)
		if err != nil {
			t.Fatal(err)
		}
		out := buildCycloneDX(&sbom.SBOM{Components: comps}, "seed", time.Time{}).Components[0]
		methods := 0
		if out.Evidence != nil {
			for _, identity := range out.Evidence.Identity {
				methods += len(identity.Methods)
			}
		}
		if len(out.Hashes) != tc.hashes || methods != tc.methods {
			t.Errorf("spec %s, %s: got %d hashes and %d methods, want %d and %d", tc.spec, tc.fields, len(out.Hashes), methods, tc.hashes, tc.methods)
		}
	}
}

func TestCycloneDXDeclaredDigests(t *testing.T) {
	for _, tc := range []struct {
		algorithm, canonical string
		digits               int
	}{
		{"MD5", "MD5", 32}, {"SHA-1", "SHA1", 40},
		{"SHA-256", "SHA256", 64}, {"SHA-384", "SHA384", 96}, {"SHA-512", "SHA512", 128},
		{"SHA3-256", "SHA3-256", 64}, {"SHA3-384", "SHA3-384", 96}, {"SHA3-512", "SHA3-512", 128},
		{"BLAKE2b-256", "BLAKE2b-256", 64}, {"BLAKE2b-384", "BLAKE2b-384", 96}, {"BLAKE2b-512", "BLAKE2b-512", 128},
	} {
		digest := strings.Repeat("Ab", tc.digits/2)
		data := []byte(`{"bomFormat":"CycloneDX","specVersion":"1.6","components":[null,{"name":"seed","hashes":[{"alg":"` + tc.algorithm + `","content":"` + digest + `"}]}]}`)
		comps, err := ParseCycloneDXComponents(data)
		if err != nil || len(comps) != 1 {
			t.Fatalf("%s components = %d, error = %v", tc.algorithm, len(comps), err)
		}
		ev := comps[0].DeclaredEvidence
		if ev == nil || len(ev.Hashes) != 1 || ev.Hashes[0] != (sbom.Checksum{Algorithm: tc.canonical, Value: digest}) {
			t.Errorf("%s declaration = %+v", tc.algorithm, ev)
		}
		out := buildCycloneDX(&sbom.SBOM{Components: comps}, "garden", time.Time{}).Components[0]
		if len(out.Hashes) != 1 || out.Hashes[0].Alg != tc.algorithm || out.Hashes[0].Content != digest || out.Evidence != nil {
			t.Errorf("%s hash-only component = %+v", tc.algorithm, out)
		}
	}
}
