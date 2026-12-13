package sca

import (
	"bytes"
	"encoding/json"
	"os"
	"reflect"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/sbom"
)

func TestCycloneDXDeclaredChoicesRoundTrip(t *testing.T) {
	raw, err := os.ReadFile("testdata/cyclonedx-licenses.json")
	if err != nil {
		t.Fatal(err)
	}
	type component struct {
		PURL, Scope string
		Licenses    []struct {
			License    struct{ ID, Name, URL string }
			Expression string
		}
	}
	projection := func(t *testing.T, data []byte) map[string]component {
		t.Helper()
		var doc struct{ Components []component }
		if err := json.Unmarshal(data, &doc); err != nil {
			t.Fatal(err)
		}
		byPURL := make(map[string]component)
		for _, c := range doc.Components {
			if _, exists := byPURL[c.PURL]; exists || c.PURL == "" {
				t.Fatalf("missing or duplicate package identity %q", c.PURL)
			}
			byPURL[c.PURL] = c
		}
		return byPURL
	}
	want := projection(t, raw)
	choices, populated := 0, 0
	for _, c := range want {
		if len(c.Licenses) != 0 {
			populated++
		}
		choices += len(c.Licenses)
	}
	if len(want) != 16 || populated != 12 || choices != 14 {
		t.Fatal("incomplete license controls")
	}
	classification := map[string]string{
		"required": sbom.ScopeProduction, "excluded": sbom.ScopeDevelopment,
		"optional": sbom.ScopeUnknown, "": sbom.ScopeUnknown,
	}
	for _, version := range []string{"1.4", "1.5", "1.6"} {
		t.Run(version, func(t *testing.T) {
			source := bytes.Replace(raw, []byte(`"specVersion": "1.6"`), []byte(`"specVersion": "`+version+`"`), 1)
			parsed, err := parseCycloneDX(source)
			if err != nil {
				t.Fatal(err)
			}
			if parsed.SpecVersion != version || len(parsed.Components) != len(want) {
				t.Fatalf("parsed %s with %d components", parsed.SpecVersion, len(parsed.Components))
			}
			for _, c := range parsed.Components {
				w := want[c.PURL]
				if c.DeclaredScope != w.Scope || c.Scope != classification[w.Scope] {
					t.Errorf("%s: declared scope %q, classified %q", c.PURL, c.DeclaredScope, c.Scope)
				}
				if len(c.DeclaredLicenses) != len(w.Licenses) {
					t.Fatalf("%s: parsed %d choices, want %d", c.PURL, len(c.DeclaredLicenses), len(w.Licenses))
				}
				for i, d := range c.DeclaredLicenses {
					item := w.Licenses[i]
					if d.SPDXID != item.License.ID || d.Name != item.License.Name || d.URL != item.License.URL || d.Expression != item.Expression {
						t.Errorf("%s: choice %d = %+v, want %+v", c.PURL, i, d, item)
					}
				}
			}
			output, err := MarshalCycloneDX(&sbom.SBOM{Components: parsed.Components}, "fixture", time.Unix(0, 0).UTC())
			if err != nil {
				t.Fatal(err)
			}
			got := projection(t, output)
			if len(got) != len(want) {
				t.Fatalf("exported %d packages, want %d", len(got), len(want))
			}
			for key, c := range want {
				if !reflect.DeepEqual(got[key], c) {
					t.Errorf("exported %+v, want %+v", got[key], c)
				}
			}
		})
	}
}

func TestCycloneDXInvalidChoicesKeepLegacyFallback(t *testing.T) {
	raw := []byte(`{"bomFormat":"CycloneDX","specVersion":"1.6","components":[
		{"name":"mixed","scope":"unrecognized","licenses":[{"license":{"id":"MIT"}},{"expression":"MIT OR ISC"}]},
		{"name":"url-only","licenses":[{"license":{"url":"https://example.org/terms"}}]}
	]}`)
	comps, err := ParseCycloneDXComponents(raw)
	if err != nil {
		t.Fatal(err)
	}
	out := buildCycloneDX(&sbom.SBOM{Components: comps}, "fixture", time.Unix(0, 0).UTC())
	if len(out.Components) != 2 {
		t.Fatalf("exported %d components, want 2", len(out.Components))
	}
	mixed, url := out.Components[0], out.Components[1]
	if mixed.Scope != "" || len(mixed.Licenses) != 2 || mixed.Licenses[0].License == nil || mixed.Licenses[0].License.ID != "MIT" ||
		mixed.Licenses[1].License == nil || mixed.Licenses[1].License.Name != "MIT OR ISC" {
		t.Errorf("mixed choices or unknown scope: %+v", mixed)
	}
	if len(url.Licenses) != 1 || url.Licenses[0].License == nil || url.Licenses[0].License.Name != "https://example.org/terms" {
		t.Errorf("URL without ID or name: %+v", url)
	}
}
