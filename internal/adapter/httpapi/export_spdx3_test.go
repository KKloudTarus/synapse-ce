package httpapi

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/domain/sbom"
	scauc "github.com/KKloudTarus/synapse-ce/internal/usecase/sca"
)

func exportSPDXBody(t *testing.T, data []byte, query string) []byte {
	t.Helper()
	rt := newCodeQualityRouter(t, scanResultsFake{data: data})
	req := httptest.NewRequest(http.MethodGet, "/api/v1/engagements/eng-1/export/spdx"+query, nil)
	req.SetPathValue("id", "eng-1")
	rec := httptest.NewRecorder()
	rt.exportSPDX(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
	}
	return rec.Body.Bytes()
}

// TestExportSPDXDefaultCarriesEdgesAndLicenses exports one stored npm scan through the API both ways: the
// default (SPDX 3.0.1) must carry the dependency edges and licenses the SPDX 2.3 export carries.
func TestExportSPDXDefaultCarriesEdgesAndLicenses(t *testing.T) {
	data, err := json.Marshal(scauc.ScanResult{Target: "web", SBOM: &sbom.SBOM{
		Components: []sbom.Component{
			{Name: "web", Version: "1.0.0", PURL: "pkg:npm/web@1.0.0", Licenses: []sbom.License{{SPDXID: "MIT", Category: sbom.LicensePermissive}}},
			{Name: "react", Version: "18.2.0", PURL: "pkg:npm/react@18.2.0", Licenses: []sbom.License{{SPDXID: "MIT", Category: sbom.LicensePermissive}}},
			{Name: "loose-envify", Version: "1.4.0", PURL: "pkg:npm/loose-envify@1.4.0", Licenses: []sbom.License{{SPDXID: "MIT", Category: sbom.LicensePermissive}}},
			{Name: "js-tokens", Version: "4.0.0", PURL: "pkg:npm/js-tokens@4.0.0", Licenses: []sbom.License{{SPDXID: "MIT", Category: sbom.LicensePermissive}}},
			{Name: "vitest", Version: "1.6.0", PURL: "pkg:npm/vitest@1.6.0", Licenses: []sbom.License{{SPDXID: "MIT", Category: sbom.LicensePermissive}}},
			{Name: "fsevents", Version: "2.3.3", PURL: "pkg:npm/fsevents@2.3.3", Licenses: []sbom.License{{SPDXID: "MIT", Category: sbom.LicensePermissive}}},
			{Name: "typescript", Version: "5.4.0", PURL: "pkg:npm/typescript@5.4.0", Licenses: []sbom.License{{SPDXID: "Apache-2.0", Category: sbom.LicensePermissive}}},
			{Name: "left-pad", Version: "1.3.0", PURL: "pkg:npm/left-pad@1.3.0", Licenses: []sbom.License{{SPDXID: "WTFPL", Category: sbom.LicensePermissive}}},
			{Name: "mystery", Version: "0.1.0", PURL: "pkg:npm/mystery@0.1.0"},
		},
		Dependencies: []sbom.Dependency{
			{Ref: "pkg:npm/web@1.0.0", DependsOn: []string{"pkg:npm/react@18.2.0", "pkg:npm/left-pad@1.3.0", "pkg:npm/mystery@0.1.0"}},
			{Ref: "pkg:npm/web@1.0.0", Scope: sbom.ScopeDevelopment, DependsOn: []string{"pkg:npm/vitest@1.6.0", "pkg:npm/typescript@5.4.0"}},
			{Ref: "pkg:npm/react@18.2.0", DependsOn: []string{"pkg:npm/loose-envify@1.4.0"}},
			{Ref: "pkg:npm/loose-envify@1.4.0", DependsOn: []string{"pkg:npm/js-tokens@4.0.0"}},
			{Ref: "pkg:npm/vitest@1.6.0", Optional: true, DependsOn: []string{"pkg:npm/fsevents@2.3.3"}},
		},
	}})
	if err != nil {
		t.Fatal(err)
	}

	var doc23 struct {
		Packages []struct {
			LicenseDeclared string `json:"licenseDeclared"`
		} `json:"packages"`
		Relationships []struct {
			From             string `json:"spdxElementId"`
			RelationshipType string `json:"relationshipType"`
			To               string `json:"relatedSpdxElement"`
		} `json:"relationships"`
	}
	if err := json.Unmarshal(exportSPDXBody(t, data, "?version=2.3"), &doc23); err != nil {
		t.Fatal(err)
	}
	edges23, licenses23 := 0, 0
	// SPDX 2.3 also describes the scanned project and links it to every package; the 3.0.1 export has no
	// project package yet, so only edges between inventoried components are compared.
	for _, r := range doc23.Relationships {
		if r.RelationshipType == "DESCRIBES" || strings.HasPrefix(r.From, "SPDXRef-Project-") || strings.HasPrefix(r.To, "SPDXRef-Project-") {
			continue
		}
		edges23++
	}
	for _, p := range doc23.Packages {
		if p.LicenseDeclared != "NOASSERTION" {
			licenses23++
		}
	}

	var doc3 struct {
		Context string `json:"@context"`
		Graph   []struct {
			Type              string   `json:"type"`
			RelationshipType  string   `json:"relationshipType"`
			Scope             string   `json:"scope"`
			To                []string `json:"to"`
			LicenseExpression string   `json:"simplelicensing_licenseExpression"`
		} `json:"@graph"`
	}
	if err := json.Unmarshal(exportSPDXBody(t, data, ""), &doc3); err != nil {
		t.Fatal(err)
	}
	if doc3.Context != "https://spdx.org/rdf/3.0.1/spdx-context.jsonld" {
		t.Fatalf("default export is not SPDX 3.0.1: @context = %q", doc3.Context)
	}
	edges3, licenses3, development, optional := 0, 0, 0, 0
	expressions := map[string]bool{}
	for _, n := range doc3.Graph {
		switch {
		case n.Type == "simplelicensing_LicenseExpression":
			expressions[n.LicenseExpression] = true
		case n.RelationshipType == "hasDeclaredLicense":
			licenses3++
		case n.RelationshipType == "contains":
		case n.Type == "Relationship" || n.Type == "LifecycleScopedRelationship":
			edges3++
			if n.Scope == "development" {
				development++
			}
			if n.RelationshipType == "hasOptionalDependency" {
				optional++
			}
		}
	}
	// 3 runtime edges from web, 2 development, react and loose-envify each 1, and 1 optional.
	if edges23 != 8 || edges3 != edges23 {
		t.Fatalf("dependency edges: SPDX 3.0.1 = %d, SPDX 2.3 = %d, want 8 each", edges3, edges23)
	}
	if development != 2 || optional != 1 {
		t.Fatalf("SPDX 3.0.1 has %d development and %d optional edges, want 2 and 1", development, optional)
	}
	if licenses23 != 8 || licenses3 != licenses23 {
		t.Fatalf("licensed packages: SPDX 3.0.1 = %d, SPDX 2.3 = %d, want 8 each", licenses3, licenses23)
	}
	for _, want := range []string{"MIT", "Apache-2.0", "WTFPL"} {
		if !expressions[want] {
			t.Errorf("license expressions %v miss %s", expressions, want)
		}
	}
	if len(expressions) != 3 {
		t.Errorf("license expressions = %v, want one element per distinct expression", expressions)
	}
}
