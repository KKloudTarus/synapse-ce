package httpapi

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/domain/sbom"
	scauc "github.com/KKloudTarus/synapse-ce/internal/usecase/sca"
)

type spdx23Wire struct {
	CreationInfo struct {
		Creators []string `json:"creators"`
		Comment  string   `json:"comment"`
	} `json:"creationInfo"`
	Packages      *[]struct{ SPDXID, Name string } `json:"packages"`
	Relationships *[]struct {
		SPDXElementID      string `json:"spdxElementId"`
		RelationshipType   string `json:"relationshipType"`
		RelatedSPDXElement string `json:"relatedSpdxElement"`
	} `json:"relationships"`
}

func exportSPDX23(t *testing.T, result scauc.ScanResult) spdx23Wire {
	t.Helper()
	data, err := json.Marshal(result)
	if err != nil {
		t.Fatal(err)
	}
	rt := newCodeQualityRouter(t, scanResultsFake{data: data})
	req := httptest.NewRequest(http.MethodGet, "/api/v1/engagements/eng-1/export/spdx?version=2.3", nil)
	req.SetPathValue("id", "eng-1")
	rec := httptest.NewRecorder()
	rt.exportSPDX(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
	}
	var got spdx23Wire
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got.Packages == nil || got.Relationships == nil {
		t.Fatalf("packages and relationships must be arrays: %s", rec.Body.String())
	}
	return got
}

func TestExportSPDX23EmptyInventoryIsValid(t *testing.T) {
	got := exportSPDX23(t, scauc.ScanResult{Target: "app", SBOM: &sbom.SBOM{Source: "ownsbom"}})
	if len(*got.Packages) != 1 || (*got.Packages)[0].Name != "app" {
		t.Fatalf("packages = %+v, want only the project", *got.Packages)
	}
	rels := *got.Relationships
	if len(rels) != 1 || rels[0].RelationshipType != "DESCRIBES" || rels[0].RelatedSPDXElement != (*got.Packages)[0].SPDXID {
		t.Fatalf("relationships = %+v, want the document describing the project", rels)
	}
	if !slices.Equal(got.CreationInfo.Creators, []string{"Tool: synapse"}) {
		t.Fatalf("creators = %q", got.CreationInfo.Creators)
	}
}

func TestExportSPDX23MarksDirectDependenciesAndProducer(t *testing.T) {
	got := exportSPDX23(t, scauc.ScanResult{Target: "app", SBOM: &sbom.SBOM{
		Source: "syft", GeneratorVersion: "1.18.1",
		Components: []sbom.Component{
			{Name: "direct", Version: "1", PURL: "pkg:npm/direct@1", Location: "/w/package-lock.json"},
			{Name: "transitive", Version: "1", PURL: "pkg:npm/transitive@1", Location: "/w/package-lock.json"},
		},
		Dependencies: []sbom.Dependency{
			{Ref: "app-root", ProjectRoot: true, DependsOn: []string{"pkg:npm/direct@1"}},
			{Ref: "pkg:npm/direct@1", DependsOn: []string{"pkg:npm/transitive@1"}},
		},
	}})
	names := map[string]string{}
	for _, pkg := range *got.Packages {
		names[pkg.SPDXID] = pkg.Name
	}
	var dependsOn []string
	for _, rel := range *got.Relationships {
		if rel.RelationshipType == "DEPENDS_ON" {
			dependsOn = append(dependsOn, names[rel.SPDXElementID]+" -> "+names[rel.RelatedSPDXElement])
		}
	}
	slices.Sort(dependsOn)
	if want := []string{"app -> direct", "direct -> transitive"}; !slices.Equal(dependsOn, want) {
		t.Fatalf("DEPENDS_ON = %v, want %v", dependsOn, want)
	}
	if want := []string{"Tool: synapse", "Tool: syft-1.18.1"}; !slices.Equal(got.CreationInfo.Creators, want) {
		t.Fatalf("creators = %q, want %q", got.CreationInfo.Creators, want)
	}
	if got.CreationInfo.Comment != "" {
		t.Fatalf("a graph with project rows needs no comment, got %q", got.CreationInfo.Comment)
	}
}
