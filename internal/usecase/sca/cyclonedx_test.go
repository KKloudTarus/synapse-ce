package sca

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/sbom"
)

func cdxFixtureSBOM() *sbom.SBOM {
	return &sbom.SBOM{
		Components: []sbom.Component{
			{
				Name: "gin", Version: "v1.9.1", PURL: "pkg:golang/github.com/gin-gonic/gin@v1.9.1",
				Licenses:  []sbom.License{{SPDXID: "MIT"}},
				Checksums: []sbom.Checksum{{Algorithm: "SHA256", Value: strings.Repeat("a", 64)}},
			},
			{
				Name: "log4j-core", Version: "2.14.1", PURL: "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1",
				Licenses: []sbom.License{{Name: "Acme Source License"}},
				SHA1:     strings.Repeat("b", 40),
			},
		},
		Dependencies: []sbom.Dependency{
			{Ref: "pkg:golang/github.com/gin-gonic/gin@v1.9.1", DependsOn: []string{"pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1"}},
		},
	}
}

func TestBuildCycloneDXDeterministicAndValid(t *testing.T) {
	created := time.Date(2026, 7, 7, 0, 0, 0, 0, time.UTC)
	d := buildCycloneDX(cdxFixtureSBOM(), "github.com/org/repo", created)

	if d.BOMFormat != "CycloneDX" || d.SpecVersion != "1.6" || d.Version != 1 {
		t.Errorf("doc header = %q/%q/%d, want CycloneDX/1.6/1", d.BOMFormat, d.SpecVersion, d.Version)
	}
	if d.Metadata.Timestamp != "2026-07-07T00:00:00Z" {
		t.Errorf("timestamp = %q, want the scan time (never time.Now)", d.Metadata.Timestamp)
	}
	if d.Metadata.Component == nil || d.Metadata.Component.Name != "github.com/org/repo" {
		t.Errorf("metadata.component must name the scan target, got %+v", d.Metadata.Component)
	}
	if len(d.Metadata.Tools.Components) != 1 || d.Metadata.Tools.Components[0].Name != "synapse" {
		t.Errorf("metadata.tools should list synapse, got %+v", d.Metadata.Tools)
	}
	// Components sorted by name: gin before log4j-core.
	if len(d.Components) != 2 || d.Components[0].Name != "gin" || d.Components[1].Name != "log4j-core" {
		t.Fatalf("want [gin, log4j-core] sorted, got %+v", d.Components)
	}
	gin := d.Components[0]
	if gin.BOMRef != "pkg:golang/github.com/gin-gonic/gin@v1.9.1" || gin.PURL != gin.BOMRef {
		t.Errorf("gin bom-ref should be its PURL, got %q", gin.BOMRef)
	}
	if gin.Supplier == nil || gin.Supplier.Name == "" {
		t.Errorf("gin supplier should be derived from the PURL namespace, got %+v", gin.Supplier)
	}
	if len(gin.Licenses) != 1 || gin.Licenses[0].License == nil || gin.Licenses[0].License.ID != "MIT" {
		t.Errorf("gin license should be SPDX id MIT, got %+v", gin.Licenses)
	}
	if len(gin.Hashes) != 1 || gin.Hashes[0].Alg != "SHA-256" || gin.Hashes[0].Content != strings.Repeat("a", 64) {
		t.Errorf("gin hash should be SHA-256, got %+v", gin.Hashes)
	}
	log4j := d.Components[1]
	if len(log4j.Licenses) != 1 || log4j.Licenses[0].License == nil || log4j.Licenses[0].License.Name != "Acme Source License" {
		t.Errorf("log4j free-text license should be a name, got %+v", log4j.Licenses)
	}
	if len(log4j.Hashes) != 1 || log4j.Hashes[0].Alg != "SHA-1" {
		t.Errorf("log4j legacy SHA1 should render as SHA-1, got %+v", log4j.Hashes)
	}
	// Dependency edge maps by bom-ref (PURL) and drops nothing (both endpoints exist).
	if len(d.Dependencies) != 1 || d.Dependencies[0].Ref != "pkg:golang/github.com/gin-gonic/gin@v1.9.1" ||
		len(d.Dependencies[0].DependsOn) != 1 || d.Dependencies[0].DependsOn[0] != "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1" {
		t.Errorf("dependency edge should map gin -> log4j by bom-ref, got %+v", d.Dependencies)
	}

	// Deterministic: same input -> byte-identical output.
	a, _ := json.Marshal(buildCycloneDX(cdxFixtureSBOM(), "github.com/org/repo", created))
	b, _ := json.Marshal(buildCycloneDX(cdxFixtureSBOM(), "github.com/org/repo", created))
	if string(a) != string(b) {
		t.Error("buildCycloneDX must be deterministic")
	}
}

func TestCDXDanglingDependencyEdgeDropped(t *testing.T) {
	doc := &sbom.SBOM{
		Components:   []sbom.Component{{Name: "a", Version: "1", PURL: "pkg:npm/a@1"}},
		Dependencies: []sbom.Dependency{{Ref: "pkg:npm/a@1", DependsOn: []string{"pkg:npm/ghost@9"}}},
	}
	d := buildCycloneDX(doc, "t", time.Unix(0, 0).UTC())
	// The edge's target has no component, so dependsOn is emptied (no dangling bom-ref).
	if len(d.Dependencies) != 1 || len(d.Dependencies[0].DependsOn) != 0 {
		t.Errorf("an edge to a missing component must be dropped, got %+v", d.Dependencies)
	}
}

func TestCDXDependenciesUseSynthesizedRefsForComponentsWithoutPURL(t *testing.T) {
	doc := &sbom.SBOM{
		Components:   []sbom.Component{{Name: "root", Version: "1"}, {Name: "leaf", Version: "2"}},
		Dependencies: []sbom.Dependency{{Ref: "root@1", DependsOn: []string{"leaf@2"}}},
	}
	d := buildCycloneDX(doc, "t", time.Unix(0, 0).UTC())
	if len(d.Components) != 2 || len(d.Dependencies) != 1 || len(d.Dependencies[0].DependsOn) != 1 {
		t.Fatalf("non-PURL dependency edge was dropped: components=%+v dependencies=%+v", d.Components, d.Dependencies)
	}
	refs := map[string]string{}
	for _, component := range d.Components {
		refs[component.Name] = component.BOMRef
	}
	if d.Dependencies[0].Ref != refs["root"] || d.Dependencies[0].DependsOn[0] != refs["leaf"] {
		t.Fatalf("dependency refs = %+v, component refs = %+v", d.Dependencies[0], refs)
	}
}

func TestCDXEvidenceScopeAndProperties(t *testing.T) {
	doc := &sbom.SBOM{Components: []sbom.Component{
		{Name: "prod", Version: "1", PURL: "pkg:npm/prod@1", Scope: sbom.ScopeProduction, Location: "package.json", Reachability: sbom.ReachabilityReachable},
		{Name: "dev", Version: "1", PURL: "pkg:npm/dev@1", Scope: sbom.ScopeDevelopment, Location: "package.json"},
		{Name: "testdep", Version: "1", PURL: "pkg:npm/testdep@1", Scope: sbom.ScopeTest},
		{Name: "bare", Version: "1", PURL: "pkg:npm/bare@1"},                                                                   // no scope / no location
		{Name: "imglib", Version: "1", PURL: "pkg:deb/debian/imglib@1", Location: "/usr/lib/imglib.so", LayerID: "sha256:abc"}, // image-layer component
	}}
	d := buildCycloneDX(doc, "t", time.Unix(0, 0).UTC())
	by := map[string]cdxOutComponent{}
	for _, c := range d.Components {
		by[c.Name] = c
	}
	// production -> required, with an occurrence + purl identity (manifest-analysis) and a reachability property.
	prod := by["prod"]
	if prod.Scope != "required" {
		t.Errorf("prod scope = %q, want required", prod.Scope)
	}
	if prod.Evidence == nil || len(prod.Evidence.Occurrences) != 1 || prod.Evidence.Occurrences[0].Location != "package.json" {
		t.Fatalf("prod occurrences = %+v", prod.Evidence)
	}
	if len(prod.Evidence.Identity) != 1 || prod.Evidence.Identity[0].Field != "purl" || len(prod.Evidence.Identity[0].Methods) != 1 {
		t.Fatalf("prod identity = %+v", prod.Evidence.Identity)
	}
	method := prod.Evidence.Identity[0].Methods[0]
	if method.Technique != "manifest-analysis" || method.Confidence == nil || *method.Confidence != 1 || method.Value == nil || *method.Value != prod.PURL {
		t.Errorf("prod method = %+v", method)
	}
	if len(prod.Properties) != 1 || prod.Properties[0].Name != "synapse:reachability" || prod.Properties[0].Value != "reachable" {
		t.Errorf("prod properties = %+v", prod.Properties)
	}
	// development and background(test) both -> excluded (non-shipping).
	if by["dev"].Scope != "excluded" {
		t.Errorf("dev scope = %q, want excluded", by["dev"].Scope)
	}
	if by["testdep"].Scope != "excluded" {
		t.Errorf("test scope = %q, want excluded", by["testdep"].Scope)
	}
	// bare: unknown scope is not asserted, and no Location -> no evidence.
	if by["bare"].Scope != "" {
		t.Errorf("bare scope should be omitted, got %q", by["bare"].Scope)
	}
	if by["bare"].Evidence != nil || len(by["bare"].Properties) != 0 {
		t.Errorf("bare (no location, no reachability) should have no evidence/properties, got %+v / %+v", by["bare"].Evidence, by["bare"].Properties)
	}
	// image-layer component: keeps the occurrence fact but makes NO manifest-analysis identity claim.
	img := by["imglib"]
	if img.Evidence == nil || len(img.Evidence.Occurrences) != 1 || img.Evidence.Occurrences[0].Location != "/usr/lib/imglib.so" {
		t.Fatalf("imglib should keep its occurrence, got %+v", img.Evidence)
	}
	if len(img.Evidence.Identity) != 0 {
		t.Errorf("an image-layer component (LayerID set) must not claim manifest-analysis identity, got %+v", img.Evidence.Identity)
	}
}

func TestCDXHashesAlgorithmMapping(t *testing.T) {
	c := sbom.Component{Checksums: []sbom.Checksum{
		{Algorithm: "sha-256", Value: strings.Repeat("a", 64)},       // -> SHA-256 (hyphenated, normalized input)
		{Algorithm: "SHA3-256", Value: strings.Repeat("b", 64)},      // -> SHA3-256
		{Algorithm: "SHA224", Value: strings.Repeat("c", 56)},        // dropped: no CycloneDX enum value
		{Algorithm: "ADLER32", Value: strings.Repeat("d", 8)},        // dropped
		{Algorithm: "MD5", Value: strings.Repeat("e", 32)},           // -> MD5
		{Algorithm: "SHA512", Value: strings.Repeat("A", 86) + "=="}, // base64 SRI -> SHA-512, hex content
	}}
	h := cdxHashes(c)
	var algs []string
	for _, x := range h {
		algs = append(algs, x.Alg)
	}
	want := []string{"MD5", "SHA-256", "SHA-512", "SHA3-256"} // sorted; SHA224 + ADLER32 dropped
	if strings.Join(algs, ",") != strings.Join(want, ",") {
		t.Errorf("cdx hash algs = %v, want %v", algs, want)
	}
	for _, x := range h {
		if x.Alg == "SHA-512" && x.Content != strings.Repeat("00", 64) {
			t.Errorf("base64 SRI must decode to lowercase hex, got %q", x.Content)
		}
	}
}
