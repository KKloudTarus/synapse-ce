package sca

import (
	"context"
	"path/filepath"
	"reflect"
	"slices"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/domain/sbom"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

type imageModuleProducer struct {
	identifiedGenerator
	module sbom.Component
}

func (g *imageModuleProducer) Generate(_ context.Context, dir string) (*sbom.SBOM, error) {
	g.generated++
	return &sbom.SBOM{TargetRef: dir, Components: []sbom.Component{g.module}}, nil
}

func TestGoBinaryMergeKeepsProducerEvidenceAndModuleCase(t *testing.T) {
	const module = "example.org/Shared"
	const purl = "pkg:golang/" + module + "@v1.0.0"
	dir := t.TempDir()
	gen := &imageModuleProducer{identifiedGenerator: identifiedGenerator{identity: "image/1"}, module: sbom.Component{
		Name: module, Version: "v1.0.0", PURL: purl,
		Location: "/app/go.mod", Locations: []string{"/app/other/go.mod", "/bin/tool"},
		LayerID: "sha256:producer", Supplier: "publisher", Scope: sbom.ScopeProduction,
		Licenses: []sbom.License{{SPDXID: "MIT"}}, Checksums: []sbom.Checksum{{Algorithm: "SHA256", Value: "module-artifact"}},
	}}
	svc := identityService(gen, newRecordingCache())
	for _, cached := range []bool{false, true} {
		doc, hit, err := svc.loadOrGenerateSBOM(t.Context(), dir)
		if err != nil || hit != cached || gen.generated != 1 {
			t.Fatalf("cache=%v, generated=%d, err=%v", hit, gen.generated, err)
		}
		if len(doc.Components[0].GoBinaryOccurrences) != 0 {
			t.Fatal("installed observations leaked into the producer cache")
		}
		root := t.TempDir()
		ws := &ports.Workspace{RootFS: root, RootFSLayers: map[string]string{"bin/tool": "sha256:tool", "bin0": "sha256:worker", "other": "sha256:other"}}
		observation := func(name, rel, hash string) sbom.Component {
			path := filepath.Join(root, rel)
			return sbom.Component{Name: name, Version: "v1.0.0", PURL: "pkg:golang/" + name + "@v1.0.0", Location: path, Locations: []string{path},
				GoBinaryOccurrences: []sbom.GoBinaryOccurrence{{Location: path, ExecutableSHA256: hash, ModuleH1: "sum-" + hash}}}
		}
		api := observation(module, "bin/tool", "api")
		extra := []sbom.Component{observation(module, "bin0", "worker"), api, api, observation("example.org/shared", "other", "other")}
		added := mergeComponents(doc, extra)
		stampOwnedLayerIDs(ws, doc)
		stampOwnedLayerIDs(ws, doc)
		c := doc.Components[0]
		want := []sbom.GoBinaryOccurrence{
			{Location: "/bin/tool", LayerID: "sha256:tool", ExecutableSHA256: "api", ModuleH1: "sum-api"},
			{Location: "/bin0", LayerID: "sha256:worker", ExecutableSHA256: "worker", ModuleH1: "sum-worker"},
		}
		locs := []string{"/app/go.mod", "/app/other/go.mod", "/bin/tool", "/bin0"}
		if !slices.Equal(c.GoBinaryOccurrences, want) || !slices.Equal(c.Locations, locs) {
			t.Errorf("cache hit %v: files=%+v, locations=%q", hit, c.GoBinaryOccurrences, c.Locations)
		}
		if c.Location != gen.module.Location || c.LayerID != gen.module.LayerID || c.Supplier != gen.module.Supplier || !reflect.DeepEqual(c.Licenses, gen.module.Licenses) || !reflect.DeepEqual(c.Checksums, gen.module.Checksums) {
			t.Errorf("producer metadata changed: %+v", c)
		}
		var exported []string
		for _, item := range cdxEvidence(c).Occurrences {
			exported = append(exported, item.Location)
		}
		if !slices.Equal(exported, locs) || len(cdxProperties(c)) != 2 {
			t.Errorf("CycloneDX locations=%q, properties=%v", exported, cdxProperties(c))
		}
		if added != 1 || len(doc.Components) != 2 || doc.Components[1].PURL != "pkg:golang/example.org/shared@v1.0.0" || len(doc.Components[1].GoBinaryOccurrences) != 1 || doc.Components[1].GoBinaryOccurrences[0].ExecutableSHA256 != "other" {
			t.Errorf("distinct Go module paths were merged: added=%d, components=%+v", added, doc.Components)
		}
	}
}

func TestGoBinaryMergeSeparatesDeclaredEvidence(t *testing.T) {
	supplied := sbom.Component{Name: "example.org/m", Version: "v1", PURL: "pkg:golang/example.org/m@v1", DeclaredEvidence: &sbom.DeclaredEvidence{Locations: []string{"/client/tool"}}}
	observed := sbom.Component{Name: supplied.Name, Version: supplied.Version, PURL: supplied.PURL, Location: "/bin/tool", GoBinaryOccurrences: []sbom.GoBinaryOccurrence{{Location: "/bin/tool", ExecutableSHA256: "local"}}}
	doc := &sbom.SBOM{Components: []sbom.Component{supplied}}
	mergeComponents(doc, []sbom.Component{observed})
	if len(doc.Components) != 1 || !reflect.DeepEqual(doc.Components[0], supplied) || len(cdxProperties(doc.Components[0])) != 0 {
		t.Fatalf("import mixed with local observations: %+v", doc.Components)
	}
}
