package sca

import (
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/domain/sbom"
)

func TestCycloneDXGoContentChecksumIsAPropertyNotAHash(t *testing.T) {
	const h1 = "h1:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU="
	for _, tc := range []struct {
		name string
		mod  *sbom.GoModule
		want []cdxOutProperty
	}{
		{"recorded checksum", &sbom.GoModule{Selected: true, ContentH1: h1}, []cdxOutProperty{
			{Name: "synapse:go:module-content-h1", Value: h1},
			{Name: "synapse:go:module-content-h1:source", Value: "go.sum (recorded, not verified)"},
		}},
		{"versioned replacement names its effective module", &sbom.GoModule{Selected: true, ContentH1: h1, ContentModule: "example.org/fork@v1.0.1"}, []cdxOutProperty{
			{Name: "synapse:go:module-content-h1", Value: h1},
			{Name: "synapse:go:module-content-h1:source", Value: "go.sum (recorded, not verified)"},
			{Name: "synapse:go:module-content-h1:module", Value: "example.org/fork@v1.0.1"},
		}},
		{"unknown checksum stays absent", &sbom.GoModule{Selected: true}, nil},
		{"module without checksum stays absent", &sbom.GoModule{Selected: true, ContentModule: "example.org/fork@v1.0.1"}, nil},
		{"non-Go component", nil, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := sbom.Component{Name: "m", Version: "v1.0.0", PURL: "pkg:golang/m@v1.0.0", GoModule: tc.mod}
			if got := cdxProperties(c); !slices.Equal(got, tc.want) {
				t.Fatalf("properties = %+v, want %+v", got, tc.want)
			}
			if len(c.Checksums) != 0 {
				t.Fatal("a module content checksum must never become an artifact digest")
			}
		})
	}
}

func TestCycloneDXGoModuleContentAndBinaryEvidenceBothPreserved(t *testing.T) {
	const h1 = "h1:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU="
	const module = "example.org/fork@v1.0.1"
	path := filepath.Join(t.TempDir(), "bin", "tool")
	doc := &sbom.SBOM{Components: []sbom.Component{{
		Name: "example.org/forked", Version: "v1.0.0", PURL: "pkg:golang/example.org/forked@v1.0.0",
		GoModule: &sbom.GoModule{Selected: true, ContentH1: h1, ContentModule: module},
	}}}
	extra := []sbom.Component{{
		Name: "example.org/forked", Version: "v1.0.0", PURL: "pkg:golang/example.org/forked@v1.0.0",
		Locations:           []string{path},
		GoBinaryOccurrences: []sbom.GoBinaryOccurrence{{Location: path, ExecutableSHA256: "api", ModuleH1: h1}},
	}}
	if added := mergeComponents(doc, extra); added != 0 || len(doc.Components) != 1 {
		t.Fatalf("merge added=%d components=%+v", added, doc.Components)
	}
	c := doc.Components[0]
	props := cdxProperties(c)
	for _, want := range []cdxOutProperty{
		{Name: "synapse:go:module-content-h1", Value: h1},
		{Name: "synapse:go:module-content-h1:source", Value: "go.sum (recorded, not verified)"},
		{Name: "synapse:go:module-content-h1:module", Value: module},
	} {
		if !slices.Contains(props, want) {
			t.Errorf("properties %+v missing %+v", props, want)
		}
	}
	var binaries []string
	for _, property := range props {
		if property.Name == "synapse:go:binary" {
			binaries = append(binaries, property.Value)
		}
	}
	if len(binaries) != 1 || !strings.Contains(binaries[0], path) || !strings.Contains(binaries[0], h1) {
		t.Errorf("binary properties = %v, want one occurrence for %s", binaries, path)
	}
	if !c.GoModule.Selected || c.GoModule.ContentH1 != h1 || c.GoModule.ContentModule != module {
		t.Errorf("module metadata changed: %+v", c.GoModule)
	}
}
