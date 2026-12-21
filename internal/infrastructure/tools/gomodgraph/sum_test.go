package gomodgraph

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/domain/sbom"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

const (
	sumOld = "h1:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU="
	sumNew = "h1:LCa0ykoHnAnN0YO0amhOKjgsoKD3k+8Mw3Ct4hT5Ioc="
)

// The checksum follows the selected version: a raised minimum drops the declared version's checksum and
// takes the selected one, a module added by selection gets its own, and a replaced module gets none.
func TestSelectedVersionCarriesItsOwnContentChecksum(t *testing.T) {
	dir := t.TempDir()
	gomod := "module app\n\nrequire shared v1.0.0\n\nreplace other => ../other\n"
	gosum := "shared v1.0.0 " + sumOld + "\nshared v1.1.0 " + sumNew + "\nparent v1.0.0 " + sumOld + "\nother v1.0.0 " + sumNew + "\n"
	for file, content := range map[string]string{"go.mod": gomod, "go.sum": gosum} {
		if err := os.WriteFile(filepath.Join(dir, file), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	declared := sbom.Component{Name: "shared", Version: "v1.0.0", PURL: "pkg:golang/shared@v1.0.0", Location: filepath.Join(dir, "go.mod"),
		GoModule: &sbom.GoModule{Requirement: "v1.0.0", ContentH1: sumOld}}
	doc := &sbom.SBOM{Components: []sbom.Component{declared}}
	fr := &fakeRunner{list: "app\nshared v1.1.0\nparent v1.0.0\nother v1.0.0\n", result: ports.ToolResult{Stdout: []byte("app shared@v1.0.0\napp parent@v1.0.0\napp other@v1.0.0\nparent@v1.0.0 shared@v1.1.0\n")}}
	if _, err := New("").WithRunner(fr).ResolveEdges(t.Context(), dir, doc); err != nil {
		t.Fatal(err)
	}
	if doc.GoModuleGraph != sbom.GoGraphComplete || len(doc.Components) != 3 {
		t.Fatalf("graph status or selection changed: %s %+v", doc.GoModuleGraph, doc.Components)
	}
	want := map[string]sbom.GoModule{
		"pkg:golang/shared@v1.1.0": {Requirement: "v1.0.0", Selected: true, ContentH1: sumNew},
		"pkg:golang/parent@v1.0.0": {Selected: true, ContentH1: sumOld},
		"pkg:golang/other@v1.0.0":  {Selected: true},
	}
	for _, c := range doc.Components {
		if c.GoModule == nil || *c.GoModule != want[c.PURL] {
			t.Errorf("%s: got %+v, want %+v", c.PURL, c.GoModule, want[c.PURL])
		}
	}
}
