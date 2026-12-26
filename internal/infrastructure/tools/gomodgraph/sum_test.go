package gomodgraph

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/domain/sbom"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

const (
	sumOld   = "h1:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU="
	sumNew   = "h1:LCa0ykoHnAnN0YO0amhOKjgsoKD3k+8Mw3Ct4hT5Ioc="
	sumThird = "h1:ypeBEsobvcr6wjGzmiPcTaeG7/gUfE5yuYB3ha/uSVc="
)

func writeModuleFiles(t *testing.T, dir, gomod, gosum string) {
	t.Helper()
	for name, content := range map[string]string{"go.mod": gomod, "go.sum": gosum} {
		if content == "" {
			continue
		}
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

func assertSelectedContent(t *testing.T, doc *sbom.SBOM, want map[string]sbom.GoModule) {
	t.Helper()
	if doc.GoModuleGraph != sbom.GoGraphComplete || len(doc.Components) != len(want) {
		t.Fatalf("graph status or selection changed: %s %+v", doc.GoModuleGraph, doc.Components)
	}
	for _, c := range doc.Components {
		expected, ok := want[c.PURL]
		if !ok || c.GoModule == nil || *c.GoModule != expected {
			t.Errorf("%s: got %+v, want %+v", c.PURL, c.GoModule, expected)
		}
	}
}

// The checksum follows the selected version: a raised minimum drops the declared version's checksum and
// takes the selected one, a module added by selection gets its own, and a replaced module gets none.
func TestSelectedVersionCarriesItsOwnContentChecksum(t *testing.T) {
	dir := t.TempDir()
	gomod := "module app\n\nrequire shared v1.0.0\n\nreplace other => ../other\n"
	gosum := "shared v1.0.0 " + sumOld + "\nshared v1.1.0 " + sumNew + "\nparent v1.0.0 " + sumOld + "\nother v1.0.0 " + sumNew + "\n"
	writeModuleFiles(t, dir, gomod, gosum)
	declared := sbom.Component{Name: "shared", Version: "v1.0.0", PURL: "pkg:golang/shared@v1.0.0", Location: filepath.Join(dir, "go.mod"),
		GoModule: &sbom.GoModule{Requirement: "v1.0.0", ContentH1: sumOld}}
	doc := &sbom.SBOM{Components: []sbom.Component{declared}}
	fr := &fakeRunner{list: "app\nshared v1.1.0\nparent v1.0.0\nother v1.0.0\t../other\t\n", result: ports.ToolResult{Stdout: []byte("app shared@v1.0.0\napp parent@v1.0.0\napp other@v1.0.0\nparent@v1.0.0 shared@v1.1.0\n")}}
	if _, err := New("").WithRunner(fr).ResolveEdges(t.Context(), dir, doc); err != nil {
		t.Fatal(err)
	}
	assertSelectedContent(t, doc, map[string]sbom.GoModule{
		"pkg:golang/shared@v1.1.0": {Requirement: "v1.0.0", Selected: true, ContentH1: sumNew},
		"pkg:golang/parent@v1.0.0": {Selected: true, ContentH1: sumOld},
		"pkg:golang/other@v1.0.0":  {Selected: true},
	})
}

func TestVersionedReplacementRootAndTransitive(t *testing.T) {
	dir := t.TempDir()
	gomod := `module app

require (
	example.org/root v1.0.0
	example.org/transitive v1.0.0
)

replace example.org/root v1.0.0 => example.org/fork v1.0.1
replace example.org/transitive v1.0.0 => example.org/transfork v1.0.2
`
	gosum := "example.org/root v1.0.0 " + sumOld + "\nexample.org/transitive v1.0.0 " + sumOld +
		"\nexample.org/fork v1.0.1 " + sumNew + "\nexample.org/transfork v1.0.2 " + sumThird + "\n"
	writeModuleFiles(t, dir, gomod, gosum)
	declared := func(name string) sbom.Component {
		return sbom.Component{Name: name, Version: "v1.0.0", PURL: "pkg:golang/" + name + "@v1.0.0", Location: filepath.Join(dir, "go.mod"),
			GoModule: &sbom.GoModule{Requirement: "v1.0.0"}}
	}
	doc := &sbom.SBOM{Components: []sbom.Component{declared("example.org/root"), declared("example.org/transitive")}}
	fr := &fakeRunner{list: "app\nexample.org/root v1.0.0\texample.org/fork\tv1.0.1\nexample.org/transitive v1.0.0\texample.org/transfork\tv1.0.2\n"}
	if _, err := New("").WithRunner(fr).ResolveEdges(t.Context(), dir, doc); err != nil {
		t.Fatal(err)
	}
	assertSelectedContent(t, doc, map[string]sbom.GoModule{
		"pkg:golang/example.org/root@v1.0.0":       {Requirement: "v1.0.0", Selected: true, ContentH1: sumNew, ContentModule: "example.org/fork@v1.0.1"},
		"pkg:golang/example.org/transitive@v1.0.0": {Requirement: "v1.0.0", Selected: true, ContentH1: sumThird, ContentModule: "example.org/transfork@v1.0.2"},
	})
}

func TestRaisedMinimumEscapesVersionSpecificReplacement(t *testing.T) {
	dir := t.TempDir()
	gomod := "module app\n\nrequire example.org/shared v1.0.0\n\nreplace example.org/shared v1.0.0 => example.org/fork v1.0.1\n"
	gosum := "example.org/shared v1.0.0 " + sumOld + "\nexample.org/shared v1.1.0 " + sumNew + "\nexample.org/fork v1.0.1 " + sumThird + "\n"
	writeModuleFiles(t, dir, gomod, gosum)
	declared := sbom.Component{Name: "example.org/shared", Version: "v1.0.0", PURL: "pkg:golang/example.org/shared@v1.0.0", Location: filepath.Join(dir, "go.mod"),
		GoModule: &sbom.GoModule{Requirement: "v1.0.0", ContentH1: sumThird, ContentModule: "example.org/fork@v1.0.1"}}
	doc := &sbom.SBOM{Components: []sbom.Component{declared}}
	fr := &fakeRunner{list: "app\nexample.org/shared v1.1.0\n"}
	if _, err := New("").WithRunner(fr).ResolveEdges(t.Context(), dir, doc); err != nil {
		t.Fatal(err)
	}
	assertSelectedContent(t, doc, map[string]sbom.GoModule{
		"pkg:golang/example.org/shared@v1.1.0": {Requirement: "v1.0.0", Selected: true, ContentH1: sumNew},
	})
}

func TestRaisedMinimumKeepsUnversionedReplacement(t *testing.T) {
	dir := t.TempDir()
	gomod := "module app\n\nrequire example.org/shared v1.0.0\n\nreplace example.org/shared => example.org/fork v1.0.1\n"
	gosum := "example.org/fork v1.0.1 " + sumNew + "\n"
	writeModuleFiles(t, dir, gomod, gosum)
	declared := sbom.Component{Name: "example.org/shared", Version: "v1.0.0", PURL: "pkg:golang/example.org/shared@v1.0.0", Location: filepath.Join(dir, "go.mod"),
		GoModule: &sbom.GoModule{Requirement: "v1.0.0", ContentH1: sumOld}}
	doc := &sbom.SBOM{Components: []sbom.Component{declared}}
	fr := &fakeRunner{list: "app\nexample.org/shared v1.1.0\texample.org/fork\tv1.0.1\n"}
	if _, err := New("").WithRunner(fr).ResolveEdges(t.Context(), dir, doc); err != nil {
		t.Fatal(err)
	}
	assertSelectedContent(t, doc, map[string]sbom.GoModule{
		"pkg:golang/example.org/shared@v1.1.0": {Requirement: "v1.0.0", Selected: true, ContentH1: sumNew, ContentModule: "example.org/fork@v1.0.1"},
	})
}

func TestLocalReplacementWithSpacesClearsContent(t *testing.T) {
	dir := t.TempDir()
	gomod := "module app\n\nrequire example.org/other v1.0.0\n\nreplace example.org/other => \"../my v1.0.0\"\n"
	gosum := "example.org/other v1.0.0 " + sumOld + "\n"
	writeModuleFiles(t, dir, gomod, gosum)
	declared := sbom.Component{Name: "example.org/other", Version: "v1.0.0", PURL: "pkg:golang/example.org/other@v1.0.0", Location: filepath.Join(dir, "go.mod"),
		GoModule: &sbom.GoModule{Requirement: "v1.0.0", ContentH1: sumOld, ContentModule: "example.org/fork@v1.0.1"}}
	doc := &sbom.SBOM{Components: []sbom.Component{declared}}
	fr := &fakeRunner{list: "app\nexample.org/other v1.0.0\t../my v1.0.0\t\n"}
	if _, err := New("").WithRunner(fr).ResolveEdges(t.Context(), dir, doc); err != nil {
		t.Fatal(err)
	}
	assertSelectedContent(t, doc, map[string]sbom.GoModule{
		"pkg:golang/example.org/other@v1.0.0": {Requirement: "v1.0.0", Selected: true},
	})
}

func TestVersionedReplacementWithoutTargetSumStaysUnknown(t *testing.T) {
	dir := t.TempDir()
	gomod := "module app\n\nrequire example.org/other v1.0.0\n\nreplace example.org/other v1.0.0 => example.org/fork v1.0.1\n"
	gosum := "example.org/other v1.0.0 " + sumOld + "\n"
	writeModuleFiles(t, dir, gomod, gosum)
	declared := sbom.Component{Name: "example.org/other", Version: "v1.0.0", PURL: "pkg:golang/example.org/other@v1.0.0", Location: filepath.Join(dir, "go.mod"),
		GoModule: &sbom.GoModule{Requirement: "v1.0.0", ContentH1: sumOld, ContentModule: "example.org/fork@v1.0.1"}}
	doc := &sbom.SBOM{Components: []sbom.Component{declared}}
	fr := &fakeRunner{list: "app\nexample.org/other v1.0.0\texample.org/fork\tv1.0.1\n"}
	if _, err := New("").WithRunner(fr).ResolveEdges(t.Context(), dir, doc); err != nil {
		t.Fatal(err)
	}
	assertSelectedContent(t, doc, map[string]sbom.GoModule{
		"pkg:golang/example.org/other@v1.0.0": {Requirement: "v1.0.0", Selected: true},
	})
}
