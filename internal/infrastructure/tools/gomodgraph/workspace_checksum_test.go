package gomodgraph

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/domain/sbom"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

func TestWorkspaceChecksumFollowsSelectedVersion(t *testing.T) {
	dir := t.TempDir()
	writeModuleFiles(t, dir, "module app\nrequire example.org/a v1.0.0\n",
		"example.org/a v1.0.0 "+sumOld+"\nexample.org/a v1.1.0 "+sumOld+"\n"+
			"example.org/fork v1.2.0 "+sumNew+"\nexample.org/b v1.0.0 "+sumOld+"\n"+
			"example.org/c v1.0.0 "+sumThird+"\n")
	work := `go 1.22
use .
replace (
	example.org/a v1.1.0 => example.org/fork v1.2.0
	example.org/b => ./local
	example.org/c v0.9.0 => ./other
)
`
	if err := os.WriteFile(filepath.Join(dir, "go.work"), []byte(work), 0o600); err != nil {
		t.Fatal(err)
	}
	doc := &sbom.SBOM{Components: []sbom.Component{{
		Name: "example.org/a", Version: "v1.0.0", PURL: "pkg:golang/example.org/a@v1.0.0",
		Location: filepath.Join(dir, "go.mod"), GoModule: &sbom.GoModule{Requirement: "v1.0.0", ContentH1: sumOld},
	}}}
	fr := &fakeRunner{
		list:   "app\nexample.org/a v1.1.0\nexample.org/b v1.0.0\nexample.org/c v1.0.0\n",
		result: ports.ToolResult{Stdout: []byte("example.org/a@v1.1.0 example.org/b@v1.0.0\n")},
	}
	n, err := New("").WithRunner(fr).ResolveEdges(t.Context(), dir, doc)
	if err != nil || n != 1 {
		t.Fatalf("got %d edges, err %v", n, err)
	}
	assertSelectedContent(t, doc, map[string]sbom.GoModule{
		"pkg:golang/example.org/a@v1.1.0": {Requirement: "v1.0.0", Selected: true, ContentH1: sumNew, ContentModule: "example.org/fork@v1.2.0"},
		"pkg:golang/example.org/b@v1.0.0": {Selected: true},
		"pkg:golang/example.org/c@v1.0.0": {Selected: true, ContentH1: sumThird},
	})
}
