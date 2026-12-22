package sca

import (
	"compress/gzip"
	"encoding/json"
	"os"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/domain/sbom"
)

// frozenOpenCodeInventory reads the frozen OpenCode graph kept with the sbom domain tests: 1,903 components
// and 3,893 directed pairs from OpenCode's bun.lock at c9ae89a3, as the producer at 8182c72e emitted them.
func frozenOpenCodeInventory(tb testing.TB) *sbom.SBOM {
	tb.Helper()
	f, err := os.Open("../../domain/sbom/testdata/frozen-opencode-graph.json.gz")
	if err != nil {
		tb.Fatal(err)
	}
	defer f.Close()
	zr, err := gzip.NewReader(f)
	if err != nil {
		tb.Fatal(err)
	}
	var file struct {
		Components []struct {
			Name    string `json:"name"`
			Version string `json:"version"`
			PURL    string `json:"purl"`
		} `json:"components"`
		Dependencies []struct {
			Ref       string   `json:"ref"`
			DependsOn []string `json:"depends_on"`
		} `json:"dependencies"`
	}
	if err := json.NewDecoder(zr).Decode(&file); err != nil {
		tb.Fatal(err)
	}
	doc := &sbom.SBOM{}
	for _, c := range file.Components {
		doc.Components = append(doc.Components, sbom.Component{Name: c.Name, Version: c.Version, PURL: c.PURL, Location: "bun.lock"})
	}
	for _, d := range file.Dependencies {
		doc.Dependencies = append(doc.Dependencies, sbom.Dependency{Ref: d.Ref, DependsOn: d.DependsOn})
	}
	if len(doc.Components) != 1903 {
		tb.Fatalf("frozen inventory has %d components, want 1903", len(doc.Components))
	}
	return doc
}

// BenchmarkFrozenOpenCodeLicenseAudit times dependency classification without paths, the component license
// audit pass, on the frozen OpenCode graph. Run one pass per fresh process with -test.benchtime=1x.
func BenchmarkFrozenOpenCodeLicenseAudit(b *testing.B) {
	doc := frozenOpenCodeInventory(b)
	b.ReportAllocs()
	for b.Loop() {
		if rows := buildComponentLicenseAudit(doc, nil); len(rows) != len(doc.Components) {
			b.Fatalf("audit rows = %d, want %d", len(rows), len(doc.Components))
		}
	}
}
