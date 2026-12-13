package gomodgraph

import (
	"context"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"golang.org/x/mod/sumdb/dirhash"

	"github.com/KKloudTarus/synapse-ce/internal/domain/sbom"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/tools/ownsbom"
)

// A pre-pruning module graph exposes the stale shared@v1.0.0 requirements too.
// The cache contains no source or executable code, only Go release metadata.
func TestOfflineBuildList(t *testing.T) {
	root, cache := t.TempDir(), t.TempDir()
	t.Setenv("GOMODCACHE", cache)
	t.Setenv("GOPRIVATE", "example.org")
	t.Setenv("GONOPROXY", "example.org")
	t.Setenv("GOFLAGS", "-mod=vendor")
	write := func(file, contents string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(file), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(file, []byte(contents), 0600); err != nil {
			t.Fatal(err)
		}
	}
	const manifest = "module example.org/app\n\ngo 1.16\n\nrequire (\n\texample.org/left v1.0.0\n\texample.org/right v1.0.0\n\texample.org/isolated v1.0.0 // indirect\n)\n"
	write(filepath.Join(root, "go.mod"), manifest)
	var sums strings.Builder
	for _, release := range []struct{ name, version, require string }{
		{"left", "v1.0.0", "require example.org/shared v1.0.0"},
		{"right", "v1.0.0", "require example.org/shared v1.1.0"},
		{"isolated", "v1.0.0", ""},
		{"shared", "v1.0.0", "require example.org/isolated v1.0.0"},
		{"shared", "v1.1.0", "require example.org/leaf v1.0.0"},
		{"leaf", "v1.0.0", ""},
	} {
		prefix := filepath.Join(cache, "cache", "download", "example.org", release.name, "@v", release.version)
		mod := "module example.org/" + release.name + "\n\ngo 1.16\n\n" + release.require + "\n"
		write(prefix+".mod", mod)
		write(prefix+".info", fmt.Sprintf("{\"Version\":%q,\"Time\":\"2021-03-04T00:00:00Z\"}", release.version))
		sum, err := dirhash.Hash1([]string{"go.mod"}, func(string) (io.ReadCloser, error) { return io.NopCloser(strings.NewReader(mod)), nil })
		if err != nil {
			t.Fatal(err)
		}
		fmt.Fprintf(&sums, "example.org/%s %s/go.mod %s\n", release.name, release.version, sum)
	}
	write(filepath.Join(root, "go.sum"), sums.String())
	reg, err := ownsbom.New(ownsbom.GoMod{})
	if err != nil {
		t.Fatal(err)
	}
	generate := func() *sbom.SBOM {
		t.Helper()
		doc, err := reg.Generate(context.Background(), root)
		if err != nil {
			t.Fatal(err)
		}
		return doc
	}
	doc := generate()
	if doc.GoModuleGraph != sbom.GoGraphManifestOnly || len(doc.Components) != 3 {
		t.Fatalf("expected unverified manifest: %+v", doc)
	}
	resolver := New("go")
	n, err := resolver.ResolveEdges(context.Background(), root, doc)
	if err != nil || n != 3 || len(doc.Components) != 5 || doc.GoModuleGraph != sbom.GoGraphComplete {
		t.Fatalf("resolved %d edges in %d components, want 3 in 5: %v", n, len(doc.Components), err)
	}
	const (
		prefix   = "pkg:golang/example.org/"
		left     = prefix + "left@v1.0.0"
		right    = prefix + "right@v1.0.0"
		shared   = prefix + "shared@v1.1.0"
		leaf     = prefix + "leaf@v1.0.0"
		isolated = prefix + "isolated@v1.0.0"
	)
	versions := map[string]bool{left: true, right: true, shared: true, leaf: true, isolated: true}
	for _, c := range doc.Components {
		if !versions[c.PURL] || c.PURL != "pkg:golang/"+c.Name+"@"+c.Version {
			t.Fatalf("unexpected selection: %+v", c)
		}
		declared := c.PURL != shared && c.PURL != leaf
		if c.GoModule == nil || !c.GoModule.Selected || (c.GoModule.Requirement != "") != declared || c.GoModule.Indirect != (c.PURL == isolated) || (!declared && (c.Scope != sbom.ScopeUnknown || c.Location != "")) {
			t.Fatalf("incorrect requirement or build evidence: %+v %+v", c, c.GoModule)
		}
		delete(versions, c.PURL)
	}
	edges := map[[2]string]string{}
	for _, d := range doc.Dependencies {
		for _, to := range d.DependsOn {
			edges[[2]string{d.Ref, to}] = d.RequestedRanges[to]
		}
	}
	want := map[[2]string]string{{left, shared}: "v1.0.0", {right, shared}: "v1.1.0", {shared, leaf}: "v1.0.0"}
	if !maps.Equal(edges, want) {
		t.Fatalf("selected pairs and declared minima = %v, want %v", edges, want)
	}
	// Compare all reachable directed pairs including both two-hop paths.
	paths := map[[2]string]int{}
	for edge := range edges {
		paths[edge] = 1
		for next := range edges {
			if next[0] == edge[1] {
				paths[[2]string{edge[0], next[1]}] = 2
			}
		}
	}
	if !maps.Equal(paths, map[[2]string]int{{left, shared}: 1, {right, shared}: 1, {shared, leaf}: 1, {left, leaf}: 2, {right, leaf}: 2}) {
		t.Fatalf("unexpected paths: %v", paths)
	}
	if n, err := resolver.ResolveEdges(t.Context(), root, doc); err != nil || n != 0 || len(doc.Components) != 5 || len(doc.Dependencies) != 3 {
		t.Fatalf("repeat resolution: %d, %v, %+v", n, err, doc)
	}
	if err := os.Remove(filepath.Join(cache, "cache", "download", "example.org", "shared", "@v", "v1.1.0.mod")); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ bin, want string }{{"go", sbom.GoGraphIncomplete}, {filepath.Join(root, "missing-go"), sbom.GoGraphUnavailable}} {
		doc := generate()
		if n, err := New(tc.bin).ResolveEdges(t.Context(), root, doc); err == nil || n != 0 || len(doc.Dependencies) != 0 || doc.GoModuleGraph != tc.want || !reflect.DeepEqual(doc.Components, generate().Components) {
			t.Fatalf("want %s with manifest only, got %d %v %+v", tc.want, n, err, doc)
		}
	}
	for _, file := range []string{"go.mod", "go.sum"} {
		data, err := os.ReadFile(filepath.Join(root, file))
		if err != nil || string(data) != map[string]string{"go.mod": manifest, "go.sum": sums.String()}[file] {
			t.Fatalf("%s changed: %v", file, err)
		}
	}
	write(filepath.Join(root, "go.mod"), "module example.org/app\n\ngo 1.16\n\nrequire example.org/isolated v1.0.0\n")
	doc = generate()
	if n, err := resolver.ResolveEdges(t.Context(), root, doc); err != nil || n != 0 || doc.GoModuleGraph != sbom.GoGraphComplete || len(doc.Components) != 1 {
		t.Fatalf("verified empty graph: %d, %v, %+v", n, err, doc)
	}
	write(filepath.Join(root, "go.mod"), "module example.org/app\n\ngo 1.16\n")
	doc = generate()
	if n, err := resolver.ResolveEdges(t.Context(), root, doc); err != nil || n != 0 || doc.GoModuleGraph != sbom.GoGraphComplete || len(doc.Components) != 0 {
		t.Fatalf("dependency-free graph: %d, %v, %+v", n, err, doc)
	}
}
