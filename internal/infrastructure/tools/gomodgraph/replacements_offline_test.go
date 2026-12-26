package gomodgraph

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/mod/sumdb/dirhash"

	"github.com/KKloudTarus/synapse-ce/internal/domain/sbom"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/tools/ownsbom"
)

func offlineContentSum(name, version string) string {
	sum := sha256.Sum256([]byte(name + "@" + version))
	return "h1:" + base64.StdEncoding.EncodeToString(sum[:])
}

// TestOfflineBuildListReplacements exercises the real go list -m and go mod graph output for a raised
// minimum, a versioned replacement, a local replacement and a /go.mod-only entry together, using a local
// metadata cache and no network.
func TestOfflineBuildListReplacements(t *testing.T) {
	work := t.TempDir()
	root, local, cache := filepath.Join(work, "app"), filepath.Join(work, "local"), t.TempDir()
	t.Setenv("GOMODCACHE", cache)
	t.Setenv("GOPRIVATE", "example.org")
	t.Setenv("GONOPROXY", "example.org")
	write := func(file, contents string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(file), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(file, []byte(contents), 0600); err != nil {
			t.Fatal(err)
		}
	}
	const manifest = `module example.org/app

go 1.16

require (
	example.org/pinned v1.0.0
	example.org/parent v1.0.0
	example.org/raiser v1.0.0
	example.org/forked v1.0.0
	example.org/local v1.0.0
	example.org/manifestonly v1.0.0 // indirect
)

replace example.org/forked v1.0.0 => example.org/fork v1.0.1
replace example.org/local => ../local
`
	write(filepath.Join(root, "go.mod"), manifest)
	write(filepath.Join(local, "go.mod"), "module example.org/local\n\ngo 1.16\n")
	releases := []struct{ name, version, require string }{
		{"pinned", "v1.0.0", ""},
		{"parent", "v1.0.0", "require example.org/shared v1.0.0"},
		{"raiser", "v1.0.0", "require example.org/shared v1.1.0"},
		{"shared", "v1.0.0", ""},
		{"shared", "v1.1.0", "require example.org/leaf v1.0.0"},
		{"leaf", "v1.0.0", ""},
		{"fork", "v1.0.1", ""},
		{"manifestonly", "v1.0.0", ""},
	}
	var sums strings.Builder
	for _, release := range releases {
		mod := "module example.org/" + release.name + "\n\ngo 1.16\n\n" + release.require + "\n"
		prefix := filepath.Join(cache, "cache", "download", "example.org", release.name, "@v", release.version)
		write(prefix+".mod", mod)
		write(prefix+".info", fmt.Sprintf(`{"Version":%q,"Time":"2021-03-04T00:00:00Z"}`, release.version))
		modSum, err := dirhash.Hash1([]string{"go.mod"}, func(string) (io.ReadCloser, error) {
			return io.NopCloser(strings.NewReader(mod)), nil
		})
		if err != nil {
			t.Fatal(err)
		}
		fmt.Fprintf(&sums, "example.org/%s %s/go.mod %s\n", release.name, release.version, modSum)
	}
	for _, release := range []struct{ name, version string }{
		{"pinned", "v1.0.0"},
		{"parent", "v1.0.0"},
		{"raiser", "v1.0.0"},
		{"shared", "v1.0.0"},
		{"shared", "v1.1.0"},
		{"leaf", "v1.0.0"},
		{"forked", "v1.0.0"},
		{"fork", "v1.0.1"},
		{"local", "v1.0.0"},
	} {
		fmt.Fprintf(&sums, "example.org/%s %s %s\n", release.name, release.version, offlineContentSum(release.name, release.version))
	}
	write(filepath.Join(root, "go.sum"), sums.String())

	reg, err := ownsbom.New(ownsbom.GoMod{})
	if err != nil {
		t.Fatal(err)
	}
	doc, err := reg.Generate(context.Background(), root)
	if err != nil {
		t.Fatal(err)
	}
	n, err := New("go").ResolveEdges(t.Context(), root, doc)
	if err != nil {
		t.Fatal(err)
	}
	if n != 3 || doc.GoModuleGraph != sbom.GoGraphComplete {
		t.Fatalf("resolved %d edges, graph %q, want 3 and complete", n, doc.GoModuleGraph)
	}
	want := map[string]sbom.GoModule{
		"pkg:golang/example.org/pinned@v1.0.0":       {Requirement: "v1.0.0", Selected: true, ContentH1: offlineContentSum("pinned", "v1.0.0")},
		"pkg:golang/example.org/parent@v1.0.0":       {Requirement: "v1.0.0", Selected: true, ContentH1: offlineContentSum("parent", "v1.0.0")},
		"pkg:golang/example.org/raiser@v1.0.0":       {Requirement: "v1.0.0", Selected: true, ContentH1: offlineContentSum("raiser", "v1.0.0")},
		"pkg:golang/example.org/shared@v1.1.0":       {Selected: true, ContentH1: offlineContentSum("shared", "v1.1.0")},
		"pkg:golang/example.org/leaf@v1.0.0":         {Selected: true, ContentH1: offlineContentSum("leaf", "v1.0.0")},
		"pkg:golang/example.org/forked@v1.0.0":       {Requirement: "v1.0.0", Selected: true, ContentH1: offlineContentSum("fork", "v1.0.1"), ContentModule: "example.org/fork@v1.0.1"},
		"pkg:golang/example.org/local@v1.0.0":        {Requirement: "v1.0.0", Selected: true},
		"pkg:golang/example.org/manifestonly@v1.0.0": {Requirement: "v1.0.0", Indirect: true, Selected: true},
	}
	assertSelectedContent(t, doc, want)
}
