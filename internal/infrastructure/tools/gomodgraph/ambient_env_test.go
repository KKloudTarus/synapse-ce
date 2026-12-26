package gomodgraph

import (
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"golang.org/x/mod/sumdb/dirhash"

	"github.com/KKloudTarus/synapse-ce/internal/domain/sbom"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/tools/ownsbom"
)

// writeAmbientFixture writes a module that requires one dependency, whose own
// go.mod requires a second, plus an offline module cache holding both.
func writeAmbientFixture(t *testing.T) (root, cache string) {
	t.Helper()
	root, cache = t.TempDir(), t.TempDir()
	write := func(file, contents string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(file), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(file, []byte(contents), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(filepath.Join(root, "go.mod"), "module example.org/app\n\ngo 1.16\n\nrequire example.org/direct v1.0.0\n")
	var sums strings.Builder
	for _, release := range []struct{ name, require string }{
		{"direct", "require example.org/leaf v1.0.0"},
		{"leaf", ""},
	} {
		prefix := filepath.Join(cache, "cache", "download", "example.org", release.name, "@v", "v1.0.0")
		mod := "module example.org/" + release.name + "\n\ngo 1.16\n\n" + release.require + "\n"
		write(prefix+".mod", mod)
		write(prefix+".info", `{"Version":"v1.0.0","Time":"2021-03-04T00:00:00Z"}`)
		sum, err := dirhash.Hash1([]string{"go.mod"}, func(string) (io.ReadCloser, error) { return io.NopCloser(strings.NewReader(mod)), nil })
		if err != nil {
			t.Fatal(err)
		}
		fmt.Fprintf(&sums, "example.org/%s v1.0.0/go.mod %s\n", release.name, sum)
	}
	write(filepath.Join(root, "go.sum"), sums.String())
	return root, cache
}

func resolveAmbientFixture(t *testing.T, root string) (*sbom.SBOM, error) {
	t.Helper()
	reg, err := ownsbom.New(ownsbom.GoMod{})
	if err != nil {
		t.Fatal(err)
	}
	doc, err := reg.Generate(context.Background(), root)
	if err != nil {
		t.Fatal(err)
	}
	_, err = New("go").ResolveEdges(t.Context(), root, doc)
	return doc, err
}

// Ambient Go settings in the caller's environment must not fail the offline
// graph or change it: the resolver pins every setting that changes what
// `go list` and `go mod graph` report.
func TestAmbientGoSettingsCannotChangeTheGraph(t *testing.T) {
	root, cache := writeAmbientFixture(t)
	t.Setenv("GOMODCACHE", cache)
	for _, name := range []string{"GOEXPERIMENT", "GO111MODULE", "GOFLAGS", "GOWORK", "GOTOOLCHAIN", "GOPROXY"} {
		t.Setenv(name, "")
	}
	baseline, err := resolveAmbientFixture(t, root)
	if err != nil || baseline.GoModuleGraph != sbom.GoGraphComplete || len(baseline.Dependencies) == 0 {
		t.Fatalf("baseline graph: %v, %+v", err, baseline)
	}
	for _, tc := range []struct {
		name string
		env  map[string]string
	}{
		{"unknown experiment", map[string]string{"GOEXPERIMENT": "bogus"}},
		{"known experiment", map[string]string{"GOEXPERIMENT": "nocoverageredesign"}},
		{"module mode off", map[string]string{"GO111MODULE": "off"}},
		{"vendor flag", map[string]string{"GOFLAGS": "-mod=vendor"}},
		{"unknown FIPS module", map[string]string{"GOFIPS140": "bogus"}},
		{"invalid architecture levels", map[string]string{"GOARM64": "bogus", "GOWASM": "bogus", "GOPPC64": "bogus", "GORISCV64": "bogus", "GOMIPS": "bogus"}},
		{"all at once", map[string]string{"GOEXPERIMENT": "bogus", "GO111MODULE": "off", "GOFLAGS": "-mod=mod"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for name, value := range tc.env {
				t.Setenv(name, value)
			}
			doc, err := resolveAmbientFixture(t, root)
			if err != nil {
				t.Fatalf("ambient %v failed the graph: %v", tc.env, err)
			}
			if doc.GoModuleGraph != baseline.GoModuleGraph || !reflect.DeepEqual(doc.Dependencies, baseline.Dependencies) || !reflect.DeepEqual(doc.Components, baseline.Components) {
				t.Fatalf("ambient %v changed the graph:\n got %+v\nwant %+v", tc.env, doc.Dependencies, baseline.Dependencies)
			}
		})
	}
}
