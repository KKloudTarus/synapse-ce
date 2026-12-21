package sca

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/domain/sbom"
	"github.com/KKloudTarus/synapse-ce/internal/domain/vulnerability"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/ownershipcapture"
)

// A package version a parser splits into several graph nodes (one per installed copy, each named by its
// DependencyRef) is still one package for ownership. A vulnerability in it is routed to the manifests of
// every direct dependency that introduces any copy, as it is for a package with a single node.
func TestOwnershipRoutesSplitPackageCopiesToEveryIntroducer(t *testing.T) {
	root := t.TempDir()
	for _, name := range []string{"a/package.json", "b/package.json", "bun.lock"} {
		full := filepath.Join(root, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(full), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte("{}"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	const xPURL = "pkg:npm/x@1.0.0"
	a := sbom.Component{Name: "a", Version: "1.0.0", PURL: "pkg:npm/a@1.0.0", Location: "a/package.json"}
	b := sbom.Component{Name: "b", Version: "1.0.0", PURL: "pkg:npm/b@1.0.0", Location: "b/package.json"}
	cases := []struct {
		name string
		xs   []sbom.Component
		deps []sbom.Dependency
	}{
		{
			name: "split copies, one per introducer",
			xs: []sbom.Component{
				{Name: "x", Version: "1.0.0", PURL: xPURL, Location: "bun.lock", DependencyRef: "synapse:bun:bun.lock:a/x"},
				{Name: "x", Version: "1.0.0", PURL: xPURL, Location: "bun.lock", DependencyRef: "synapse:bun:bun.lock:b/x"},
			},
			deps: []sbom.Dependency{
				{Ref: a.PURL, DependsOn: []string{"synapse:bun:bun.lock:a/x"}},
				{Ref: b.PURL, DependsOn: []string{"synapse:bun:bun.lock:b/x"}},
			},
		},
		{
			name: "split introducer",
			xs: []sbom.Component{
				{Name: "a", Version: "1.0.0", PURL: "pkg:npm/a@1.0.0", Location: "a/package.json", DependencyRef: "synapse:bun:bun.lock:a"},
				{Name: "x", Version: "1.0.0", PURL: xPURL, Location: "bun.lock"},
			},
			deps: []sbom.Dependency{
				{Ref: "synapse:bun:bun.lock:a", DependsOn: []string{xPURL}},
				{Ref: b.PURL, DependsOn: []string{xPURL}},
			},
		},
		{
			name: "single node control",
			xs:   []sbom.Component{{Name: "x", Version: "1.0.0", PURL: xPURL, Location: "bun.lock"}},
			deps: []sbom.Dependency{
				{Ref: a.PURL, DependsOn: []string{xPURL}},
				{Ref: b.PURL, DependsOn: []string{xPURL}},
			},
		},
	}
	want := []string{"a/package.json", "b/package.json", "bun.lock"}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			doc := &sbom.SBOM{Components: append([]sbom.Component{a, b}, tc.xs...), Dependencies: tc.deps}
			svc := &Service{ownershipReader: ownershipcapture.New(nil)}
			evidence := svc.ownershipManifestPaths(root, newOwnershipManifestIndex(doc), vulnerability.Vulnerability{Component: "x", Version: "1.0.0", PackagePURL: xPURL})
			if evidence.Invalid || !reflect.DeepEqual(evidence.Paths, want) {
				t.Fatalf("evidence = %+v, want paths %v and valid", evidence, want)
			}
		})
	}
}
