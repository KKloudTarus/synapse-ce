package ownsbom

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/domain/sbom"
)

// rootScopeManifests is one root-level manifest per ecosystem whose parser classifies the manifest path,
// including the four that carried the absolute path straight into sbom.ClassifyScope (Elixir, Conda, Julia,
// renv) and the npm/pnpm/Go/PyPI/Cargo/Gem parsers every CI scan hits.
var rootScopeManifests = map[string]string{
	"package-lock.json": `{"name":"app","lockfileVersion":3,"packages":{"":{"name":"app"},
"node_modules/lodash":{"version":"4.17.20"}}}`,
	"pnpm-lock.yaml": `lockfileVersion: '9.0'
importers:
  .:
    dependencies:
      axios:
        specifier: 1.6.0
        version: 1.6.0
packages:
  axios@1.6.0:
    resolution: {integrity: sha512-x}
snapshots:
  axios@1.6.0: {}
`,
	"go.mod":           "module example.com/app\n\ngo 1.22\n\nrequire github.com/pkg/errors v0.9.1\n",
	"requirements.txt": "django==3.2.0\n",
	"Cargo.lock":       "version = 3\n\n[[package]]\nname = \"serde\"\nversion = \"1.0.100\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n",
	"Gemfile.lock":     "GEM\n  remote: https://rubygems.org/\n  specs:\n    rack (2.2.3)\n\nDEPENDENCIES\n  rack\n",
	"mix.lock":         mixLock,
	"environment.yml":  "dependencies:\n  - pandas=2.2.2=py312_0\n  - pip:\n    - flask==3.0.3\n",
	"Manifest.toml":    juliaManifestV2Fixture,
	"renv.lock":        renvLockFixture,
}

// TestGenerateIgnoresReservedNamesAboveTheScanRoot is the producer half of the gate-bypass fix: a project
// checked out under a directory called demo, test, docs, vendor, examples, bench or fixtures is a production
// project, so every root-level dependency keeps production scope. The same name inside the project still
// classifies its manifests as before.
func TestGenerateIgnoresReservedNamesAboveTheScanRoot(t *testing.T) {
	wantInside := map[string]string{
		"demo": sbom.ScopeExample, "test": sbom.ScopeTest, "docs": sbom.ScopeDocumentation,
		"examples": sbom.ScopeExample, "bench": sbom.ScopeBenchmark, "fixtures": sbom.ScopeFixture,
		// vendor/ inside the tree is skipped by the walk, so it has no inside expectation.
	}
	reg, err := DefaultRegistry()
	if err != nil {
		t.Fatal(err)
	}
	for _, seg := range []string{"demo", "test", "docs", "vendor", "examples", "bench", "fixtures"} {
		t.Run(seg, func(t *testing.T) {
			root := filepath.Join(t.TempDir(), seg, "app")
			for _, d := range []string{root, filepath.Join(root, seg)} {
				if err := os.MkdirAll(d, 0o750); err != nil {
					t.Fatal(err)
				}
			}
			for name, body := range rootScopeManifests {
				mustWrite(t, filepath.Join(root, name), body)
			}
			inside := filepath.Join(root, seg, "package-lock.json")
			mustWrite(t, inside, `{"name":"x","lockfileVersion":3,"packages":{"":{"name":"x"},
"node_modules/left-pad":{"version":"1.3.0"}}}`)

			doc, err := reg.Generate(context.Background(), root)
			if err != nil {
				t.Fatalf("Generate(%s): %v", root, err)
			}
			ecosystems := map[string]bool{}
			for _, c := range doc.Components {
				if c.Name == "left-pad" {
					if want, ok := wantInside[seg]; !ok || c.Scope != want {
						t.Errorf("left-pad under %s/ inside the project: scope %q, want %q", seg, c.Scope, want)
					}
					continue
				}
				if c.Scope != sbom.ScopeProduction {
					t.Errorf("%s (%s) at the project root: scope %q, want production", c.Name, c.Location, c.Scope)
				}
				if !strings.HasPrefix(c.Location, root) {
					t.Errorf("%s: Location %q is not under the scan root", c.Name, c.Location)
				}
				ecosystems[filepath.Base(c.Location)] = true
			}
			for name := range rootScopeManifests {
				if !ecosystems[name] {
					t.Errorf("no root component parsed from %s", name)
				}
			}

			// Every parser still classifies the reserved name INSIDE the project: the same manifests one level
			// down, in a separate tree so the root copies cannot merge their production scope into these.
			want, walked := wantInside[seg]
			if !walked {
				return
			}
			nested := filepath.Join(t.TempDir(), seg, "app2")
			if err := os.MkdirAll(filepath.Join(nested, seg), 0o750); err != nil {
				t.Fatal(err)
			}
			for name, body := range rootScopeManifests {
				mustWrite(t, filepath.Join(nested, seg, name), body)
			}
			inner, err := reg.Generate(context.Background(), nested)
			if err != nil {
				t.Fatalf("Generate(%s): %v", nested, err)
			}
			parsed := map[string]bool{}
			for _, c := range inner.Components {
				parsed[filepath.Base(c.Location)] = true
				if c.Scope != want {
					t.Errorf("%s (%s) under %s/ inside the project: scope %q, want %q", c.Name, c.Location, seg, c.Scope, want)
				}
			}
			for name := range rootScopeManifests {
				if !parsed[name] {
					t.Errorf("no component parsed from %s/%s", seg, name)
				}
			}
		})
	}
}

// TestParseInputPathScope pins the helper every parser classifies through: without a Root an absolute
// path keeps only its file name, so no directory above the project can demote a manifest.
func TestParseInputPathScope(t *testing.T) {
	cases := []struct {
		in   ParseInput
		want string
	}{
		{ParseInput{Root: "/w/demo/app", Path: "/w/demo/app/package-lock.json"}, sbom.ScopeProduction},
		{ParseInput{Root: "/w/demo/app", Path: "/w/demo/app/examples/x/package-lock.json"}, sbom.ScopeExample},
		{ParseInput{Path: "/w/test/app/package-lock.json"}, sbom.ScopeProduction},
		{ParseInput{Path: "/w/test/app/requirements-dev.txt"}, sbom.ScopeDevelopment},
		{ParseInput{Root: `C:\w\test\app`, Path: `C:\w\test\app\Cargo.lock`}, sbom.ScopeProduction},
		{ParseInput{Root: `C:\w\app`, Path: `C:\w\app\test\Cargo.lock`}, sbom.ScopeTest},
		{ParseInput{Path: "examples/x/package-lock.json"}, sbom.ScopeExample},
	}
	for _, c := range cases {
		if got := c.in.PathScope(); got != c.want {
			t.Errorf("PathScope(root %q, path %q) = %q, want %q", c.in.Root, c.in.Path, got, c.want)
		}
	}
}
