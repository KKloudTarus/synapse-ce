package sca

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/domain/sbom"
	"github.com/KKloudTarus/synapse-ce/internal/domain/vulnerability"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/tools/ownsbom"
)

func pnpmClassifiedVulns(t *testing.T, files map[string]string, vulns ...vulnerability.Vulnerability) (*sbom.SBOM, []vulnerability.Vulnerability) {
	t.Helper()
	root := t.TempDir()
	for name, content := range files {
		path := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	registry, err := ownsbom.New(ownsbom.Pnpm{})
	if err != nil {
		t.Fatal(err)
	}
	doc, err := registry.Generate(t.Context(), root)
	if err != nil {
		t.Fatal(err)
	}
	classifyVulns(doc, vulns)
	return doc, vulns
}

// pnpm scopes every workspace importer from its own fields, so a member the root links only as a
// devDependency still installs its production dependencies with pnpm install --prod.
func TestPnpmDevLinkedMemberKeepsProductionDependencies(t *testing.T) {
	const lock = `lockfileVersion: '9.0'
importers:
  .:
    devDependencies:
      lib: {specifier: 'workspace:*', version: 'link:packages/lib'}
  packages/lib:
    dependencies:
      ms: {specifier: 2.1.3, version: 2.1.3}
packages:
  ms@2.1.3: {}
snapshots:
  ms@2.1.3: {}
`
	doc, got := pnpmClassifiedVulns(t, map[string]string{
		"package.json":              `{"name":"app","version":"1.0.0"}`,
		"packages/lib/package.json": `{"name":"lib","version":"1.0.0"}`,
		"pnpm-lock.yaml":            lock,
	}, vulnerability.Vulnerability{Component: "ms", Version: "2.1.3"})
	if got[0].Scope != sbom.ScopeProduction {
		t.Fatalf("ms scope = %q, want production", got[0].Scope)
	}
	for _, d := range doc.Dependencies {
		if d.ProjectRoot && (len(d.Declarations) != 1 || d.Declarations[0].Group != "devDependencies") {
			t.Fatalf("root link declarations = %+v, want the devDependencies group", d.Declarations)
		}
	}
}

// A workspace member that shares a name with a registry package marks only its own advisories first-party.
func TestPnpmMemberNameDoesNotMarkRegistryAdvisoryFirstParty(t *testing.T) {
	const lock = `lockfileVersion: '9.0'
importers:
  .:
    dependencies:
      left-pad: {specifier: 1.3.0, version: 1.3.0}
  packages/pad:
    dependencies: {}
packages:
  left-pad@1.3.0: {}
snapshots:
  left-pad@1.3.0: {}
`
	_, got := pnpmClassifiedVulns(t, map[string]string{
		"package.json":              `{"name":"app","version":"1.0.0"}`,
		"packages/pad/package.json": `{"name":"left-pad","version":"0.0.1"}`,
		"pnpm-lock.yaml":            lock,
	}, vulnerability.Vulnerability{Component: "left-pad", Version: "1.3.0"}, vulnerability.Vulnerability{Component: "left-pad", Version: "0.0.1"})
	if got[0].FirstParty || !got[1].FirstParty {
		t.Fatalf("first-party registry=%v member=%v, want false and true", got[0].FirstParty, got[1].FirstParty)
	}
}

// One release selected through a production and a development-only peer snapshot is production,
// whichever snapshot the inventory lists last.
func TestPnpmSplitSnapshotProductionScopeWins(t *testing.T) {
	for _, prodPeer := range []string{"4.34.2", "4.36.0"} {
		devPeer := map[string]string{"4.34.2": "4.36.0", "4.36.0": "4.34.2"}[prodPeer]
		lock := `lockfileVersion: '9.0'
importers:
  .:
    dependencies:
      prod: {specifier: 1.0.0, version: 1.0.0}
    devDependencies:
      dev: {specifier: 1.0.0, version: 1.0.0}
packages:
  prod@1.0.0: {}
  dev@1.0.0: {}
  plugin@2.0.0: {}
  rollup@4.34.2: {}
  rollup@4.36.0: {}
snapshots:
  prod@1.0.0:
    dependencies: {plugin: 2.0.0(rollup@` + prodPeer + `)}
  dev@1.0.0:
    dependencies: {plugin: 2.0.0(rollup@` + devPeer + `)}
  plugin@2.0.0(rollup@4.34.2):
    dependencies: {rollup: 4.34.2}
  plugin@2.0.0(rollup@4.36.0):
    dependencies: {rollup: 4.36.0}
  rollup@4.34.2: {}
  rollup@4.36.0: {}
`
		_, got := pnpmClassifiedVulns(t, map[string]string{"package.json": `{"name":"app","version":"1.0.0"}`, "pnpm-lock.yaml": lock},
			vulnerability.Vulnerability{Component: "plugin", Version: "2.0.0"},
			vulnerability.Vulnerability{Component: "rollup", Version: prodPeer},
			vulnerability.Vulnerability{Component: "rollup", Version: devPeer})
		for i, want := range []string{sbom.ScopeProduction, sbom.ScopeProduction, sbom.ScopeDevelopment} {
			if got[i].Scope != want {
				t.Errorf("production peer %s: %s@%s scope = %q, want %q", prodPeer, got[i].Component, got[i].Version, got[i].Scope, want)
			}
		}
	}
}
