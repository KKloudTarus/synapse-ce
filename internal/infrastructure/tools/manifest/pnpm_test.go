package manifest

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/domain/sbom"
)

func TestPnpmEnrichmentFollowsSnapshotsWithoutDemotingOtherPackages(t *testing.T) {
	const lock = `lockfileVersion: '9.0'
importers:
  .:
    dependencies: {runtime: {version: 1.0.0}}
    devDependencies: {compiler: {version: 1.0.0}, shared: {version: 1.0.0}}
packages:
  compiler@1.0.0: {}
  runtime@1.0.0: {}
  shared@1.0.0: {}
  helper@1.0.0: {}
snapshots:
  compiler@1.0.0:
    dependencies: {helper: 1.0.0}
  runtime@1.0.0:
    dependencies: {shared: 1.0.0}
  shared@1.0.0: {}
  helper@1.0.0: {}
`
	dir := t.TempDir()
	path := filepath.Join(dir, "pnpm-lock.yaml")
	if err := os.WriteFile(path, []byte(lock), 0o600); err != nil {
		t.Fatal(err)
	}
	doc := &sbom.SBOM{Components: []sbom.Component{
		{Name: "helper", Version: "1.0.0", PURL: "pkg:npm/helper@1.0.0", Scope: sbom.ScopeProduction, Location: path},
		{Name: "shared", Version: "1.0.0", PURL: "pkg:npm/shared@1.0.0", Scope: sbom.ScopeProduction, Location: path},
		{Name: "compiler", Version: "1.0.0", PURL: "pkg:pypi/compiler@1.0.0", Scope: sbom.ScopeProduction},
	}}
	res := New().Enrich(context.Background(), dir, doc)
	if res.ScopesRefined != 1 || doc.Components[0].Scope != sbom.ScopeDevelopment || doc.Components[1].Scope != sbom.ScopeProduction || doc.Components[2].Scope != sbom.ScopeProduction {
		t.Fatalf("refined %d, components %+v", res.ScopesRefined, doc.Components)
	}
	if second := New().Enrich(context.Background(), dir, doc); second.ScopesRefined != 0 {
		t.Errorf("second pass refined %d scopes", second.ScopesRefined)
	}
}

func TestPnpmScopesReadTheProjectDocument(t *testing.T) {
	const tooling = "---\nlockfileVersion: '9.0'\nimporters:\n  .:\n    configDependencies: {}\n"
	const project = "---\nlockfileVersion: '9.0'\nimporters:\n  .:\n    devDependencies: {compiler: {version: 1.0.0}}\n"
	if got := parsePnpmScopes([]byte(tooling + project)); len(got) != 1 || got["compiler@1.0.0"] != sbom.ScopeDevelopment {
		t.Errorf("scopes %v, want compiler@1.0.0 as a development dependency", got)
	}
	if got := parsePnpmScopes([]byte(tooling)); got != nil {
		t.Errorf("a lock without the project's document gave scopes %v", got)
	}
}
