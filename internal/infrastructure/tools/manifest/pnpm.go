package manifest

import (
	"strings"

	"github.com/KKloudTarus/synapse-ce/internal/domain/sbom"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/tools/ownsbom"
)

// Reuse the owned parser's exact snapshot traversal from the checksum pass.
// Importer-only files have no package records, so keep their direct declarations.
func collectPnpmScopes(scopes map[string]string, comps []sbom.Component, data []byte) {
	if len(comps) == 0 {
		for key, scope := range parsePnpmScopes(data) {
			scopes[key] = sbom.MergeScope(scopes[key], scope)
		}
		return
	}
	for _, c := range comps {
		key := c.Name + "@" + c.Version
		if current, ok := scopes[key]; ok {
			scopes[key] = sbom.MergeScope(current, c.Scope)
		} else {
			scopes[key] = c.Scope
		}
	}
}

type pnpmLock struct {
	Importers map[string]pnpmImporter `yaml:"importers"`
	// Single-package repos (no workspaces) put deps at the top level instead.
	Dependencies    map[string]pnpmDep `yaml:"dependencies"`
	DevDependencies map[string]pnpmDep `yaml:"devDependencies"`
}

type pnpmImporter struct {
	Dependencies         map[string]pnpmDep `yaml:"dependencies"`
	DevDependencies      map[string]pnpmDep `yaml:"devDependencies"`
	OptionalDependencies map[string]pnpmDep `yaml:"optionalDependencies"`
}

// pnpmDep is `{specifier, version}` in pnpm v6+. The version may carry a peer
// suffix like "18.2.0(react@18)"; we keep only the leading version.
type pnpmDep struct {
	Version string `yaml:"version"`
}

// parsePnpmScopes recovers direct scope from a partial lock with only importers.
func parsePnpmScopes(data []byte) map[string]string {
	var lock pnpmLock
	root, err := ownsbom.PnpmProjectDocument(data)
	if err != nil || root.Decode(&lock) != nil {
		return nil
	}
	best := map[string]string{} // name@version -> most-production scope seen
	consider := func(name string, d pnpmDep, scope string) {
		key := pkgKey(name, d.Version)
		if key == "" {
			return
		}
		if cur, ok := best[key]; !ok || scopeRank(scope) > scopeRank(cur) {
			best[key] = scope
		}
	}
	apply := func(dir string, imp pnpmImporter) {
		base := sbom.ClassifyScope("", dir+"/package.json", "") // importer keys are relative to the lock
		prodScope := base
		devScope := base
		if base == sbom.ScopeProduction {
			devScope = sbom.ScopeDevelopment
		}
		for n, d := range imp.Dependencies {
			consider(n, d, prodScope)
		}
		for n, d := range imp.OptionalDependencies {
			consider(n, d, prodScope)
		}
		for n, d := range imp.DevDependencies {
			consider(n, d, devScope)
		}
	}
	if len(lock.Importers) > 0 {
		for dir, imp := range lock.Importers {
			apply(normalizeImporterDir(dir), imp)
		}
	} else {
		apply(".", pnpmImporter{Dependencies: lock.Dependencies, DevDependencies: lock.DevDependencies})
	}
	return best
}

// normalizeImporterDir turns the pnpm importer key (".", "examples/foo") into a
// path ClassifyScope understands.
func normalizeImporterDir(dir string) string {
	if dir == "." || dir == "" {
		return "."
	}
	return dir
}

// pkgKey is the name@version identity, stripping any pnpm peer suffix.
func pkgKey(name, version string) string {
	v := version
	if i := strings.IndexByte(v, '('); i >= 0 {
		v = v[:i]
	}
	v = strings.TrimSpace(v)
	if name == "" || v == "" || !sbom.IsResolvedVersion(v) {
		return ""
	}
	return name + "@" + v
}

// scopeRank orders scopes from most-production (kept) to most-background.
func scopeRank(s string) int {
	switch s {
	case sbom.ScopeProduction:
		return 5
	case sbom.ScopeDevelopment:
		return 4
	case sbom.ScopeUnknown:
		return 3
	case sbom.ScopeBenchmark, sbom.ScopeDocumentation:
		return 2
	default: // test / example / fixture
		return 1
	}
}
