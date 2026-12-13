package ownsbom

import (
	"context"
	"encoding/json"
	"fmt"
	"io/fs"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/KKloudTarus/synapse-ce/internal/domain/sbom"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
)

// maxNPMNestDepth bounds the lockfileVersion-1 nested-dependencies recursion. Go's encoding/json already
// rejects JSON nested past ~10000 before Parse runs, but this makes the parser self-defending rather than
// leaning on that stdlib internal – a transitive tree deeper than this is malicious, so it fails loud.
const maxNPMNestDepth = 1000

// NPM is the owned npm-ecosystem parser (components + edges): it reads package-lock.json – the
// RESOLVED dependency tree – into npm components and, for lockfileVersion 2/3, the dependency edges between
// them. The modern lockfileVersion 2/3 `packages` map (flat, keyed by install path, carrying a `dev` flag
// + the dependency ranges) is the primary source; lockfileVersion 1's nested `dependencies` map is recursed
// as a fallback (COMPONENTS ONLY – v1 edge resolution over the nested tree is a legacy-format follow-up;
// v1 is npm <7, pre-2020). Resolved versions AND the dev/prod scope come straight from the lock, so no
// companion package.json read is needed. Pure JSON parsing, no third-party library, vendor-neutral.
type NPM struct{}

// A package with the same name and version elsewhere is not evidence of a workspace link.
type npmWorkspace struct{ dir, ref string }

// Ecosystem identifies this parser's package ecosystem.
func (NPM) Ecosystem() string { return "npm" }

// Markers are the lockfile basenames NPM claims.
func (NPM) Markers() []string { return []string{"package-lock.json"} }

// npmV1Dep is a node in the lockfileVersion-1 nested `dependencies` tree.
type npmV1Dep struct {
	Version      string              `json:"version"`
	Dev          bool                `json:"dev"`
	Integrity    string              `json:"integrity"`
	Dependencies map[string]npmV1Dep `json:"dependencies"`
}

// npmV3Pkg is one entry in the lockfileVersion-2/3 flat `packages` map (keyed by install path). The
// dependency-range maps name this package's direct deps; the RESOLVED version of each is found by walking
// the install path (npm's hoisting – see resolveNpmDep), not from these ranges.
type npmV3Pkg struct {
	License              json.RawMessage   `json:"license"`
	Name                 string            `json:"name"`
	Link                 bool              `json:"link"`
	Resolved             string            `json:"resolved"`
	Version              string            `json:"version"`
	Dev                  bool              `json:"dev"`
	Integrity            string            `json:"integrity"`
	Dependencies         map[string]string `json:"dependencies"`
	DevDependencies      map[string]string `json:"devDependencies"`
	OptionalDependencies map[string]string `json:"optionalDependencies"`
}

type npmEdgeSpec struct {
	name     string
	scope    string
	optional bool
	rangeStr string // the declared version range for this dep (the map value, e.g. "^1.2.0")
}

type npmEdgeMeta struct {
	scope    string
	optional bool
}

// Parse extracts the resolved npm packages (+ v2/v3 edges) from a package-lock.json.
func (NPM) Parse(_ context.Context, in ParseInput) ([]sbom.Component, []sbom.Dependency, error) {
	var lock struct {
		Packages     map[string]npmV3Pkg `json:"packages"`
		Dependencies map[string]npmV1Dep `json:"dependencies"`
	}
	if err := json.Unmarshal(in.Content, &lock); err != nil {
		return nil, nil, fmt.Errorf("parse package-lock.json: %w", err)
	}
	prodScope := in.PathScope() // production, unless the lock sits under examples/test/etc.
	set := newComponentSet()
	npmPURL := func(name, version string) string {
		// PURL spec: a scoped package @scope/name carries the leading @ percent-encoded as %40 (matches the
		// Syft path + the PURL conformance test), while Component.Name keeps the @scope/name.
		purlName := name
		if strings.HasPrefix(purlName, "@") {
			purlName = "%40" + purlName[1:] // PURL spec: scoped @ → %40 (matches the npm/yarn parsers)
		}
		if version == "" {
			return "pkg:npm/" + purlName
		}
		return "pkg:npm/" + purlName + "@" + version
	}
	manifest := relToTarget(in.Root, in.Path)
	add := func(name, version, integrity string, dev bool, slot string, license json.RawMessage) string {
		name = strings.TrimSpace(name)
		scope := prodScope
		if dev {
			scope = sbom.ScopeDevelopment
		}
		purl := npmPURL(name, version)
		c := sbom.Component{Name: name, Version: version, PURL: purl, Location: in.Path, Scope: scope, Checksums: parseSubresourceIntegrity(integrity)}
		if slot != "" {
			c.NPMInstallPaths = []string{path.Join(path.Dir(manifest), slot)}
			var value string
			if len(license) > 0 && json.Unmarshal(license, &value) == nil {
				c.DeclareLicense(sbom.LicenseSourceManifest, manifest, value)
			}
		}
		set.add(c)
		return purl
	}

	if len(lock.Packages) > 0 { // lockfileVersion 2/3 – flat + complete
		// Bound the initial reservation because install slots can alias the same package.
		set.comps = make([]sbom.Component, 0, min(len(lock.Packages), 1024))
		paths := make([]string, 0, len(lock.Packages))
		for slot := range lock.Packages {
			paths = append(paths, slot)
		}
		sort.Strings(paths)

		// A link is an install slot. Only its locked target owns dependencies.
		pathPURL := make(map[string]string, len(lock.Packages))
		for _, slot := range paths {
			name := npmNameFromPath(slot)
			if name == "" {
				continue
			}
			p := lock.Packages[slot]
			owner := slot
			if p.Link {
				owner = strings.TrimPrefix(p.Resolved, "./")
				if !fs.ValidPath(owner) || owner == "." || strings.ContainsAny(owner, ":\\") || npmNameFromPath(owner) != "" {
					continue
				}
				p = lock.Packages[owner]
			}
			// The dependency name of an alias identifies its slot, not the installed package.
			if owner != slot || p.Name != "" {
				name = strings.TrimSpace(p.Name)
				if !validNPMName(name) {
					continue
				}
			}
			if p.Link || name == "" || strings.TrimSpace(p.Version) == "" {
				continue
			}
			ref := add(name, p.Version, p.Integrity, p.Dev, owner, p.License)
			pathPURL[owner], pathPURL[slot] = ref, ref
			if slot != owner && in.workspaces != nil {
				in.workspaces[npmWorkspace{filepath.Join(in.Dir, owner), ref}] = true
			}
		}
		// Pass 2: resolve each package's direct deps to PURLs via npm's nearest-wins hoisting. Edge scope and
		// optionality stay attached to the relationship; records are split when one source has mixed metadata.
		var edges []sbom.Dependency
		for _, path := range paths {
			pkg := lock.Packages[path]
			ref := pathPURL[path]
			if path == "" && strings.TrimSpace(pkg.Name) != "" {
				ref = npmPURL(strings.TrimSpace(pkg.Name), strings.TrimSpace(pkg.Version))
			}
			if ref == "" || pkg.Link {
				continue
			}
			sourceScope := prodScope
			if pkg.Dev {
				sourceScope = sbom.ScopeDevelopment
			}
			targetMeta := make(map[string]npmEdgeMeta)
			targetRange := make(map[string]string)
			targetRangePrio := make(map[string]int)
			for _, dep := range npmEdgeSpecs(pkg, sourceScope) {
				tp := resolveNpmDep(path, dep.name, lock.Packages)
				if tp == "" {
					continue
				}
				t := pathPURL[tp]
				if t == "" || t == ref {
					continue
				}
				meta := npmEdgeMeta{scope: dep.scope, optional: dep.optional}
				if existing, exists := targetMeta[t]; exists {
					meta = mergeNPMEdgeMeta(existing, meta)
				}
				targetMeta[t] = meta
				// When two declared names at this parent resolve to the SAME target, the recorded range must
				// come from the declaration that wins the edge (runtime over dev, required over optional),
				// matching mergeNPMEdgeMeta, so the emitted edge never reports a lower-priority declaration's
				// range. Ties keep the first (deterministic: npmEdgeSpecs is name-sorted).
				// Resolved slot ownership does not depend on a file path or authenticated URL.
				if dep.rangeStr != "" && !strings.ContainsAny(dep.rangeStr, "/\\:") {
					if p, ok := targetRangePrio[t]; !ok || npmEdgeRangePrio(dep) > p {
						targetRange[t] = dep.rangeStr
						targetRangePrio[t] = npmEdgeRangePrio(dep)
					}
				}
			}
			type groupKey struct {
				scope    string
				optional bool
			}
			groups := make(map[groupKey][]string)
			for target, meta := range targetMeta {
				key := groupKey(meta)
				groups[key] = append(groups[key], target)
			}
			keys := make([]groupKey, 0, len(groups))
			for key := range groups {
				keys = append(keys, key)
			}
			sort.Slice(keys, func(i, j int) bool {
				if keys[i].scope != keys[j].scope {
					return keys[i].scope < keys[j].scope
				}
				return !keys[i].optional && keys[j].optional
			})
			for _, key := range keys {
				on := groups[key]
				sort.Strings(on)
				edges = append(edges, sbom.Dependency{Ref: ref, ProjectRoot: path == "", DependsOn: on, Scope: key.scope, Optional: key.optional, RequestedRanges: rangesFor(on, targetRange)})
			}
		}
		return set.components(), edges, nil
	}

	// lockfileVersion 1 – recurse the nested dependencies map (components only; v1 edges are a legacy follow-up).
	var walk func(deps map[string]npmV1Dep, depth int) error
	walk = func(deps map[string]npmV1Dep, depth int) error {
		if depth > maxNPMNestDepth {
			return fmt.Errorf("%w: package-lock.json nesting exceeds %d levels", shared.ErrValidation, maxNPMNestDepth)
		}
		for name, d := range deps {
			add(name, d.Version, d.Integrity, d.Dev, "", nil)
			if err := walk(d.Dependencies, depth+1); err != nil {
				return err
			}
		}
		return nil
	}
	if err := walk(lock.Dependencies, 0); err != nil {
		return nil, nil, err
	}
	return set.components(), nil, nil
}

// parseSubresourceIntegrity parses a W3C Subresource Integrity string as npm/yarn/pnpm record it in a
// lockfile `integrity` field: one or more space-separated "<alg>-<base64>" hashes (e.g.
// "sha512-<b64> sha1-<b64>"). Each becomes a Checksum with an SPDX-style uppercased algorithm name and the
// base64 digest as recorded. Malformed tokens are skipped; returns nil when none parse.
func parseSubresourceIntegrity(s string) []sbom.Checksum {
	var out []sbom.Checksum
	for _, tok := range strings.Fields(s) {
		i := strings.IndexByte(tok, '-')
		if i <= 0 || i == len(tok)-1 {
			continue // not the "<alg>-<digest>" shape
		}
		out = append(out, sbom.Checksum{Algorithm: strings.ToUpper(tok[:i]), Value: tok[i+1:]})
	}
	return out
}

// npmEdgeSpecs returns sorted, unique direct-dependency declarations with their per-edge semantics.
// If the same package is listed as both runtime and dev, the runtime relationship wins: one shipping path is
// sufficient to make that edge shipping. Optionality is retained independently from scope.
// npmEdgeRangePrio scores a declaration so the recorded range follows the edge winner: runtime beats
// dev, required beats optional (same ordering mergeNPMEdgeMeta uses for the edge's scope/optionality).
func npmEdgeRangePrio(dep npmEdgeSpec) int {
	prio := 0
	if dep.scope != sbom.ScopeDevelopment {
		prio += 2
	}
	if !dep.optional {
		prio++
	}
	return prio
}

func npmEdgeSpecs(p npmV3Pkg, prodScope string) []npmEdgeSpec {
	byName := map[string]npmEdgeSpec{}
	for name, rng := range p.Dependencies {
		byName[name] = npmEdgeSpec{name: name, scope: prodScope, rangeStr: rng}
	}
	for name, rng := range p.DevDependencies {
		if _, exists := byName[name]; exists {
			continue // an existing runtime declaration is the stronger shipping relationship
		}
		byName[name] = npmEdgeSpec{name: name, scope: sbom.ScopeDevelopment, rangeStr: rng}
	}
	for name, rng := range p.OptionalDependencies {
		spec := byName[name]
		spec.name = name
		if spec.scope == "" {
			spec.scope = prodScope
		}
		spec.optional = true
		if spec.rangeStr == "" {
			spec.rangeStr = rng
		}
		byName[name] = spec
	}
	names := make([]string, 0, len(byName))
	for name := range byName {
		names = append(names, name)
	}
	sort.Strings(names)
	out := make([]npmEdgeSpec, 0, len(names))
	for _, name := range names {
		out = append(out, byName[name])
	}
	return out
}

func mergeNPMEdgeMeta(a, b npmEdgeMeta) npmEdgeMeta {
	out := npmEdgeMeta{scope: a.scope, optional: a.optional && b.optional}
	if a.scope == sbom.ScopeProduction || b.scope == sbom.ScopeProduction {
		out.scope = sbom.ScopeProduction
	} else if a.scope == sbom.ScopeDevelopment || b.scope == sbom.ScopeDevelopment {
		out.scope = sbom.ScopeDevelopment
	} else if out.scope == "" {
		out.scope = b.scope
	}
	return out
}

// resolveNpmDep resolves dependency depName, as required by the package installed at fromPath, to the
// install path of the package that satisfies it – npm's hoisting rule: search fromPath's own
// node_modules first, then each ancestor install context outward, ending at the root node_modules; the
// nearest match wins. Returns "" when no installed package satisfies it (resolution-as-filter → no edge).
func resolveNpmDep(fromPath, depName string, packages map[string]npmV3Pkg) string {
	cur := fromPath
	for {
		cand := "node_modules/" + depName
		if cur != "" {
			cand = cur + "/node_modules/" + depName
		}
		if _, ok := packages[cand]; ok {
			return cand
		}
		if cur == "" {
			return "" // already tried the root node_modules – unresolvable
		}
		if idx := strings.LastIndex(cur, "/node_modules/"); idx >= 0 {
			cur = cur[:idx] // step out to the parent install context
		} else if strings.HasPrefix(cur, "node_modules/") {
			cur = ""
		} else if i := strings.LastIndexByte(cur, '/'); i >= 0 {
			cur = cur[:i] // also check slots hoisted to a workspace's parent directory
		} else {
			cur = ""
		}
	}
}

func validNPMName(name string) bool {
	if strings.HasPrefix(name, "@") {
		scope, base, ok := strings.Cut(name[1:], "/")
		if !ok || !packageName.MatchString(scope) {
			return false
		}
		name = base
	}
	return packageName.MatchString(name)
}

var packageName = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]*$`)

// npmNameFromPath turns a lockfileVersion-2/3 `packages` key into a package name: "node_modules/foo" ->
// "foo", "node_modules/@scope/bar" -> "@scope/bar", a nested ".../node_modules/b" -> "b" (the last
// segment). The root-project key "" yields "" (skipped – the project itself is not a dependency).
func npmNameFromPath(p string) string {
	const nm = "node_modules/"
	i := strings.LastIndex(p, nm)
	if i < 0 || i > 0 && p[i-1] != '/' || !fs.ValidPath(p) || strings.ContainsAny(p, ":\\") {
		return ""
	}
	name := p[i+len(nm):]
	if strings.HasPrefix(name, "@") {
		scope, base, ok := strings.Cut(name, "/")
		if !ok || scope == "@" || strings.Contains(base, "/") {
			return ""
		}
	} else if strings.Contains(name, "/") {
		return ""
	}
	return name
}
