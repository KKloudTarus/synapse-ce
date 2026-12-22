package ownsbom

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"sort"
	"strings"

	"github.com/KKloudTarus/synapse-ce/internal/domain/sbom"
)

// Pipfile is the owned Python-via-Pipenv parser: it reads Pipfile.lock – the resolved
// dependency set – into pypi components (pkg:pypi/<name>@<version>). Pipfile.lock is JSON with category
// objects, including "default" (production) and "develop" (development). The dev split is
// INLINE in the lock (no companion needed). Pipenv pins exactly, so versions carry an "==" operator we strip;
// an entry with no concrete version is skipped (no resolvable version → no match). An entry from version
// control, a URL or a path is not a PyPI package, so lockSources reports it, with or without a version. Names
// are PEP 503-normalized (shared with the requirements/poetry parsers). Components only – edges are not
// emitted yet. Vendor-neutral (stdlib encoding/json), no third-party Pipenv library.
type Pipfile struct{}

// Ecosystem identifies this parser's package ecosystem (Pipenv resolves PyPI packages).
func (Pipfile) Ecosystem() string { return "pypi" }

// Markers are the lockfile basenames Pipfile claims.
func (Pipfile) Markers() []string { return []string{"Pipfile.lock"} }

type pipfilePkg struct {
	Version string   `json:"version"`
	Hashes  []string `json:"hashes"` // "sha256:<hex>" per acceptable artifact file
	// Where an entry outside the package index comes from. Any type is accepted, so an unexpected value is
	// reported as a missing package instead of failing the lock.
	Git  any `json:"git"`
	Hg   any `json:"hg"`
	Svn  any `json:"svn"`
	Bzr  any `json:"bzr"`
	File any `json:"file"`
	Path any `json:"path"`
}

// report hands an entry from outside the package index to sources, and returns false for an index entry.
func (p pipfilePkg) report(sources *lockSources, name string) bool {
	local := p.Path
	if local == nil {
		local = p.File
	}
	target, _ := local.(string)
	switch {
	case p.Git != nil:
		sources.missing(name, "a git source")
	case p.Hg != nil || p.Svn != nil || p.Bzr != nil:
		sources.missing(name, "a version control source")
	case strings.Contains(target, "://"):
		sources.missing(name, "an archive URL")
	case local != nil:
		sources.path(name, target)
	default:
		return false
	}
	return true
}

// pyHashChecksums converts a Python lockfile hash list ("<alg>:<hex>", e.g. "sha256:abc…", as Pipfile.lock
// and poetry.lock record one per artifact file) into component Checksums, keeping the SMALLEST hash of each
// algorithm (the files share an algorithm but differ per wheel/sdist, and one representative digest is enough
// for integrity). The smallest does not depend on the order of the list, so two lockfiles with the same files
// agree. Malformed entries are skipped; returns nil when none parse.
func pyHashChecksums(hashes []string) []sbom.Checksum {
	seen := map[string]int{} // algorithm -> position in out
	var out []sbom.Checksum
	for _, h := range hashes {
		i := strings.IndexByte(h, ':')
		if i <= 0 || i == len(h)-1 {
			continue // not "<alg>:<value>"
		}
		alg := strings.ToUpper(strings.TrimSpace(h[:i]))
		val := strings.TrimSpace(h[i+1:])
		if alg == "" || val == "" {
			continue
		}
		if i, ok := seen[alg]; ok {
			out[i].Value = min(out[i].Value, val)
			continue
		}
		seen[alg] = len(out)
		out = append(out, sbom.Checksum{Algorithm: alg, Value: val})
	}
	return out
}

// Parse extracts resolved Python packages. Default and develop keep their known
// scopes. Custom category names carry no deployment scope.
func (Pipfile) Parse(ctx context.Context, in ParseInput) ([]sbom.Component, []sbom.Dependency, error) {
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	var lock map[string]json.RawMessage
	if err := json.Unmarshal(in.Content, &lock); err != nil {
		return nil, nil, fmt.Errorf("parse Pipfile.lock: %w", err)
	}
	baseScope := in.PathScope()
	set := newComponentSet()
	sources := newLockSources(ctx, in, "Pipfile.lock")
	add := func(category, scope string) error {
		raw, ok := lock[category]
		if !ok {
			return nil
		}
		delete(lock, category)
		var pkgs map[string]pipfilePkg
		if err := json.Unmarshal(raw, &pkgs); err != nil {
			return fmt.Errorf("parse Pipfile.lock category %q: %w", category, err)
		}
		for _, rawName := range slices.Sorted(maps.Keys(pkgs)) {
			p := pkgs[rawName]
			name := normalizePyPI(strings.TrimSpace(rawName))
			if p.report(sources, name) {
				continue
			}
			// Pipenv pins exactly: "==2.31.0". Strip the operator; a non-"==" / empty version (a "*" left
			// unresolved) is not a concrete pin → skip (componentSet drops empty anyway).
			version := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(p.Version), "=="))
			if name == "" || !sbom.IsResolvedVersion(version) {
				continue
			}
			set.add(sbom.Component{
				Name:      name,
				Version:   version,
				PURL:      "pkg:pypi/" + name + "@" + version,
				Location:  in.Path,
				Scope:     scope,
				Checksums: pyHashChecksums(p.Hashes),
			})
		}
		return nil
	}
	delete(lock, "_meta")
	if err := add("default", baseScope); err != nil {
		return nil, nil, err
	}
	if err := add("develop", sbom.ScopeDevelopment); err != nil {
		return nil, nil, err
	}
	for _, category := range slices.Sorted(maps.Keys(lock)) {
		if !bytes.HasPrefix(lock[category], []byte("{")) {
			continue // only an object can be a category
		}
		if err := add(category, sbom.ScopeUnknown); err != nil {
			return nil, nil, err
		}
	}
	sources.done()
	comps := set.components()
	sort.Slice(comps, func(i, j int) bool { return comps[i].PURL < comps[j].PURL })
	return comps, nil, nil
}
