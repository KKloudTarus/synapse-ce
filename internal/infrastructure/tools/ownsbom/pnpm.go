package ownsbom

import (
	"context"
	"fmt"
	"iter"
	"maps"
	"slices"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/KKloudTarus/synapse-ce/internal/domain/sbom"
)

// Pnpm reads package coordinates from packages and follows the exact peer contexts
// in snapshots (v9) or packages (v5/v6) before folding them onto those coordinates.
type Pnpm struct{}

func (Pnpm) Ecosystem() string { return "npm" }
func (Pnpm) Markers() []string { return []string{"pnpm-lock.yaml"} }

type pnpmDep struct {
	key      string
	optional bool
}

// Iterate the lock's mappings directly. Decoding a large packages map into a Go
// map with yaml.v3 compares each key with every previous key.
func pnpmFields(node *yaml.Node) iter.Seq2[string, *yaml.Node] {
	return func(yield func(string, *yaml.Node) bool) {
		if node == nil || node.Kind != yaml.MappingNode {
			return
		}
		for i := 0; i < len(node.Content); i += 2 {
			if !yield(node.Content[i].Value, node.Content[i+1]) {
				return
			}
		}
	}
}

func pnpmField(node *yaml.Node, name string) *yaml.Node {
	for key, value := range pnpmFields(node) {
		if key == name {
			return value
		}
	}
	return nil
}

// A resolved value is a version or the real package ID behind an alias.
// Only the part before the first peer group can identify an alias.
func pnpmDepKey(name, value string) string {
	value = strings.TrimPrefix(value, "npm:")
	bare, _, _ := strings.Cut(value, "(")
	if name == "" || strings.Contains(bare, ":") {
		return ""
	}
	if i := strings.LastIndexByte(bare, '@'); i > 0 {
		// A legacy v5 version_peer@version must not be mistaken for an alias.
		if prefix, _, ok := strings.Cut(bare, "_"); ok && sbom.IsResolvedVersion(prefix) {
			return ""
		}
		name, value = bare[:i], value[i+1:]
		bare = bare[i+1:]
	}
	if !sbom.IsResolvedVersion(bare) || strings.Contains(bare, "_") {
		return ""
	}
	return name + "@" + value
}

func pnpmCoordinate(key string) string {
	coord, _, _ := strings.Cut(key, "(")
	return coord
}

func pnpmDeps(node *yaml.Node, field string) []pnpmDep {
	var deps []pnpmDep
	for name, row := range pnpmFields(pnpmField(node, field)) {
		if row.Kind == yaml.MappingNode {
			row = pnpmField(row, "version")
		}
		if row == nil || row.Kind != yaml.ScalarNode {
			continue
		}
		if key := pnpmDepKey(name, row.Value); key != "" {
			deps = append(deps, pnpmDep{key: key, optional: field == "optionalDependencies"})
		}
	}
	return deps
}

func (Pnpm) Parse(ctx context.Context, in ParseInput) ([]sbom.Component, []sbom.Dependency, error) {
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	var doc yaml.Node
	if err := yaml.Unmarshal(in.Content, &doc); err != nil {
		return nil, nil, fmt.Errorf("parse pnpm-lock.yaml: %w", err)
	}
	if len(doc.Content) == 0 {
		return nil, nil, nil
	}
	root := doc.Content[0]
	base := in.PathScope()
	set := newComponentSet()
	purls := map[string]string{}
	packages := pnpmField(root, "packages")
	for spec, row := range pnpmFields(packages) {
		name, version, ok := pnpmSpecNameVersion(spec)
		if !ok {
			continue
		}
		purl := "pkg:npm/" + strings.Replace(name, "@", "%40", 1) + "@" + version
		c := sbom.Component{Name: name, Version: version, PURL: purl, Location: in.Path, Scope: base}
		if token := pnpmField(pnpmField(row, "resolution"), "integrity"); token != nil {
			c.Checksums = parseSubresourceIntegrity(token.Value)
		}
		set.add(c)
		purls[name+"@"+version] = purl
	}
	snapshots := pnpmField(root, "snapshots")
	if version := pnpmField(root, "lockfileVersion"); snapshots == nil && version != nil {
		major, _, _ := strings.Cut(version.Value, ".")
		if major == "5" || major == "6" {
			snapshots = packages
		}
	}
	graph := map[string][]pnpmDep{}
	for spec, row := range pnpmFields(snapshots) {
		name, version, ok := pnpmSpecNameVersion(spec)
		if !ok || purls[name+"@"+version] == "" {
			continue
		}
		key := strings.TrimPrefix(spec, "/")
		if strings.HasSuffix(key, "/"+version) { // v5 stores /name/version
			key = name + "@" + version
		}
		if _, dup := graph[key]; dup {
			return nil, nil, fmt.Errorf("duplicate pnpm snapshot at line %d", row.Line)
		}
		graph[key] = append(pnpmDeps(row, "dependencies"), pnpmDeps(row, "optionalDependencies")...)
	}
	scopes := pnpmScopes(ctx, root, graph, base)
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	byCoord := map[string]string{}
	for key, scope := range scopes {
		coord := pnpmCoordinate(key)
		if previous, ok := byCoord[coord]; ok {
			scope = sbom.MergeScope(previous, scope)
		}
		byCoord[coord] = scope
	}
	for i, c := range set.comps {
		coord := c.Name + "@" + c.Version
		if scope := byCoord[coord]; scope != "" {
			set.comps[i].Scope = scope
		} else if scopes != nil {
			set.comps[i].Scope = sbom.ScopeUnknown
			producerNotesFrom(ctx).add("pnpm " + coord + " has no path from an importer, scope unknown")
		}
	}
	return set.components(), pnpmResolveEdges(graph, purls, scopes, base), nil
}

// A key is queued only when an importer supplies a stronger scope. Even in a
// cycle a snapshot is expanded at most twice (development, then production).
func pnpmScopes(ctx context.Context, root *yaml.Node, graph map[string][]pnpmDep, base string) map[string]string {
	scopes := map[string]string{}
	var queue []string
	visit := func(dep pnpmDep, scope string) {
		key := dep.key
		if _, ok := graph[key]; !ok {
			kind := "dependency"
			if dep.optional {
				kind = "optional dependency"
			}
			producerNotesFrom(ctx).add("pnpm " + kind + " " + key + " has no matching snapshot, scope unknown")
			scopes[key] = sbom.ScopeUnknown
			return
		}
		if old := scopes[key]; old == "" || sbom.MergeScope(old, scope) != old {
			scopes[key] = scope
			queue = append(queue, key)
		}
	}
	// The lock's own location still counts. Within it, each importer's declared
	// dependency kind is authoritative, including a workspace named "docs".
	start := func(importer *yaml.Node) {
		for _, field := range []string{"dependencies", "optionalDependencies", "devDependencies"} {
			scope := base
			if field == "devDependencies" && base == sbom.ScopeProduction {
				scope = sbom.ScopeDevelopment
			}
			for _, dep := range pnpmDeps(importer, field) {
				visit(dep, scope)
			}
		}
	}
	if importers := pnpmField(root, "importers"); importers != nil {
		for _, importer := range pnpmFields(importers) {
			start(importer)
		}
	} else {
		start(root)
		if len(scopes) == 0 && pnpmField(root, "dependencies") == nil && pnpmField(root, "devDependencies") == nil && pnpmField(root, "optionalDependencies") == nil {
			return nil // Only a lock with no importer information can use all snapshot rows.
		}
	}
	for i := 0; i < len(queue) && ctx.Err() == nil; i++ {
		key := queue[i]
		for _, dep := range graph[key] {
			visit(dep, scopes[key])
		}
	}
	return scopes
}

// Collapse peer variants only after attributing each outgoing edge to its
// source snapshot. Required wins over optional within the same scope.
func pnpmResolveEdges(graph map[string][]pnpmDep, purls, scopes map[string]string, base string) []sbom.Dependency {
	targets := map[string]map[string]npmEdgeMeta{}
	for key, deps := range graph {
		ref := purls[pnpmCoordinate(key)]
		scope := scopes[key]
		if scope == "" {
			if scopes != nil {
				continue // no importer selected this peer context
			}
			scope = base // older locks may have no importer declarations
		}
		for _, dep := range deps {
			target := purls[pnpmCoordinate(dep.key)]
			if target == "" || target == ref || scopes[dep.key] == sbom.ScopeUnknown {
				continue
			}
			if targets[ref] == nil {
				targets[ref] = map[string]npmEdgeMeta{}
			}
			meta := npmEdgeMeta{scope: scope, optional: dep.optional}
			if prev, ok := targets[ref][target]; ok {
				// A dev-only requirement cannot make an optional production path mandatory.
				if prev.scope == scope {
					meta.optional = prev.optional && dep.optional
				} else if sbom.MergeScope(prev.scope, scope) == prev.scope {
					continue
				}
			}
			targets[ref][target] = meta
		}
	}
	var edges []sbom.Dependency
	for _, ref := range slices.Sorted(maps.Keys(targets)) {
		groups := map[npmEdgeMeta]int{}
		for _, target := range slices.Sorted(maps.Keys(targets[ref])) {
			meta := targets[ref][target]
			i, ok := groups[meta]
			if !ok {
				i = len(edges)
				groups[meta] = i
				edges = append(edges, sbom.Dependency{Ref: ref, Scope: meta.scope, Optional: meta.optional})
			}
			edges[i].DependsOn = append(edges[i].DependsOn, target)
		}
	}
	return edges
}

// pnpmSpecNameVersion splits a pnpm-lock `packages:` key into (name, version), across lockfile versions:
//
//	v9: lodash@4.17.21 @babel/core@7.23.0
//	v6: /lodash@4.17.21(react@18.0.0) /@babel/core@7.23.0
//	v5: /lodash/4.17.21 /@babel/core/7.23.0
//
// It strips a leading `/` and any `(peer…)` suffix, then splits on the version separator: the last `@`
// AFTER index 0 (v6/v9 – a leading `@` is the scope, not the separator), else the last `/` (v5). The
// version must be a resolved (pinned) version, else the key is dropped.
func pnpmSpecNameVersion(spec string) (name, version string, ok bool) {
	spec = strings.TrimPrefix(spec, "/")
	if i := strings.IndexByte(spec, '('); i >= 0 {
		spec = spec[:i] // drop the peer-deps suffix (v6); it may itself contain '@', so strip before splitting
	}
	sep := -1
	for i := 1; i < len(spec); i++ { // last '@' after index 0 = the v6/v9 separator
		if spec[i] == '@' {
			sep = i
		}
	}
	if sep < 0 { // no '@' after the scope → v5 `name/version`
		sep = strings.LastIndexByte(spec, '/')
	}
	if sep <= 0 || sep == len(spec)-1 {
		return "", "", false
	}
	name, version = spec[:sep], spec[sep+1:]
	if name == "" || !sbom.IsResolvedVersion(version) {
		return "", "", false
	}
	return name, version, true
}
