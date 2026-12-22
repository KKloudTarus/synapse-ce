package ownsbom

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"iter"
	"maps"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/KKloudTarus/synapse-ce/internal/domain/sbom"
)

// Pnpm reads package coordinates from packages and graph nodes from snapshots
// (v9) or packages (v5/v6). A lock can hold two YAML documents (see pnpmDocuments).
type Pnpm struct{}

func (Pnpm) Ecosystem() string { return "npm" }
func (Pnpm) Markers() []string { return []string{"pnpm-lock.yaml"} }

type pnpmDep struct {
	key      string
	local    string
	optional bool
	// name is the name the dependency was declared under, and specifier the literal request the importer
	// recorded for it (a v6 or v9 specifier field, or the v5 specifiers map). Snapshot rows record no
	// request, so specifier stays empty there.
	name      string
	specifier string
	// legacyPeer marks a key read from a v5 peer suffix (1.0.0_react@18.2.0 or
	// /plugin/1.0.0_react@18.2.0). Only such a key needs its own peer snapshot in
	// a lock without importers; a v6 or v9 peer group collapses as before.
	legacyPeer bool
	// source is the lock key of a selection that has no key: a remote tarball, a git commit, a file: path
	// or a v5 package from a second registry. remote marks the first two.
	source string
	remote bool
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

// pnpmLegacyPeerVersion matches the version that opens a legacy v5 peer suffix
// (1.0.0_react@17.0.2): a full major.minor.patch with optional prerelease and
// build. A package name that starts with a digit and holds an underscore
// (3d_tool) does not match, so its package ID still resolves as an alias.
var pnpmLegacyPeerVersion = regexp.MustCompile(`^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$`)

// A resolved value is a version or the real package ID behind an alias.
// Only the part before the first peer group can identify an alias. A v6 lock
// writes the aliased package ID with a leading slash (/ms@2.1.3); the slash is
// dropped here exactly as it is dropped from the snapshot keys, so the alias
// resolves to the same coordinate. A v5 lock writes it as /name/version
// (/safe-execa/0.1.1), the form of its packages keys, and resolves to the
// same name@version key. A v5 alias with a peer context
// (/plugin/1.0.0_react@18.2.0) resolves to the graph key of that packages row,
// whose coordinate is plugin@1.0.0. A plain v5 value with a peer suffix
// (plugin: 1.0.0_react@18.2.0) resolves to that same packages row under the
// declared name. A slash or npm: prefix marks the value as an
// explicit package ID, so a package whose name opens with a full version and an
// underscore (/1.0.0_tool@2.0.0) is never read as a legacy v5 peer suffix.
func pnpmDepKey(name, value string) string {
	key, _ := pnpmResolveDepKey(name, value)
	return key
}

// pnpmResolveDepKey is pnpmDepKey that also reports whether the key came from a
// legacy v5 peer suffix.
func pnpmResolveDepKey(name, value string) (key string, legacyPeer bool) {
	slashed := strings.HasPrefix(value, "/")
	explicit := slashed || strings.HasPrefix(value, "npm:")
	value = strings.TrimPrefix(value, "npm:")
	value = strings.TrimPrefix(value, "/")
	bare, _, _ := strings.Cut(value, "(")
	if name == "" || strings.Contains(bare, ":") {
		return "", false
	}
	if slashed {
		if _, _, key, ok := pnpmV5PeerKey(bare); ok {
			return key, true
		}
	}
	if slashed && strings.LastIndexByte(bare, '@') <= 0 {
		pkg, version, ok := pnpmSpecNameVersion(bare)
		if !ok || strings.Contains(version, "_") {
			return "", false
		}
		return pkg + "@" + version, false
	}
	if prefix, _, ok := strings.Cut(bare, "_"); ok && !explicit && pnpmLegacyPeerVersion.MatchString(prefix) {
		// A bare legacy v5 version_peers value (plugin: 1.0.0_react@18.2.0) is the
		// declared package itself in one peer context, never an alias: the @ in the
		// suffix belongs to the peer. It resolves to the graph key of the matching
		// /plugin/1.0.0_react@18.2.0 packages row. With no such row the key matches
		// no snapshot, so it is reported as unresolved and gives no edge.
		if _, _, key, ok := pnpmV5PeerKey(name + "/" + bare); ok {
			return key, true
		}
		return "", false
	}
	if i := strings.LastIndexByte(bare, '@'); i > 0 {
		name, value = bare[:i], value[i+1:]
		bare = bare[i+1:]
	}
	if !sbom.IsResolvedVersion(bare) || strings.Contains(bare, "_") {
		return "", false
	}
	return name + "@" + value, false
}

// pnpmQueryURL matches the plain URL with a query that pnpm writes in a resolution line
// (resolution: {tarball: https://host/kit.tgz?id=1}). It is valid YAML, but yaml.v3 rejects the question
// mark there. Only that line is matched, so quoted text such as a deprecation message is left alone.
var pnpmQueryURL = regexp.MustCompile(`(?m)(^ +resolution: \{(?:[^'"{}\n]*, )?(?:tarball|repo): )(https?://[^\s,{}']*\?[^\s,{}']*)([,}])`)

// pnpmCommitSegment matches the commit that ends a v5 or v6 git ID. Only a full commit may carry a v5 peer
// suffix, because a registry package can be named deadbeef_kit.
var pnpmCommitSegment = regexp.MustCompile(`^(?:[0-9a-f]{7,}$|[0-9a-f]{40}_)`)

// pnpmSource returns the lock key of a resolved value outside the registry, or "" for a registry, link: or
// workspace: value, and reports whether the source is remote. A v9 lock writes the URL
// (https://host/kit.tgz, git+ssh://git@host/kit.git#commit), with name@ in front in a key or an alias.
// A v5 or v6 lock drops the scheme and writes @host/kit.tgz for a tarball and host/owner/kit/commit for
// git. A registry value there never opens with @, and ends in a version, never in a bare commit.
func pnpmSource(name, value string, legacy bool) (key string, remote bool) {
	id, _, _ := strings.Cut(value, "(")
	if legacy && strings.HasPrefix(id, "@") {
		return value, true // before the scheme check: @user+token@npm:8080/kit.tgz keeps its port
	}
	if before, _, ok := strings.Cut(id, ":"); ok {
		at := strings.LastIndexByte(before, '@')
		scheme := before[at+1:]
		switch scheme {
		case "link", "workspace", "npm", "runtime":
			return "", false
		}
		if at < 0 && !legacy {
			value = name + "@" + value
		}
		return value, scheme != "file"
	}
	if i := strings.LastIndexByte(id, '/'); legacy && i > 0 && !strings.HasPrefix(id, "/@") && pnpmCommitSegment.MatchString(id[i+1:]) {
		return value, true
	}
	return "", false
}

func pnpmCoordinate(key string) string {
	coord, _, _ := strings.Cut(key, "(")
	return coord
}

func pnpmDeps(node *yaml.Node, field string, legacy bool) []pnpmDep {
	var deps []pnpmDep
	// A v5 lock keeps each importer request in a specifiers map beside the dependency groups.
	specifiers := pnpmField(node, "specifiers")
	for name, row := range pnpmFields(pnpmField(node, field)) {
		aliased := false
		specifier := ""
		if row.Kind == yaml.MappingNode {
			// A v6 or v9 importer row keeps its specifier. An npm: specifier marks the
			// version as the aliased package ID (1.0.0_tool@2.0.0), never as a legacy
			// v5 peer suffix, even without a leading slash.
			if spec := pnpmField(row, "specifier"); spec != nil && spec.Kind == yaml.ScalarNode {
				aliased = strings.HasPrefix(spec.Value, "npm:")
				specifier = spec.Value
			}
			row = pnpmField(row, "version")
		} else if spec := pnpmField(specifiers, name); spec != nil && spec.Kind == yaml.ScalarNode {
			specifier = spec.Value
		}
		if row == nil || row.Kind != yaml.ScalarNode {
			continue
		}
		value := row.Value
		if local, ok := strings.CutPrefix(value, "link:"); ok {
			deps = append(deps, pnpmDep{local: local, optional: field == "optionalDependencies", name: name, specifier: specifier})
			continue
		}
		if source, remote := pnpmSource(name, value, legacy); source != "" {
			deps = append(deps, pnpmDep{source: source, remote: remote, optional: field == "optionalDependencies", name: name})
			continue
		}
		if aliased && !strings.HasPrefix(value, "/") && !strings.HasPrefix(value, "npm:") {
			value = "npm:" + value
		}
		if key, legacyPeer := pnpmResolveDepKey(name, value); key != "" {
			deps = append(deps, pnpmDep{key: key, optional: field == "optionalDependencies", legacyPeer: legacyPeer, name: name, specifier: specifier})
		} else {
			// A v5 value from a second registry (host/kit/1.0.0) is its own lock key.
			deps = append(deps, pnpmDep{source: value, optional: field == "optionalDependencies", name: name})
		}
	}
	return deps
}

// maxPnpmDocuments is the most documents pnpm writes to one lock.
const maxPnpmDocuments = 2

// pnpmDocuments splits a lock into the project's document and pnpm's own. pnpm 11 and later can write a
// first document that locks configDependencies and pnpm itself. The project's document is always the last.
// A layout pnpm does not write is described in problem, and the returned documents may not be the whole lock.
func pnpmDocuments(content []byte) (project, tooling *yaml.Node, problem string, err error) {
	decoder := yaml.NewDecoder(bytes.NewReader(pnpmQueryURL.ReplaceAll(content, []byte("$1'$2'$3"))))
	var docs []*yaml.Node
	for {
		var doc yaml.Node
		if err := decoder.Decode(&doc); errors.Is(err, io.EOF) {
			break
		} else if err != nil {
			return nil, nil, "", fmt.Errorf("parse pnpm-lock.yaml: %w", err)
		}
		if len(docs) == maxPnpmDocuments {
			return nil, nil, "", fmt.Errorf("parse pnpm-lock.yaml: more than %d documents", maxPnpmDocuments)
		}
		docs = append(docs, doc.Content[0])
	}
	if len(docs) == 0 {
		return nil, nil, "holds no document", nil
	}
	project = docs[len(docs)-1]
	if pnpmIsTooling(docs[0]) {
		tooling = docs[0]
	} else if len(docs) > 1 {
		problem = "starts with a document that is not pnpm's own"
	}
	if pnpmIsTooling(project) || len(docs) > 1 && pnpmField(project, "importers") == nil && pnpmField(project, "packages") == nil {
		return nil, tooling, "does not end with the project's document", nil
	}
	return project, tooling, problem, nil
}

// pnpmIsTooling reports whether a document is the one pnpm writes for itself: a single "." importer that
// has configDependencies or packageManagerDependencies and no dependencies of the project.
func pnpmIsTooling(root *yaml.Node) bool {
	importers := pnpmField(root, "importers")
	project := pnpmField(importers, ".")
	if project == nil || len(importers.Content) != 2 {
		return false
	}
	for _, field := range []string{"dependencies", "devDependencies", "optionalDependencies"} {
		if pnpmField(project, field) != nil {
			return false
		}
	}
	return pnpmField(project, "configDependencies") != nil || pnpmField(project, "packageManagerDependencies") != nil
}

// PnpmProjectDocument returns the document of a pnpm-lock.yaml that holds the project's own dependencies.
// It fails when the lock cannot be read to its end or has a layout pnpm does not write.
func PnpmProjectDocument(content []byte) (*yaml.Node, error) {
	project, _, problem, err := pnpmDocuments(content)
	if err != nil {
		return nil, err
	}
	if problem != "" {
		return nil, errors.New("pnpm-lock.yaml " + problem)
	}
	return project, nil
}

// pnpmVersion returns the major lockfileVersion and whether this parser knows its layout. Version 12 has the
// layout of version 9, and version 13 has another one.
func pnpmVersion(root *yaml.Node) (major string, known bool) {
	version := pnpmField(root, "lockfileVersion")
	if version == nil {
		return "", false
	}
	major, _, _ = strings.Cut(version.Value, ".")
	return major, slices.Contains([]string{"5", "6", "9", "12"}, major)
}

func (Pnpm) Parse(ctx context.Context, in ParseInput) ([]sbom.Component, []sbom.Dependency, error) {
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	project, tooling, problem, err := pnpmDocuments(in.Content)
	if err != nil {
		return nil, nil, err
	}
	for _, root := range []*yaml.Node{project, tooling} {
		if _, known := pnpmVersion(root); !known && root != nil && problem == "" {
			problem = "has a lockfileVersion this parser does not know"
		}
	}
	if problem != "" {
		producerNotesFrom(ctx).markMissingRequiredSelection()
		producerNotesFrom(ctx).add("pnpm-lock.yaml " + problem + ", so the inventory can lack packages")
	}
	var components []sbom.Component
	var edges []sbom.Dependency
	if project != nil {
		if components, edges, err = pnpmParseProject(ctx, in, project); err != nil {
			return nil, nil, err
		}
	}
	if tooling != nil {
		extra, err := pnpmToolingComponents(ctx, in, tooling, components)
		if err != nil {
			return nil, nil, err
		}
		components = append(components, extra...)
	}
	return components, edges, nil
}

// pnpmToolingComponents lists the packages of pnpm's own document as development dependencies, without
// edges, because the project's package.json does not declare them as dependencies. A version that the
// project also uses keeps the project's component.
func pnpmToolingComponents(ctx context.Context, in ParseInput, root *yaml.Node, project []sbom.Component) ([]sbom.Component, error) {
	scope := in.PathScope()
	if scope == sbom.ScopeProduction {
		scope = sbom.ScopeDevelopment
	}
	set, purls, legacy := pnpmPackages(in, root, scope)
	graph, rows, err := pnpmGraph(root, purls, legacy)
	if err != nil {
		return nil, err
	}
	pnpmDiscloseRemote(ctx, root, graph, rows, legacy)
	used := map[string]bool{}
	for _, c := range project {
		used[c.PURL] = true
	}
	return slices.DeleteFunc(set.components(), func(c sbom.Component) bool { return used[c.PURL] }), nil
}

// pnpmPackages reads the packages map into components, and maps each name@version to its package URL.
func pnpmPackages(in ParseInput, root *yaml.Node, scope string) (set *componentSet, purls map[string]string, legacy bool) {
	set, purls = newComponentSet(), map[string]string{}
	major, _ := pnpmVersion(root)
	legacy = major == "5" || major == "6"
	for spec, row := range pnpmFields(pnpmField(root, "packages")) {
		// A URL such as https://user:token@10.0.0.5/kit.tgz would otherwise split into a name and a version.
		if _, remote := pnpmSource("", spec, legacy); remote {
			continue
		}
		name, version, ok := pnpmSpecNameVersion(spec)
		if !ok {
			continue
		}
		purl := "pkg:npm/" + strings.Replace(name, "@", "%40", 1) + "@" + version
		c := sbom.Component{Name: name, Version: version, PURL: purl, Location: in.Path, Scope: scope}
		if token := pnpmField(pnpmField(row, "resolution"), "integrity"); token != nil {
			c.Checksums = parseSubresourceIntegrity(token.Value)
		}
		set.add(c)
		purls[name+"@"+version] = purl
	}
	return set, purls, legacy
}

// pnpmGraph reads the dependencies of each listed package by graph key, and of every row by its lock key,
// for a selection with no graph key.
func pnpmGraph(root *yaml.Node, purls map[string]string, legacy bool) (graph, rows map[string][]pnpmDep, err error) {
	snapshots := pnpmField(root, "snapshots")
	if snapshots == nil && legacy {
		snapshots = pnpmField(root, "packages")
	}
	graph, rows = map[string][]pnpmDep{}, map[string][]pnpmDep{}
	for spec, row := range pnpmFields(snapshots) {
		name, version, ok := pnpmSpecNameVersion(spec)
		deps := append(pnpmDeps(row, "dependencies", legacy), pnpmDeps(row, "optionalDependencies", legacy)...)
		rows[spec] = deps
		if !ok || purls[name+"@"+version] == "" {
			continue
		}
		key := strings.TrimPrefix(spec, "/")
		if _, _, peerKey, ok := pnpmV5PeerKey(key); ok { // v5 stores /name/version_peers
			key = peerKey
		} else if strings.HasSuffix(key, "/"+version) { // v5 stores /name/version
			key = name + "@" + version
		}
		if _, dup := graph[key]; dup {
			return nil, nil, fmt.Errorf("duplicate pnpm snapshot at line %d", row.Line)
		}
		graph[key] = deps
	}
	return graph, rows, nil
}

func pnpmParseProject(ctx context.Context, in ParseInput, root *yaml.Node) ([]sbom.Component, []sbom.Dependency, error) {
	base := in.PathScope()
	set, purls, legacy := pnpmPackages(in, root, base)
	graph, rows, err := pnpmGraph(root, purls, legacy)
	if err != nil {
		return nil, nil, err
	}
	pnpmDiscloseRemote(ctx, root, graph, rows, legacy)
	scopes := pnpmScopes(ctx, root, graph, base, legacy)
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
	components, refs := pnpmSnapshotComponents(in, set.components(), graph, scopes, base)
	edges := pnpmResolveEdges(graph, purls, refs, scopes, base)
	owners := pnpmWorkspaceOwners(in, pnpmField(root, "importers"), base)
	edges = append(edges, pnpmProjectEdges(pnpmProjectRef(in.Dir), ".", pnpmProjectImporter(root), purls, refs, scopes, owners, base, true, legacy)...)
	for _, dir := range slices.Sorted(maps.Keys(owners)) {
		owner := owners[dir]
		edges = append(edges, pnpmProjectEdges(owner.component.DependencyID(), dir, owner.importer, purls, refs, scopes, owners, base, false, legacy)...)
		components = append(components, owner.component)
	}
	return components, edges, nil
}

// pnpmProjectImporter returns the declarations of the project that owns the lock: the "." importer, or
// the document itself in a single-project v5/v6 lock. Other workspace importers are never the project.
func pnpmProjectImporter(root *yaml.Node) *yaml.Node {
	if importers := pnpmField(root, "importers"); importers != nil {
		return pnpmField(importers, ".")
	}
	return root
}

// pnpmProjectRef names the project from the package.json beside the lock, the same name@version identity
// npm reads from its lock's root entry. The lock does not record it, and an unnamed project has no
// identity to own links, so it keeps the existing rootless graph.
func pnpmProjectRef(dir string) string {
	if dir == "" {
		return ""
	}
	content, ok := readManifestFile(filepath.Join(dir, "package.json"))
	if !ok {
		return ""
	}
	name, version := pnpmManifestIdentity(content)
	if name == "" {
		return ""
	}
	purl := "pkg:npm/" + strings.Replace(name, "@", "%40", 1)
	if version != "" {
		purl += "@" + version
	}
	return purl
}

func pnpmManifestIdentity(content []byte) (name, version string) {
	var manifest struct {
		Name    string `json:"name"`
		Version string `json:"version"`
	}
	if json.Unmarshal(content, &manifest) != nil {
		return "", ""
	}
	name, version = strings.TrimSpace(manifest.Name), strings.TrimSpace(manifest.Version)
	if !validNPMName(name) || strings.ContainsAny(version, "/\\:@ ") {
		return "", ""
	}
	return name, version
}

// pnpmProjectEdges resolves one importer's declarations to the selected external
// snapshots and to known local workspace members.
func pnpmProjectEdges(ref, dir string, project *yaml.Node, purls map[string]string, refs pnpmSnapshotRefs, scopes map[string]string, owners map[string]pnpmWorkspaceOwner, base string, projectRoot, legacy bool) []sbom.Dependency {
	if ref == "" || project == nil || scopes == nil {
		return nil
	}
	targets := map[string]npmEdgeMeta{}
	declared := map[string][]sbom.DependencyDeclaration{}
	for _, field := range []string{"dependencies", "optionalDependencies", "devDependencies"} {
		scope := base
		if field == "devDependencies" && base == sbom.ScopeProduction {
			scope = sbom.ScopeDevelopment
		}
		for _, dep := range pnpmDeps(project, field, legacy) {
			target := refs.resolve(dep.key, purls)
			if dep.local != "" {
				target = pnpmWorkspaceTarget(dir, dep.local, owners)
			}
			if target == "" || target == ref || scopes[dep.key] == sbom.ScopeUnknown {
				continue
			}
			meta := npmEdgeMeta{scope: scope, optional: dep.optional}
			if dep.local != "" {
				// pnpm scopes each member from its own importer, so a dev link cannot demote the member's
				// production dependencies. The declaration keeps the dev group.
				meta.scope = base
			}
			targets[target] = pnpmMergeEdge(targets, target, meta)
			declared[target] = append(declared[target], sbom.DependencyDeclaration{
				Name: dep.name, Group: field, Target: target, Request: pnpmExportableRequest(dep.specifier),
			})
		}
	}
	edges := pnpmGroupEdges(nil, ref, targets, projectRoot)
	for i := range edges {
		pnpmAttachDeclarations(&edges[i], declared)
	}
	return edges
}

// pnpmAttachDeclarations copies the declarations behind each target of one project row onto it, sorted by
// target, group and name. A target gets a RequestedRanges entry only when every declaration of it carries
// the same request; a missing or differing request leaves the range unknown, and Declarations still
// keeps each request with its own name and group.
func pnpmAttachDeclarations(edge *sbom.Dependency, declared map[string][]sbom.DependencyDeclaration) {
	for _, target := range edge.DependsOn {
		decls := declared[target]
		if len(decls) == 0 {
			continue
		}
		request := decls[0].Request
		for _, d := range decls[1:] {
			if d.Request != request {
				request = ""
				break
			}
		}
		if request != "" {
			if edge.RequestedRanges == nil {
				edge.RequestedRanges = map[string]string{}
			}
			edge.RequestedRanges[target] = request
		}
		edge.Declarations = append(edge.Declarations, decls...)
	}
	slices.SortFunc(edge.Declarations, func(a, b sbom.DependencyDeclaration) int {
		if c := strings.Compare(a.Target, b.Target); c != 0 {
			return c
		}
		if c := strings.Compare(a.Group, b.Group); c != 0 {
			return c
		}
		return strings.Compare(a.Name, b.Name)
	})
}

// pnpmExportableRequest returns an importer specifier when it is a version request: a range, an exact
// version, a dist-tag, or a registry alias (npm:name or npm:name@range). Anything else returns "": a
// local path (link:, file:, workspace:, ./dir), a git or tarball URL, which can embed credentials, and a
// hosted shorthand (user/repo). The target still resolves; only the literal is withheld.
func pnpmExportableRequest(spec string) string {
	spec = strings.TrimSpace(spec)
	if spec == "" || len(spec) > 256 || strings.ContainsAny(spec, "\\\n\r\t") {
		return ""
	}
	if rest, ok := strings.CutPrefix(spec, "npm:"); ok {
		name, version := rest, ""
		if n := lockedNPMName(rest); n != "" {
			name, version = n, rest[len(n)+1:]
			if version == "" {
				return ""
			}
		}
		if !validNPMName(name) || strings.ContainsAny(version, ":/@") || strings.HasPrefix(version, ".") {
			return ""
		}
		return spec
	}
	if strings.ContainsAny(spec, ":/@") || strings.HasPrefix(spec, ".") {
		return ""
	}
	return spec
}

// pnpmMergeEdge keeps the stronger declaration of one relationship. Required wins over optional within
// a scope, and a dev-only requirement cannot make an optional production path mandatory.
func pnpmMergeEdge(targets map[string]npmEdgeMeta, target string, meta npmEdgeMeta) npmEdgeMeta {
	prev, ok := targets[target]
	switch {
	case !ok:
		return meta
	case prev.scope == meta.scope:
		meta.optional = prev.optional && meta.optional
		return meta
	case sbom.MergeScope(prev.scope, meta.scope) == prev.scope:
		return prev
	default:
		return meta
	}
}

// pnpmGroupEdges appends one row per scope and optionality, with sorted targets.
func pnpmGroupEdges(edges []sbom.Dependency, ref string, targets map[string]npmEdgeMeta, projectRoot bool) []sbom.Dependency {
	groups := map[npmEdgeMeta]int{}
	for _, target := range slices.Sorted(maps.Keys(targets)) {
		meta := targets[target]
		i, ok := groups[meta]
		if !ok {
			i = len(edges)
			groups[meta] = i
			edges = append(edges, sbom.Dependency{Ref: ref, ProjectRoot: projectRoot, Scope: meta.scope, Optional: meta.optional})
		}
		edges[i].DependsOn = append(edges[i].DependsOn, target)
	}
	return edges
}

// pnpmDiscloseRemote records each remote tarball or git package that some importer requires. Such a package
// has no registry identity, so it is never a component. Only required declarations are followed, so a
// package behind an optional one is not required, while a package that is optional on one path and
// required on another is. The note names the declaration, never the locator, which can carry credentials.
func pnpmDiscloseRemote(ctx context.Context, root *yaml.Node, graph, rows map[string][]pnpmDep, legacy bool) {
	var queue []pnpmDep
	start := func(importer *yaml.Node) {
		for _, field := range []string{"dependencies", "devDependencies", "configDependencies", "packageManagerDependencies"} {
			queue = append(queue, pnpmDeps(importer, field, legacy)...)
		}
	}
	if importers := pnpmField(root, "importers"); importers != nil {
		for _, importer := range pnpmFields(importers) {
			start(importer)
		}
	} else {
		start(root)
	}
	seen := map[string]bool{}
	for i := 0; i < len(queue) && ctx.Err() == nil; i++ {
		dep := queue[i]
		if dep.optional {
			continue
		}
		if dep.remote {
			name := dep.name
			if !validNPMName(name) {
				name = "a package"
			}
			producerNotesFrom(ctx).markMissingRequiredSelection()
			producerNotesFrom(ctx).add("pnpm-lock.yaml requires " + name + " from a remote tarball or git source, which the inventory does not list")
		}
		key, deps := dep.key, graph[dep.key]
		if dep.source != "" {
			key, deps = dep.source, rows[dep.source]
		}
		if !seen[key] {
			seen[key] = true
			queue = append(queue, deps...)
		}
	}
}

// A key is queued only when an importer supplies a stronger scope. Even in a
// cycle a snapshot is expanded at most twice (development, then production).
func pnpmScopes(ctx context.Context, root *yaml.Node, graph map[string][]pnpmDep, base string, legacy bool) map[string]string {
	scopes := map[string]string{}
	var queue []string
	visit := func(dep pnpmDep, scope string) {
		key := dep.key
		if key == "" {
			return
		}
		if _, ok := graph[key]; !ok {
			kind := "dependency"
			if dep.optional {
				kind = "optional dependency"
			}
			shown := key
			if strings.Contains(key, ":") {
				shown = pnpmCoordinate(key) // a v9 peer group can hold a URL
			}
			producerNotesFrom(ctx).add("pnpm " + kind + " " + shown + " has no matching snapshot, scope unknown")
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
	project := pnpmProjectImporter(root)
	start := func(importer *yaml.Node) {
		for _, field := range []string{"dependencies", "optionalDependencies", "devDependencies"} {
			scope := base
			if field == "devDependencies" && base == sbom.ScopeProduction {
				scope = sbom.ScopeDevelopment
			}
			for _, dep := range pnpmDeps(importer, field, legacy) {
				if importer == project && !dep.optional && dep.key != "" {
					// A required external selection of the lock's own project that no snapshot row holds leaves
					// the component the manifest pins outside the inventory. That is a per-generation
					// structured fact, not a wording detail, so the resolution decision can score it.
					if _, ok := graph[dep.key]; !ok {
						producerNotesFrom(ctx).markMissingRequiredSelection()
					}
				}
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

// Required wins over optional within the same scope and snapshot relationship.
func pnpmResolveEdges(graph map[string][]pnpmDep, purls map[string]string, refs pnpmSnapshotRefs, scopes map[string]string, base string) []sbom.Dependency {
	targets := map[string]map[string]npmEdgeMeta{}
	for key, deps := range graph {
		ref := refs.resolve(key, purls)
		scope := scopes[key]
		if scope == "" {
			if scopes != nil {
				continue // no importer selected this peer context
			}
			scope = base // older locks may have no importer declarations
		}
		for _, dep := range deps {
			target := refs.resolve(dep.key, purls)
			if target == "" || target == ref || scopes[dep.key] == sbom.ScopeUnknown {
				continue
			}
			if scopes == nil && dep.legacyPeer && !pnpmSnapshotSelected(graph, dep.key) {
				continue // a legacy peer value in a lock without importers needs its own peer snapshot
			}
			if targets[ref] == nil {
				targets[ref] = map[string]npmEdgeMeta{}
			}
			targets[ref][target] = pnpmMergeEdge(targets[ref], target, npmEdgeMeta{scope: scope, optional: dep.optional})
		}
	}
	var edges []sbom.Dependency
	for _, ref := range slices.Sorted(maps.Keys(targets)) {
		edges = pnpmGroupEdges(edges, ref, targets[ref], false)
	}
	return edges
}

// pnpmSnapshotSelected reports whether a legacy v5 peer key may collapse to its base coordinate. Such
// a key (thing@1.0.0(react@18.2.0), read from thing: 1.0.0_react@18.2.0) names one packages row, so it
// collapses only when that row exists. The importer path already marks it ScopeUnknown; a lock without
// importers has no scopes, so this check keeps the base coordinate from standing in for the missing
// context. A v6 or v9 peer group (bytes: 3.1.2(supports-color@8.1.1)) is never passed here: those
// locks key the target by its base coordinate, so the edge collapses as it always has. A key without a
// peer context is its own coordinate and needs no snapshot.
func pnpmSnapshotSelected(graph map[string][]pnpmDep, key string) bool {
	if pnpmCoordinate(key) == key {
		return true
	}
	_, ok := graph[key]
	return ok
}

// pnpmSpecNameVersion splits a pnpm-lock `packages:` key into (name, version), across lockfile versions:
//
//	v9: lodash@4.17.21 @babel/core@7.23.0
//	v6: /lodash@4.17.21(react@18.0.0) /@babel/core@7.23.0
//	v5: /lodash/4.17.21 /@babel/core/7.23.0 /plugin/1.0.0_react@18.2.0
//
// It strips a leading `/` and any `(peer…)` suffix. A v5 key with a `_peer` suffix is split on the slash
// after the name first, because the suffix may itself hold `@`. Otherwise it splits on the version
// separator: the last `@` AFTER index 0 (v6/v9 – a leading `@` is the scope, not the separator), else the
// last `/` (v5). The version must be a resolved (pinned) version, else the key is dropped.
func pnpmSpecNameVersion(spec string) (name, version string, ok bool) {
	spec = strings.TrimPrefix(spec, "/")
	if i := strings.IndexByte(spec, '('); i >= 0 {
		spec = spec[:i] // drop the peer-deps suffix (v6); it may itself contain '@', so strip before splitting
	}
	if name, version, _, ok := pnpmV5PeerKey(spec); ok {
		return name, version, true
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

// pnpmV5PeerKey reads a v5 package ID that carries a peer suffix, name/version_peers, with the leading
// slash removed: plugin/1.0.0_react@18.2.0 or @scope/pkg/1.0.0_@babel+core@7.23.0. The slash after the
// name separates the version, and the version ends at the first underscore, so an @ in the peer suffix
// is never read as the version separator. v5 writes a scoped peer as scope+name, so the suffix holds no
// slash. The key it returns, name@version(peers), keeps one peer context apart from another, and its
// coordinate is name@version. Any other shape, including a v6 or v9 ID and a v5 ID without peers, is
// left to the general split.
func pnpmV5PeerKey(spec string) (name, version, key string, ok bool) {
	if strings.ContainsAny(spec, "()") { // a v6 or v9 peer context, never a v5 ID
		return "", "", "", false
	}
	parts := strings.Split(spec, "/")
	want := 2
	if strings.HasPrefix(spec, "@") {
		want = 3
	}
	if len(parts) != want {
		return "", "", "", false
	}
	version, peers, cut := strings.Cut(parts[want-1], "_")
	if !cut || peers == "" || !pnpmLegacyPeerVersion.MatchString(version) || !sbom.IsResolvedVersion(version) {
		return "", "", "", false
	}
	name = strings.Join(parts[:want-1], "/")
	if !validNPMName(name) {
		return "", "", "", false
	}
	return name, version, name + "@" + version + "(" + peers + ")", true
}
