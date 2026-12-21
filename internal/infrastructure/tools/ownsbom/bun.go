package ownsbom

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"

	"github.com/KKloudTarus/synapse-ce/internal/domain/sbom"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/Masterminds/semver/v3"
)

// Bun reads the text lock's physical package tree. Its keys are install paths,
// including aliases, while each record's first element identifies the package.
type Bun struct{}

// Ecosystem identifies this parser's package ecosystem (Bun resolves npm packages).
func (Bun) Ecosystem() string { return "npm" }

// Markers are the lockfile basenames Bun claims. bun.lockb, the older binary format, is deliberately not
// claimed: it cannot be read without Bun itself, and silently claiming it would report an empty inventory
// for a repository that has dependencies.
func (Bun) Markers() []string { return []string{"bun.lock"} }

const maxBunLockBytes = 32 << 20

// maxBunCopyWork bounds the requests partitionBunCopies compares over all its passes. Real lockfiles stay far
// below it; about a second of work on a hostile one.
const maxBunCopyWork = 1 << 20

// maxBunIntegrityChars bounds the integrity string of one entry before it is split. A real value is one
// "sha512-<base64>" token (about 95 characters), or two with a legacy sha1 beside it.
const maxBunIntegrityChars = 1024

// bunPackageEntry is one packages-map value. Bun writes a heterogeneous array, so it is decoded as raw
// messages and each position is read for what it is known to hold: the package spec, the registry, the
// dependency maps, and, for a registry package, the integrity string.
type bunPackageEntry []json.RawMessage

// bunDependencyMaps is the third array element: the package's own dependency maps.
type bunDependencyMaps struct {
	Unresolved           []string          `json:"unresolved"`
	OptionalPeers        []string          `json:"optionalPeers"`
	Dependencies         map[string]string `json:"dependencies"`
	OptionalDependencies map[string]string `json:"optionalDependencies"`
	PeerDependencies     map[string]string `json:"peerDependencies"`
}

type bunLock struct {
	LockfileVersion int                        `json:"lockfileVersion"`
	Packages        map[string]bunPackageEntry `json:"packages"`
	Workspaces      map[string]bunWorkspace    `json:"workspaces"`
}

type bunWorkspace struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

// bunProvider names the package an install key supplies, so a peer request can be checked against it. A local
// workspace has a name and, when known, a version but no PURL.
type bunProvider struct {
	name, version string
	workspace     bool
}

// Parse extracts the resolved Bun packages and their edges from a bun.lock.
func (Bun) Parse(ctx context.Context, in ParseInput) ([]sbom.Component, []sbom.Dependency, error) {
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	if len(in.Content) > maxBunLockBytes {
		return nil, nil, fmt.Errorf("%w: bun.lock exceeds %d bytes", shared.ErrValidation, maxBunLockBytes)
	}
	var lock bunLock
	if err := json.Unmarshal(relaxJSON(in.Content), &lock); err != nil {
		return nil, nil, fmt.Errorf("parse bun.lock: %w", err)
	}
	baseScope := in.PathScope()
	// slots maps a parent install path to the children installed directly under it, by request name, and
	// names each child's own install key. A local or protocol entry keeps its key, so it still shadows a
	// hoisted registry copy, but has no PURL in purls.
	slots := make(map[string]map[string]string)
	purls := make(map[string]string)
	providers := make(map[string]bunProvider)
	digests := make(bunDigests)
	paths := slices.Sorted(maps.Keys(lock.Packages))
	var workspaceRoot *os.Root
	if len(lock.Workspaces) > 0 && in.Dir != "" {
		workspaceRoot, _ = os.OpenRoot(in.Dir)
		if workspaceRoot != nil {
			defer func() { _ = workspaceRoot.Close() }()
		}
	}
	for _, key := range paths {
		if err := ctx.Err(); err != nil {
			return nil, nil, err
		}
		parent, name := splitBunSlot(key)
		if slots[parent] == nil {
			slots[parent] = make(map[string]string)
		}
		slots[parent][name] = key
		entry := lock.Packages[key]
		var spec string
		if len(entry) == 0 || json.Unmarshal(entry[0], &spec) != nil {
			continue
		}
		pkgName, version, ok := bunSpecNameVersion(spec)
		if !ok {
			if pkgName, target, found := strings.Cut(spec, "@workspace:"); found {
				member := path.Clean(target)
				if workspace, found := lock.Workspaces[member]; found && workspace.Name == pkgName && filepath.IsLocal(filepath.FromSlash(member)) {
					if workspace.Version == "" && workspaceRoot != nil {
						var manifest bunWorkspace
						if data := readBunWorkspaceManifest(workspaceRoot, filepath.Join(filepath.FromSlash(member), "package.json")); json.Unmarshal(data, &manifest) == nil && manifest.Name == pkgName {
							workspace.Version = manifest.Version
						}
						lock.Workspaces[member] = workspace // reuse the result for other slots
					}
					providers[key] = bunProvider{name: pkgName, version: workspace.Version, workspace: true}
				}
			}
			continue
		}
		ref := lockedNPMPURL(pkgName, version)
		purls[key] = ref
		providers[key] = bunProvider{name: pkgName, version: version}
		digests.record(ref, entry)
	}

	requests := make(map[string][]bunRequest, len(purls))
	var unresolved [4]int
	var peers sbom.BunPeerCoverage
	for _, key := range paths {
		if err := ctx.Err(); err != nil {
			return nil, nil, err
		}
		entry := lock.Packages[key]
		if purls[key] == "" || len(entry) < 3 {
			continue
		}
		var deps bunDependencyMaps
		if err := json.Unmarshal(entry[2], &deps); err != nil {
			continue
		}
		resolved, err := resolveBunRequests(key, deps, slots, purls, providers, &unresolved, &peers)
		if err != nil {
			return nil, nil, err
		}
		requests[key] = resolved
	}

	copies, err := partitionBunCopies(ctx, paths, purls, requests)
	if err != nil {
		return nil, nil, err
	}
	refs := bunCopyRefs(paths, purls, copies, in.Root, in.Path)

	var components []sbom.Component
	emitted := make(map[int]bool)
	for _, key := range paths {
		ref, class := purls[key], copies[key]
		if ref == "" || emitted[class] {
			continue
		}
		emitted[class] = true
		pkgName, version, _ := bunSpecNameVersion(bunEntrySpec(lock.Packages[key]))
		c := sbom.Component{Name: pkgName, Version: version, PURL: ref, Location: in.Path, Scope: baseScope, Checksums: digests.agreed(ref)}
		if id := refs[class]; id != ref {
			c.DependencyRef = id
		}
		components = append(components, c)
	}

	if notes := producerNotesFrom(ctx); notes != nil {
		notes.bunPeers.MissingRequired += peers.MissingRequired
		notes.bunPeers.MissingOptional += peers.MissingOptional
		notes.bunPeers.Workspace += peers.Workspace
	}
	links := lockedLinks{unresolved: unresolved}
	for _, key := range paths {
		for _, req := range requests[key] {
			links.add(refs[copies[key]], refs[copies[req.target]], req.requested, req.kind)
		}
	}
	return components, links.dependencies(ctx, "bun.lock", baseScope), nil
}

// bunRequest is one resolved dependency of an installed copy: the install key of the copy it reaches, the
// range the copy declared and the request's kind.
type bunRequest struct {
	target    string
	requested string
	kind      lockedKind
}

// resolveBunRequests follows each request of the copy installed at key to the nearest visible slot: its
// own children first, then each ancestor's, ending at the hoisted root. A request Bun marks unresolved, or
// one that reaches no versioned slot, is counted and left out. A peer request is kept only when the slot it
// reaches supplies a compatible version; otherwise it counts as a missing required or optional peer, and a
// compatible local workspace counts as workspace-supplied without becoming an edge.
func resolveBunRequests(key string, deps bunDependencyMaps, slots map[string]map[string]string, purls map[string]string, providers map[string]bunProvider, unresolved *[4]int, peers *sbom.BunPeerCoverage) ([]bunRequest, error) {
	// Index the visible levels once per copy so a long path is never copied for every request.
	var levels []map[string]string
	path := key
	for depth := 0; ; depth++ {
		if depth > maxNPMNestDepth {
			return nil, fmt.Errorf("%w: bun.lock nesting exceeds %d levels", shared.ErrValidation, maxNPMNestDepth)
		}
		if children := slots[path]; children != nil {
			levels = append(levels, children)
		}
		if path == "" {
			break
		}
		path, _ = splitBunSlot(path)
	}
	skipped := make(map[string]bool, len(deps.Unresolved))
	for _, name := range deps.Unresolved {
		skipped[name] = true
	}
	optionalPeers := make(map[string]bool, len(deps.OptionalPeers))
	for _, name := range deps.OptionalPeers {
		optionalPeers[name] = true
	}
	var out []bunRequest
	for i, declared := range []map[string]string{deps.Dependencies, deps.OptionalDependencies, deps.PeerDependencies} {
		for _, name := range slices.Sorted(maps.Keys(declared)) {
			kind := lockedKind(i)
			if kind == lockedPeer && optionalPeers[name] {
				kind = lockedOptionalPeer
			}
			target := ""
			if !skipped[name] {
				for _, children := range levels {
					if slot, found := children[name]; found {
						target = slot
						break
					}
				}
			}
			if kind >= lockedPeer {
				switch provider := providers[target]; {
				case !bunPeerMatches(name, declared[name], provider):
					if kind == lockedPeer {
						peers.MissingRequired++
					} else {
						peers.MissingOptional++
					}
					continue
				case provider.workspace:
					peers.Workspace++
					continue
				}
			}
			if purls[target] == "" {
				unresolved[kind]++
				continue
			}
			out = append(out, bunRequest{target: target, requested: declared[name], kind: kind})
		}
	}
	return out, nil
}

// partitionBunCopies groups the installed copies of each package version by what they reach. Two copies
// share a group only when they declare the same requests and every request reaches copies in the same
// group, all the way down; otherwise a path through one copy would reach the peers visible only to the
// other. It refines a partition by PURL until no group splits, so cycles through peers are handled. Each
// pass is O(E log E) for E resolved requests, and there are at most as many passes as copies, so a crafted
// chain of copies that differ only at its far end costs O(copies x E). Past maxBunCopyWork the copies of each
// version stay merged by PURL, as before the split existed, and a producer note says so.
func partitionBunCopies(ctx context.Context, paths []string, purls map[string]string, requests map[string][]bunRequest) (map[string]int, error) {
	class := make(map[string]int, len(purls))
	ids := make(map[string]int)
	for _, key := range paths {
		if ref := purls[key]; ref != "" {
			if _, ok := ids[ref]; !ok {
				ids[ref] = len(ids)
			}
			class[key] = ids[ref]
		}
	}
	byPURL, work := class, 0
	for groups := len(ids); ; {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		next := make(map[string]int, len(class))
		signatures := make(map[string]int, groups)
		for _, key := range paths {
			if purls[key] == "" {
				continue
			}
			if work += len(requests[key]) + 1; work > maxBunCopyWork {
				producerNotesFrom(ctx).add("bun.lock: package copies are too many to compare; the copies of each version are merged, so a path may reach a peer another copy selects")
				return byPURL, nil
			}
			edges := make([]string, 0, len(requests[key]))
			for _, req := range requests[key] {
				edges = append(edges, fmt.Sprintf("%d|%d|%q", req.kind, class[req.target], req.requested))
			}
			slices.Sort(edges)
			signature := fmt.Sprintf("%d\x00%s", class[key], strings.Join(edges, "\x00"))
			id, ok := signatures[signature]
			if !ok {
				id = len(signatures)
				signatures[signature] = id
			}
			next[key] = id
		}
		class = next
		if len(signatures) == groups {
			return class, nil
		}
		groups = len(signatures)
	}
}

// bunCopyRefs names each group's graph node. A package version installed as one group keeps its PURL, so
// the common lockfile emits exactly what it did before. A version whose copies reach different packages
// gets one node per group, named by the lockfile and the group's first install path, and keeps its PURL on
// each component for matching.
func bunCopyRefs(paths []string, purls map[string]string, class map[string]int, root, lockPath string) map[int]string {
	groupsPerPURL := make(map[string]map[int]bool)
	first := make(map[int]string)
	for _, key := range paths {
		ref := purls[key]
		if ref == "" {
			continue
		}
		if groupsPerPURL[ref] == nil {
			groupsPerPURL[ref] = make(map[int]bool)
		}
		groupsPerPURL[ref][class[key]] = true
		if _, ok := first[class[key]]; !ok {
			first[class[key]] = key
		}
	}
	lockfile := filepath.ToSlash(filepath.Base(lockPath))
	if rel, err := filepath.Rel(root, lockPath); root != "" && err == nil && filepath.IsLocal(rel) {
		lockfile = filepath.ToSlash(rel)
	}
	refs := make(map[int]string, len(first))
	for group, key := range first {
		ref := purls[key]
		if len(groupsPerPURL[ref]) == 1 {
			refs[group] = ref
			continue
		}
		refs[group] = "synapse:bun:" + lockfile + ":" + key
	}
	return refs
}

// bunPeerMatches reports whether a peer request for name is satisfied by the package the selected slot
// supplies. An npm: alias names the package it expects, and a workspace: request needs a local workspace.
func bunPeerMatches(name, request string, target bunProvider) bool {
	if alias, ok := strings.CutPrefix(request, "npm:"); ok {
		name = lockedNPMName(alias)
		if name == "" {
			return false
		}
		request = alias[len(name)+1:]
	}
	if name != target.name {
		return false
	}
	if workspaceRange, ok := strings.CutPrefix(request, "workspace:"); ok {
		if !target.workspace {
			return false
		}
		request = workspaceRange
		if request == "^" || request == "~" || request == "*" {
			return true
		}
	}
	version, err := semver.StrictNewVersion(target.version)
	if err != nil {
		return false
	}
	constraint, err := semver.NewConstraint(request)
	return err == nil && constraint.Check(version)
}

// bunEntrySpec returns the package spec an entry's first element holds, or "" when it holds none.
func bunEntrySpec(entry bunPackageEntry) string {
	var spec string
	if len(entry) == 0 || json.Unmarshal(entry[0], &spec) != nil {
		return ""
	}
	return spec
}

// bunDigests collects the integrity digests that the slots of one package version declare. It is keyed by the
// component's PURL, then the algorithm, then the digest as lowercase hex, and maps to the digest as the
// lockfile wrote it. One version can sit in several slots (hoisted, nested under a workspace, or installed
// under an alias), and each slot carries its own copy of the digest.
type bunDigests map[string]map[string]map[string]string

// record adds the valid digests of one package entry. An entry without an integrity string, with one that
// is not a right-length digest, or with a non-string in that position adds nothing, so it neither supplies
// a digest nor disagrees with another slot's.
func (d bunDigests) record(purl string, entry bunPackageEntry) {
	if len(entry) < 4 {
		return
	}
	var integrity string
	if json.Unmarshal(entry[3], &integrity) != nil || len(integrity) > maxBunIntegrityChars {
		return
	}
	for _, ck := range parseSubresourceIntegrity(integrity) {
		canonical, ok := bunDigestHex(ck)
		if !ok {
			continue
		}
		if d[purl] == nil {
			d[purl] = make(map[string]map[string]string)
		}
		if d[purl][ck.Algorithm] == nil {
			d[purl][ck.Algorithm] = make(map[string]string)
		}
		if _, seen := d[purl][ck.Algorithm][canonical]; !seen {
			d[purl][ck.Algorithm][canonical] = ck.Value
		}
	}
}

// bunDigestHex returns the digest as lowercase hex when ck is a Subresource Integrity value: a recognized
// algorithm whose base64 value decodes to exactly the digest's size. sbom.CanonicalHexDigest alone would also
// take a value that is hex of the right length, and a 128-character string of A to F and 0 to 9 is both hex
// and valid base64 of 96 bytes. Bun writes base64, so only that reading counts.
func bunDigestHex(ck sbom.Checksum) (string, bool) {
	_, canonical, ok := sbom.CanonicalHexDigest(ck.Algorithm, ck.Value)
	if !ok {
		return "", false
	}
	raw, err := base64.StdEncoding.DecodeString(ck.Value)
	if err != nil || hex.EncodeToString(raw) != canonical {
		return "", false
	}
	return canonical, true
}

// agreed returns one checksum per algorithm for which every slot that declares a digest declares the same
// one. An algorithm with two different digests gets none: which slot to believe is not recorded, and the
// path order Parse walks in must not decide it.
func (d bunDigests) agreed(purl string) []sbom.Checksum {
	var out []sbom.Checksum
	for _, alg := range slices.Sorted(maps.Keys(d[purl])) {
		if values := d[purl][alg]; len(values) == 1 {
			for _, recorded := range values {
				out = append(out, sbom.Checksum{Algorithm: alg, Value: recorded})
			}
		}
	}
	return out
}

// splitBunSlot removes exactly one package name, keeping @scope/name together.
func splitBunSlot(key string) (parent, name string) {
	i := strings.LastIndexByte(key, '/')
	if i >= 0 {
		j := strings.LastIndexByte(key[:i], '/')
		if strings.HasPrefix(key[j+1:i], "@") {
			i = j
		}
	}
	if i < 0 {
		return "", key
	}
	return key[:i], key[i+1:]
}

// A workspace or protocol target may contain another @ inside the reference.
func bunSpecNameVersion(spec string) (name, version string, ok bool) {
	spec = strings.TrimSpace(spec)
	name = lockedNPMName(spec)
	if name == "" {
		return "", "", false
	}
	version = spec[len(name)+1:]
	if version == "" || strings.ContainsAny(version, ":@/") {
		return "", "", false
	}
	return name, version, true
}

// relaxJSON removes the two things Bun's writer emits that encoding/json rejects: a trailing comma before
// a closing brace or bracket, and a // line comment. It is string-aware, so a comma or a // inside a
// quoted value (a URL, a base64 integrity hash) is preserved. Byte length is not preserved and does not
// need to be: nothing downstream indexes into the original.
func relaxJSON(data []byte) []byte {
	out := make([]byte, 0, len(data))
	inString := false
	escaped := false
	for i := 0; i < len(data); i++ {
		c := data[i]
		if inString {
			out = append(out, c)
			switch {
			case escaped:
				escaped = false
			case c == '\\':
				escaped = true
			case c == '"':
				inString = false
			}
			continue
		}
		switch {
		case c == '"':
			inString = true
			out = append(out, c)
		case c == '/' && i+1 < len(data) && data[i+1] == '/':
			for i < len(data) && data[i] != '\n' {
				i++
			}
			if i < len(data) {
				out = append(out, '\n')
			}
		case c == ',':
			// Look ahead past whitespace: a comma followed by a closer is trailing.
			j := i + 1
			for j < len(data) && (data[j] == ' ' || data[j] == '\t' || data[j] == '\n' || data[j] == '\r') {
				j++
			}
			if j < len(data) && (data[j] == '}' || data[j] == ']') {
				continue // drop it
			}
			out = append(out, c)
		default:
			out = append(out, c)
		}
	}
	return out
}
