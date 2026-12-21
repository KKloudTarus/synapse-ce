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

type bunSlot struct {
	ref, name, version string
	workspace          bool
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
	set := newComponentSet()
	slots := make(map[string]map[string]bunSlot)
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
			slots[parent] = make(map[string]bunSlot)
		}
		slots[parent][name] = bunSlot{} // even a local package shadows a hoisted registry copy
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
					slots[parent][name] = bunSlot{name: pkgName, version: workspace.Version, workspace: true}
				}
			}
			continue
		}
		ref := lockedNPMPURL(pkgName, version)
		slots[parent][name] = bunSlot{ref: ref, name: pkgName, version: version}
		set.add(sbom.Component{Name: pkgName, Version: version, PURL: ref, Location: in.Path, Scope: baseScope})
		digests.record(ref, entry)
	}
	components := set.components()
	for i := range components {
		components[i].Checksums = digests.agreed(components[i].PURL)
	}

	var links lockedLinks
	var peers sbom.BunPeerCoverage
	for _, key := range paths {
		if err := ctx.Err(); err != nil {
			return nil, nil, err
		}
		parent, name := splitBunSlot(key)
		entry, from := lock.Packages[key], slots[parent][name].ref
		if from == "" || len(entry) < 3 {
			continue
		}
		var deps bunDependencyMaps
		if err := json.Unmarshal(entry[2], &deps); err != nil {
			continue
		}
		// Index the visible levels once per parent so a long path is never
		// copied for every request. The first installed key wins.
		var levels []map[string]bunSlot
		path := key
		for depth := 0; ; depth++ {
			if depth > maxNPMNestDepth {
				return nil, nil, fmt.Errorf("%w: bun.lock nesting exceeds %d levels", shared.ErrValidation, maxNPMNestDepth)
			}
			if children := slots[path]; children != nil {
				levels = append(levels, children)
			}
			if path == "" {
				break
			}
			path, _ = splitBunSlot(path)
		}
		unresolved := make(map[string]bool, len(deps.Unresolved))
		for _, name := range deps.Unresolved {
			unresolved[name] = true
		}
		optionalPeers := make(map[string]bool, len(deps.OptionalPeers))
		for _, name := range deps.OptionalPeers {
			optionalPeers[name] = true
		}
		for i, requests := range []map[string]string{deps.Dependencies, deps.OptionalDependencies, deps.PeerDependencies} {
			for name, rng := range requests {
				kind := lockedKind(i)
				if kind == lockedPeer && optionalPeers[name] {
					kind = lockedOptionalPeer
				}
				var to bunSlot
				if !unresolved[name] {
					for _, children := range levels {
						if target, found := children[name]; found {
							to = target
							break
						}
					}
				}
				if kind >= lockedPeer {
					switch {
					case bunPeerMatches(name, rng, to):
						if to.workspace {
							peers.Workspace++
							continue
						}
					case kind == lockedPeer:
						peers.MissingRequired++
						continue
					default:
						peers.MissingOptional++
						continue
					}
				}
				links.add(from, to.ref, rng, kind)
			}
		}
	}
	if notes := producerNotesFrom(ctx); notes != nil {
		notes.bunPeers.MissingRequired += peers.MissingRequired
		notes.bunPeers.MissingOptional += peers.MissingOptional
		notes.bunPeers.Workspace += peers.Workspace
	}
	return components, links.dependencies(ctx, "bun.lock", baseScope), nil
}

func bunPeerMatches(name, request string, target bunSlot) bool {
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
