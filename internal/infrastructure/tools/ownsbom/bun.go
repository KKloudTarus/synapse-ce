package ownsbom

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/KKloudTarus/synapse-ce/internal/domain/sbom"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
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

// bunPackageEntry is one packages-map value. Bun writes a heterogeneous array, so it is decoded as raw
// messages and each position is read for what it is known to hold.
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
	slots := make(map[string]map[string]string)
	paths := slices.Sorted(maps.Keys(lock.Packages))
	for _, key := range paths {
		if err := ctx.Err(); err != nil {
			return nil, nil, err
		}
		parent, name := splitBunSlot(key)
		if slots[parent] == nil {
			slots[parent] = make(map[string]string)
		}
		slots[parent][name] = "" // even a local package shadows a hoisted registry copy
		entry := lock.Packages[key]
		var spec string
		if len(entry) == 0 || json.Unmarshal(entry[0], &spec) != nil {
			continue
		}
		pkgName, version, ok := bunSpecNameVersion(spec)
		if !ok {
			continue
		}
		ref := lockedNPMPURL(pkgName, version)
		slots[parent][name] = ref
		set.add(sbom.Component{Name: pkgName, Version: version, PURL: ref, Location: in.Path, Scope: baseScope})
	}

	var links lockedLinks
	for _, key := range paths {
		if err := ctx.Err(); err != nil {
			return nil, nil, err
		}
		parent, name := splitBunSlot(key)
		entry, from := lock.Packages[key], slots[parent][name]
		if from == "" || len(entry) < 3 {
			continue
		}
		var deps bunDependencyMaps
		if err := json.Unmarshal(entry[2], &deps); err != nil {
			continue
		}
		// Index the visible levels once per parent so a long path is never
		// copied for every request. The first installed key wins.
		var levels []map[string]string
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
				var to string
				if !unresolved[name] {
					for _, children := range levels {
						if target, found := children[name]; found {
							to = target
							break
						}
					}
				}
				links.add(from, to, rng, kind)
			}
		}
	}
	return set.components(), links.dependencies(ctx, "bun.lock", baseScope), nil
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
