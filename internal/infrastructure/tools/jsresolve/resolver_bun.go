package jsresolve

import (
	"encoding/json"
	"os"
	"strings"

	"github.com/KKloudTarus/synapse-ce/internal/domain/jsresolution"
	"github.com/KKloudTarus/synapse-ce/internal/domain/sbom"
)

// bunLockfileName is Bun's text lockfile. bun.lockb, the binary one Bun wrote before 1.2, is not read:
// it cannot be interpreted without Bun itself, and the scan already reports it (see ownsbom.BunBinaryLockfileCovered).
const bunLockfileName = "bun.lock"

// bun.lock is JSON with comments and trailing commas. Its layout, as Bun's own reader (src/install/lockfile/
// bun.lock.rs in Bun 1.4.5) and its writer apply it, and as real files from Bun 1.2.0, 1.2.5 and 1.4.5
// confirmed:
//
//   - "workspaces" maps "" (the root) and each member's directory to {name, dependencies, devDependencies,
//     optionalDependencies, peerDependencies, unresolved, ...}. These are the declared requests.
//   - "packages" maps an install path to an array whose first element is "<name>@<resolution>". A hoisted
//     package is keyed by its dependency name ("ms"). One that conflicts with the hoisted copy is nested under
//     the NAME of the package that needs it, not its directory ("@repo/app/ms" for the workspace named
//     @repo/app, "debug/ms" for the package debug).
//   - The resolution is a bare version for a registry package ("ms@2.1.3"). Everything else carries a
//     protocol: "@repo/app@workspace:packages/app", "x@link:..", "x@file:..", "x@github:..", "x@git+..",
//     "x@https://.." and "x@root:".
//   - The key is the NAME THE IMPORTER USES. For an npm alias it differs from the package's own name:
//     "msalias": ["ms@2.1.3", ...] is what `"msalias": "npm:ms@2.1.3"` writes.
//   - Bun resolves a root dependency to packages[name], and a workspace's to packages["<workspace name>/<name>"]
//     and then packages[name].
//   - A name in "unresolved" is an optional dependency the install did not resolve, even where the tree has a
//     package of that name, so it must not be bound to that package.
//
// Bun 1.2.0 and 1.2.5 write lockfileVersion 1, 1.4.5 writes 2, and 3 when an override is scoped to a parent;
// all three have this layout. Version 0 is not read, and neither is any version this reader has not seen, so
// a change of format degrades coverage instead of selecting a version from a layout nobody checked.
const (
	bunMinLockfileVersion = 1
	bunMaxLockfileVersion = 3
)

type bunLockWorkspace struct {
	Name                 string            `json:"name"`
	Dependencies         map[string]string `json:"dependencies"`
	DevDependencies      map[string]string `json:"devDependencies"`
	OptionalDependencies map[string]string `json:"optionalDependencies"`
	Unresolved           []string          `json:"unresolved"`
}

type bunLockDocument struct {
	LockfileVersion int                          `json:"lockfileVersion"`
	Workspaces      map[string]bunLockWorkspace  `json:"workspaces"`
	Packages        map[string][]json.RawMessage `json:"packages"`
}

// parseBunImporters records, for the root and each workspace, the registry version it resolves for each
// declared dependency. It returns false when the file is not a bun.lock this reader can interpret.
//
// A dependency the lockfile declares for an importer but does not resolve to a registry version (a workspace
// link, an alias, a git or tarball source, an unresolved optional) is recorded as declared without a version,
// so that a lookup does not fall through to a different version the root resolves for the same name.
func parseBunImporters(data []byte, out *importerResolutions) bool {
	cleaned, err := sanitizeJSONC(data)
	if err != nil || validateNoDuplicateJSONKeys(cleaned) != nil {
		return false
	}
	var lock bunLockDocument
	if err := json.Unmarshal(cleaned, &lock); err != nil {
		return false
	}
	if lock.LockfileVersion < bunMinLockfileVersion || lock.LockfileVersion > bunMaxLockfileVersion {
		return false
	}
	if _, ok := lock.Workspaces[""]; !ok {
		return false
	}

	memberNames := map[string]int{}
	seenDirs := map[string]struct{}{}
	for key, workspace := range lock.Workspaces {
		dir := normalizeImporterDir(key)
		if _, duplicate := seenDirs[dir]; duplicate {
			return false
		}
		seenDirs[dir] = struct{}{}
		if key == "" {
			continue
		}
		if workspace.Name == "" {
			return false
		}
		memberNames[workspace.Name]++
	}
	memberByDir := make(map[string]bunMember, len(lock.Workspaces))
	for key, workspace := range lock.Workspaces {
		if key == "" {
			continue
		}
		memberByDir[normalizeImporterDir(key)] = bunMember{
			nested:   workspace.Name + "/",
			followed: memberNames[workspace.Name] == 1 && bunWorkspaceLinked(lock.Packages, workspace.Name, key),
		}
	}

	for key, workspace := range lock.Workspaces {
		dir := normalizeImporterDir(key)
		groups := []map[string]string{workspace.Dependencies, workspace.DevDependencies, workspace.OptionalDependencies}
		// The lookups of a member start in the install path named after it. A member this reader cannot
		// follow still declares its dependencies, and they must not take the root's versions.
		nested := ""
		followed := true
		var outer []bunMember
		outerKnown := true
		if key != "" {
			member := memberByDir[dir]
			followed, nested = member.followed, member.nested
			outer, outerKnown = bunOuterMembers(memberByDir, dir)
		}
		unresolved := make(map[string]struct{}, len(workspace.Unresolved))
		for _, name := range workspace.Unresolved {
			unresolved[name] = struct{}{}
		}
		aliasTargets := map[string]struct{}{}
		for _, group := range groups {
			for name := range group {
				pkgName, version, ok := "", "", false
				if _, skip := unresolved[name]; followed && !skip {
					pkgName, version, ok = bunInstalled(lock.Packages, nested, name)
				}
				shadowed := ok && bunShadowedByOuterMember(lock.Packages, outer, outerKnown, nested, name)
				// The key is the name the importer uses; the entry's own name differs for an npm alias.
				if !ok || pkgName != name || shadowed {
					if ok && pkgName != name {
						aliasTargets[pkgName] = struct{}{}
					}
					out.markDeclaredWithoutVersion(dir, name)
					continue
				}
				if out.byImporter[dir] == nil {
					out.byImporter[dir] = map[string]string{}
				}
				out.byImporter[dir][name] = version
			}
		}
		// The resolver looks an import up by the package it names, and an alias import names its target.
		// An importer that aliases a package therefore cannot tell its aliased copy from one it installs
		// under the package's own name, and a version chosen for the target could be the other one's.
		for target := range aliasTargets {
			delete(out.byImporter[dir], target)
			out.markDeclaredWithoutVersion(dir, target)
		}
	}
	return true
}

// bunMember is what the lookups need of a workspace member: the install-path prefix Bun nests its dependencies
// under, and whether this reader can follow that prefix.
type bunMember struct {
	nested   string
	followed bool
}

// bunMaxOuterDepth bounds how many directory levels above a member are searched for members that contain it.
const bunMaxOuterDepth = 32

// bunOuterMembers returns the members whose directory contains dir, the root excluded. It reports false when dir
// is deeper than the search goes, so whether such a member exists is not known.
func bunOuterMembers(memberByDir map[string]bunMember, dir string) ([]bunMember, bool) {
	var outer []bunMember
	for depth := 0; ; depth++ {
		slash := strings.LastIndexByte(dir, '/')
		if slash < 0 {
			return outer, true
		}
		if depth == bunMaxOuterDepth {
			return outer, false
		}
		dir = dir[:slash]
		if member, ok := memberByDir[dir]; ok {
			outer = append(outer, member)
		}
	}
}

// bunShadowedByOuterMember reports whether a member's dependency that bun.lock resolves to the hoisted copy may
// load another copy at runtime. bun.lock does not record the linker. With the hoisted linker, a copy nested under
// a member whose directory contains this member's sits in that member's node_modules, and Node finds it before the
// root's; with the isolated linker, the member's own node_modules links the hoisted copy. The member's own nested
// copy is in its own node_modules under either linker.
func bunShadowedByOuterMember(packages map[string][]json.RawMessage, outer []bunMember, outerKnown bool, nested, name string) bool {
	if len(outer) == 0 && outerKnown {
		return false
	}
	if _, own := packages[nested+name]; own {
		return false
	}
	if !outerKnown {
		return true
	}
	for _, member := range outer {
		// A member this reader cannot follow nests its copies under a prefix it does not know.
		if !member.followed {
			return true
		}
		if _, ok := packages[member.nested+name]; ok {
			return true
		}
	}
	return false
}

// bunWorkspaceLinked reports whether a member's own name is the install path of the member itself. Bun
// registers every member under its name. A root dependency of the same name takes that key instead, and the
// member's dependencies are then written under a different prefix this reader does not follow.
func bunWorkspaceLinked(packages map[string][]json.RawMessage, name, dir string) bool {
	entry, ok := packages[name]
	if !ok {
		return true
	}
	spec, ok := bunSpec(entry)
	return ok && spec == name+"@workspace:"+dir
}

// bunInstalled applies Bun's lookup for one declared dependency: the install path nested under the importer
// first, then the hoisted one. The first key that exists is the resolution, and a later one is not a fallback
// for an entry that is not a registry version. It reports the package name and bare registry version of that
// entry, and false when there is no such key or the entry is anything else (a workspace, a link, a folder, a
// git or tarball source).
func bunInstalled(packages map[string][]json.RawMessage, nested, name string) (pkgName, version string, ok bool) {
	keys := []string{name}
	if nested != "" {
		keys = []string{nested + name, name}
	}
	for _, key := range keys {
		entry, found := packages[key]
		if !found {
			continue
		}
		spec, ok := bunSpec(entry)
		if !ok {
			return "", "", false
		}
		return bunRegistrySpec(spec)
	}
	return "", "", false
}

func bunSpec(entry []json.RawMessage) (string, bool) {
	if len(entry) == 0 {
		return "", false
	}
	var spec string
	if err := json.Unmarshal(entry[0], &spec); err != nil {
		return "", false
	}
	return spec, true
}

// bunRegistrySpec splits a "<name>@<version>" spec when the version is a bare one. The first @ after the first
// character separates the two, because a scope starts with its own @. A protocol (workspace:, link:, file:,
// github:, git+, https:, root:) is not a registry version.
func bunRegistrySpec(spec string) (name, version string, ok bool) {
	if len(spec) < 3 {
		return "", "", false
	}
	at := strings.IndexByte(spec[1:], '@')
	if at < 0 {
		return "", "", false
	}
	name, version = spec[:at+1], spec[at+2:]
	if strings.ContainsAny(version, ":/") || !sbom.IsResolvedVersion(version) {
		return "", "", false
	}
	return name, version, true
}

// bunLockfileApplies decides whether a bun.lock at the repository root is the lockfile of the install. This
// reader cannot know the install was Bun's unless the root's packageManager says so or no other lockfile
// competes with it, and it reports through coverage when it cannot tell.
func bunLockfileApplies(rootDir *os.Root, rootManager string, coverage *resolutionCoverageSink) bool {
	if _, err := rootDir.Lstat(bunLockfileName); err != nil {
		return false
	}
	switch rootManager {
	case "bun":
		return true
	case "":
	default:
		// The root selects another package manager, so this is a leftover.
		return false
	}
	for _, other := range []string{pnpmLockfileName, npmShrinkwrapName, npmLockfileName, yarnLockfileName} {
		if _, err := rootDir.Lstat(other); err == nil {
			coverage.add(jsresolution.CoverageIssue{
				Kind: jsresolution.CoverageUnsupportedPackageManager, Path: bunLockfileName,
				Detail: "bun.lock and " + other + " are both present and package.json packageManager does not select Bun, " +
					"so which lockfile records the install is not known and per-importer version selection from bun.lock is unavailable",
			})
			return false
		}
	}
	return true
}
