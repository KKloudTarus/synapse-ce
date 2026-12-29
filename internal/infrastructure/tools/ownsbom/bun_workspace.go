package ownsbom

import (
	"encoding/json"
	"io"
	"os"
	"path"
	"path/filepath"
	"strings"

	"github.com/KKloudTarus/synapse-ce/internal/platform/fssecurity"
)

// maxWorkspaceAncestors bounds the walk from a bun.lockb's directory toward the scan root.
const maxWorkspaceAncestors = 64

// BunBinaryLockfileCovered reports whether a bun.lock covers the bun.lockb in dir, which makes the binary
// file a leftover the scan does not need. dir must be root or a directory under it. hasTextLock reports
// whether a directory holds a bun.lock.
//
// A bun.lock in dir covers it. So does a bun.lock in an ancestor workspace root: Bun writes one lockfile at
// the root for every member, so a member's old bun.lockb stays behind after a migration, and
// `bun install --save-text-lockfile` run inside the member writes the root lockfile. An ancestor is the
// member's workspace root when its package.json lists workspaces, as an array or as {"packages": [...]},
// and one glob matches dir's path relative to it. Globs use path.Match, plus a trailing "/**" for any
// depth. A negated glob ("!...") matches nothing.
func BunBinaryLockfileCovered(root, dir string, hasTextLock func(dir string) bool) bool {
	rel, err := filepath.Rel(root, dir)
	if err != nil || !filepath.IsLocal(rel) {
		return false
	}
	if hasTextLock(dir) {
		return true
	}
	tree, err := os.OpenRoot(root)
	if err != nil {
		return false
	}
	defer func() { _ = tree.Close() }()
	return BunBinaryLockfileCoveredAt(tree, rel, func(parent string) bool {
		return hasTextLock(filepath.Join(root, parent))
	})
}

// BunBinaryLockfileCoveredAt checks a relative directory using the same root that
// discovered its lockfiles. The callback receives directories relative to that root.
func BunBinaryLockfileCoveredAt(root *os.Root, dir string, hasTextLock func(string) bool) bool {
	dir = filepath.Clean(dir)
	if !filepath.IsLocal(dir) {
		return false
	}
	if hasTextLock(dir) {
		return true
	}
	cur := dir
	for range maxWorkspaceAncestors {
		parent := filepath.Dir(cur)
		if cur == "." || parent == cur {
			return false
		}
		cur = parent
		if !hasTextLock(cur) {
			continue
		}
		rel, err := filepath.Rel(cur, dir)
		if err != nil {
			continue
		}
		if workspacesMatch(bunWorkspaceGlobs(root, filepath.Join(cur, "package.json")), filepath.ToSlash(rel)) {
			return true
		}
	}
	return false
}

// bunWorkspaceGlobs reads the workspaces globs of a package.json, or nil when it has none or is unreadable.
func bunWorkspaceGlobs(root *os.Root, pkgJSON string) []string {
	content := ReadWorkspaceManifest(root, pkgJSON)
	var manifest struct {
		Workspaces json.RawMessage `json:"workspaces"`
	}
	if json.Unmarshal(content, &manifest) != nil || len(manifest.Workspaces) == 0 {
		return nil
	}
	var globs []string
	if json.Unmarshal(manifest.Workspaces, &globs) == nil {
		return globs
	}
	var object struct {
		Packages []string `json:"packages"`
	}
	if json.Unmarshal(manifest.Workspaces, &object) == nil {
		return object.Packages
	}
	return nil
}

// ReadWorkspaceManifest reads a complete, regular file within root, using the
// registry's size bound and BOM decoding. A partial file cannot establish integrity.
func ReadWorkspaceManifest(root *os.Root, name string) []byte {
	info, err := root.Lstat(name)
	if err != nil || !info.Mode().IsRegular() || info.Size() > maxManifestBytes {
		return nil
	}
	f, err := fssecurity.OpenWalkFile(root, name, info)
	if err != nil {
		return nil
	}
	defer func() { _ = f.Close() }()
	content, err := io.ReadAll(io.LimitReader(f, maxManifestBytes+1))
	if err != nil || len(content) > maxManifestBytes {
		return nil
	}
	return decodeManifestText(content)
}

// workspacesMatch reports whether a slash-separated member path matches one of the workspace globs.
func workspacesMatch(globs []string, member string) bool {
	for _, glob := range globs {
		glob = strings.TrimSuffix(strings.TrimPrefix(strings.TrimSpace(glob), "./"), "/")
		if glob == "" {
			continue
		}
		if prefix, ok := strings.CutSuffix(glob, "/**"); ok {
			if globMatchesLeadingSegments(prefix, member) {
				return true
			}
			continue
		}
		if m, err := path.Match(glob, member); err == nil && m {
			return true
		}
	}
	return false
}

// globMatchesLeadingSegments reports whether glob matches the path formed by member's leading segments,
// leaving at least one segment after it ("packages/**" matches "packages/a" and "packages/a/b").
func globMatchesLeadingSegments(glob, member string) bool {
	for i := range len(member) {
		if member[i] != '/' {
			continue
		}
		if m, err := path.Match(glob, member[:i]); err == nil && m {
			return true
		}
	}
	return false
}
