package ownsbom

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"hash"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// companionInput reports whether name is a file a parser reads beside a manifest without the file being a
// manifest itself: go.sum and go.work for go.mod, package.json beside a JavaScript lockfile or in a workspace member,
// Cargo.toml beside Cargo.lock, Gemfile beside Gemfile.lock and pubspec.yaml beside pubspec.lock. Its content
// changes the inventory, so it belongs in the cache identity like a manifest does.
func companionInput(name string) bool {
	switch strings.ToLower(name) {
	case "go.sum", "go.work", "package.json", "cargo.toml", "gemfile", "pubspec.yaml":
		return true
	}
	return false
}

// inputRecorder records, for one generation, whether a parser opened a file that the cache identity does not cover.
type inputRecorder struct {
	unkeyed bool
	reached map[string]bool // folders that the identity walk enters, so members that share a parent check it once
}

// readMemberManifest reads the package.json of a workspace member that a lockfile in in.Dir names, and records
// when the cache identity does not cover it. The identity walk skips dependency-cache directories and never
// follows a symlink, but a lockfile can name a member behind either. Such a scan must not be cached. One such
// member decides that, so later members are not checked.
func (in ParseInput) readMemberManifest(ctx context.Context, root *os.Root, manifest string) []byte {
	if in.inputs != nil && !in.inputs.unkeyed {
		in.inputs.unkeyed = !in.inputs.reaches(ctx, in.Dir, filepath.Dir(manifest))
	}
	return readWorkspaceManifest(root, manifest)
}

// reaches reports whether the walk that reached dir also reaches its subdirectory member, and false once ctx is
// done. A member that does not exist is not reached, because a symlink that appears there later would not change
// the identity. Names are compared without case: on a case-insensitive filesystem "Vendor" opens a skipped
// "vendor".
func (r *inputRecorder) reaches(ctx context.Context, dir, member string) bool {
	if member == "." {
		return true
	}
	full := filepath.Join(dir, member)
	for end := len(full) - len(member); end < len(full); end++ {
		name, _, _ := strings.Cut(full[end:], string(filepath.Separator))
		if SkipDir(strings.ToLower(name)) {
			return false
		}
		end += len(name)
		folder := full[:end] // shares the memory of full, so a deep path is not stored once per folder
		if r.reached[folder] {
			continue
		}
		if ctx.Err() != nil {
			return false
		}
		if info, err := os.Lstat(folder); err != nil || !info.IsDir() {
			return false
		}
		r.reached[folder] = true
	}
	return true
}

// inputDigest folds the inputs the registry reads into one SHA-256: for each file, a kind tag, its path
// relative to the scan root and the SHA-256 of its bytes, in the walk's deterministic lexical order. The root
// itself is not part of it, so the same tree checked out in another directory keeps its identity.
type inputDigest struct {
	root string
	sum  hash.Hash
	buf  []byte
}

func newInputDigest(root string) *inputDigest {
	d := &inputDigest{root: root, sum: sha256.New()}
	// v2: an entry stored under v1 can hold a workspace member that the key did not cover.
	d.sum.Write([]byte("synapse-ownsbom-inputs-v2\x00"))
	return d
}

// add hashes the file at path. It reports false when the file cannot be opened or read, or is no longer a
// regular file, so the caller treats the tree as uncacheable rather than keying on a partial view. A companion
// over the manifest size cap is recorded by size only: parsers skip it too, so its bytes cannot reach the
// inventory.
func (d *inputDigest) add(kind byte, path string) bool {
	fi, err := os.Lstat(path)
	if err != nil || !fi.Mode().IsRegular() {
		return false
	}
	d.buf = append(d.buf[:0], kind, 0)
	d.buf = append(d.buf, relToTarget(d.root, path)...)
	d.buf = append(d.buf, 0)
	d.buf = strconv.AppendInt(d.buf, fi.Size(), 10)
	d.buf = append(d.buf, 0)
	if fi.Size() <= maxManifestBytes {
		f, err := os.Open(path) // #nosec G304 -- WalkDir entry under the scan root, re-verified regular via Lstat above
		if err != nil {
			return false
		}
		content := sha256.New()
		_, err = io.Copy(content, f)
		closeErr := f.Close()
		if err != nil || closeErr != nil {
			return false
		}
		d.buf = content.Sum(d.buf)
	}
	d.buf = append(d.buf, 0)
	d.sum.Write(d.buf) // hash.Hash never returns an error
	return true
}

func (d *inputDigest) sum256() string { return hex.EncodeToString(d.sum.Sum(nil)) }
