package ownsbom

import (
	"crypto/sha256"
	"encoding/hex"
	"hash"
	"io"
	"os"
	"strconv"
	"strings"
)

// companionInput reports whether name is a file a parser reads beside a manifest without the file being a
// manifest itself: go.sum beside go.mod, package.json beside a JavaScript lockfile or in a workspace member,
// Cargo.toml beside Cargo.lock, Gemfile beside Gemfile.lock and pubspec.yaml beside pubspec.lock. Its content
// changes the inventory, so it belongs in the cache identity like a manifest does.
func companionInput(name string) bool {
	switch strings.ToLower(name) {
	case "go.sum", "package.json", "cargo.toml", "gemfile", "pubspec.yaml":
		return true
	}
	return false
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
	d.sum.Write([]byte("synapse-ownsbom-inputs-v1\x00"))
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
