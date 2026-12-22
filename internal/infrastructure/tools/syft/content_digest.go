package syft

import (
	"crypto/sha256"
	"encoding/hex"
	"hash"
	"io"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"
)

// maxContentDigestBytes bounds how much the identity walk reads. A tree over it is not cached: the walk would
// cost as much as the scan it is meant to skip.
const maxContentDigestBytes = 1 << 30

// contentDigest folds every regular file of a tree, except Git's own storage (see gitStorage), into one SHA-256:
// path relative to the root, size and the SHA-256 of the bytes, in the walk's lexical order. The root is not part
// of it, so the same tree in another directory keeps its identity.
type contentDigest struct {
	root  string
	sum   hash.Hash
	buf   []byte
	total int64
}

func newContentDigest(root string) *contentDigest {
	d := &contentDigest{root: root, sum: sha256.New()}
	d.sum.Write([]byte("synapse-syft-inputs-v1\x00"))
	return d
}

// add hashes the file at path. It reports false when the file cannot be read, is no longer a regular file, or
// the tree passes maxContentDigestBytes, so the caller does not cache rather than key on a partial view.
func (d *contentDigest) add(path string) bool {
	fi, err := os.Lstat(path)
	if err != nil || !fi.Mode().IsRegular() {
		return false
	}
	rel, err := filepath.Rel(d.root, path)
	if err != nil {
		return false
	}
	f, err := os.Open(path) // #nosec G304 -- WalkDir entry under the scan root, re-verified regular via Lstat above
	if err != nil {
		return false
	}
	if gitStorage(filepath.ToSlash(rel), f) {
		return f.Close() == nil
	}
	if d.total += fi.Size(); d.total > maxContentDigestBytes {
		_ = f.Close()
		return false
	}
	content := sha256.New()
	_, err = io.Copy(content, f)
	closeErr := f.Close()
	if err != nil || closeErr != nil {
		return false
	}
	d.buf = append(d.buf[:0], filepath.ToSlash(rel)...)
	d.buf = append(d.buf, 0)
	d.buf = strconv.AppendInt(d.buf, fi.Size(), 10)
	d.buf = append(d.buf, 0)
	d.buf = content.Sum(d.buf)
	d.buf = append(d.buf, 0)
	d.sum.Write(d.buf) // hash.Hash never returns an error
	return true
}

// gitStorage reports whether the file at rel is a Git index, pack or pack index: large or often rewritten, and
// nothing Syft catalogs. Both the name and the file signature have to match, so a package file or an executable
// placed at such a path is still hashed. The rest of .git stays in the digest, because Syft does catalog a
// requirements.txt or a binary that it finds there.
func gitStorage(rel string, f io.ReaderAt) bool {
	dir, name := path.Split("/" + rel)
	if !strings.Contains(dir, "/.git/") {
		return false
	}
	var signature string
	switch {
	case name == "index":
		signature = "DIRC"
	case path.Ext(name) == ".pack":
		signature = "PACK"
	case path.Ext(name) == ".idx":
		signature = "\xfftOc"
	default:
		return false
	}
	head := make([]byte, len(signature))
	_, err := f.ReadAt(head, 0)
	return (err == nil || err == io.EOF) && string(head) == signature
}

func (d *contentDigest) sum256() string { return hex.EncodeToString(d.sum.Sum(nil)) }
