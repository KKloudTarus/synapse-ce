package ownsbom

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// writeStamped writes files under dir and gives every one the same modification time, the way a reproducible
// archive or a tool that pins file times does. Two trees written this way share every byte of cache metadata
// (relative path, size, mtime) whenever their files have the same lengths.
func writeStamped(t *testing.T, dir string, files map[string]string) {
	t.Helper()
	stamp := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	for name, body := range files {
		path := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(path, stamp, stamp); err != nil {
			t.Fatal(err)
		}
	}
}

func identityOf(t *testing.T, r *Registry, dir string) string {
	t.Helper()
	id, cacheable, err := r.SBOMProducerIdentity(context.Background(), dir)
	if err != nil || !cacheable || id == "" {
		t.Fatalf("identity of %s: id=%q cacheable=%v err=%v", dir, id, cacheable, err)
	}
	return id
}

const (
	goModA = "module example.com/team\n\ngo 1.22\n\nrequire golang.org/x/crypto v0.36.0\n"
	goModB = "module example.com/team\n\ngo 1.22\n\nrequire golang.org/x/crypto v0.52.0\n"
)

// TestProducerIdentityFollowsInputContent is the regression for two trees sharing cache metadata: the same
// manifest path, size and modification time with different requirements must not share an identity, in
// either order, while the same content checked out in two directories keeps one identity.
func TestProducerIdentityFollowsInputContent(t *testing.T) {
	if len(goModA) != len(goModB) {
		t.Fatal("fixture manifests must have equal sizes")
	}
	registry, err := DefaultRegistry()
	if err != nil {
		t.Fatal(err)
	}
	base := t.TempDir()
	tree := func(name string, files map[string]string) string {
		dir := filepath.Join(base, name)
		writeStamped(t, dir, files)
		return dir
	}
	const sumA = "golang.org/x/crypto v0.36.0 h1:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n"
	const sumB = "golang.org/x/crypto v0.36.0 h1:BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=\n"
	const lock = `{"name":"app","lockfileVersion":3,"packages":{"":{"name":"app"}}}`
	cases := []struct {
		name      string
		a, b      map[string]string
		wantEqual bool
	}{
		{"manifest requirement differs", map[string]string{"go.mod": goModA}, map[string]string{"go.mod": goModB}, false},
		{"same content in another directory", map[string]string{"go.mod": goModA}, map[string]string{"go.mod": goModA}, true},
		{"companion go.sum differs", map[string]string{"go.mod": goModA, "go.sum": sumA}, map[string]string{"go.mod": goModA, "go.sum": sumB}, false},
		{"workspace package.json differs", map[string]string{"package-lock.json": lock, "pkg/package.json": `{"name":"a"}`}, map[string]string{"package-lock.json": lock, "pkg/package.json": `{"name":"b"}`}, false},
		{"non-input file differs", map[string]string{"go.mod": goModA, "README.md": "first"}, map[string]string{"go.mod": goModA, "README.md": "other"}, true},
		{"manifest inside a skipped directory differs", map[string]string{"go.mod": goModA, "vendor/x/go.mod": goModA}, map[string]string{"go.mod": goModA, "vendor/x/go.mod": goModB}, true},
	}
	for i, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			a := identityOf(t, registry, tree(fmt.Sprintf("a-%d", i), tc.a))
			b := identityOf(t, registry, tree(fmt.Sprintf("b-%d", i), tc.b))
			if (a == b) != tc.wantEqual {
				t.Fatalf("identities equal = %v, want %v\na=%s\nb=%s", a == b, tc.wantEqual, a, b)
			}
		})
	}
}

// TestProducerIdentityChangesWhenAManifestIsReplacedInPlace covers the same-path edit the metadata digest
// cannot see: a manifest rewritten with another one of the same size, then given back its modification time.
func TestProducerIdentityChangesWhenAManifestIsReplacedInPlace(t *testing.T) {
	registry, err := DefaultRegistry()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	writeStamped(t, dir, map[string]string{"go.mod": goModA})
	before := identityOf(t, registry, dir)
	writeStamped(t, dir, map[string]string{"go.mod": goModB})
	if after := identityOf(t, registry, dir); after == before {
		t.Fatalf("identity unchanged after the manifest was replaced in place: %s", after)
	}
	writeStamped(t, dir, map[string]string{"go.mod": goModA})
	if again := identityOf(t, registry, dir); again != before {
		t.Fatalf("restoring the manifest must restore the identity: %s != %s", again, before)
	}
}

// TestProducerIdentityRefusesAnUnreadableInput keeps a tree whose companion cannot be read out of the cache: a
// key built without that file's bytes could be served for a tree whose companion says something else.
func TestProducerIdentityRefusesAnUnreadableInput(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("needs POSIX permissions enforced for the current user")
	}
	registry, err := DefaultRegistry()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	writeStamped(t, dir, map[string]string{"go.mod": goModA, "go.sum": "x\n"})
	if err := os.Chmod(filepath.Join(dir, "go.sum"), 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(filepath.Join(dir, "go.sum"), 0o644) })
	if _, cacheable, _ := registry.SBOMProducerIdentity(context.Background(), dir); cacheable {
		t.Fatal("a tree with an unreadable companion must not be cacheable")
	}
}

// identityProducer returns the producer version an identity starts with, the part a parser change bumps.
func identityProducer(id string) string {
	version, _, _ := strings.Cut(id, "\x00")
	return version
}
