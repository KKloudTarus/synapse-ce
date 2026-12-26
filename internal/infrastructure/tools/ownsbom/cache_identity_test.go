package ownsbom

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"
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
		{"companion Gemfile differs", map[string]string{"Gemfile.lock": "GEM\n", "Gemfile": "gem 'a'\n"}, map[string]string{"Gemfile.lock": "GEM\n", "Gemfile": "gem 'b'\n"}, false},
		{"companion Cargo.toml differs", map[string]string{"Cargo.lock": "version = 3\n", "Cargo.toml": "[a]\n"}, map[string]string{"Cargo.lock": "version = 3\n", "Cargo.toml": "[b]\n"}, false},
		{"companion pubspec.yaml differs", map[string]string{"pubspec.lock": "packages: {}\n", "pubspec.yaml": "name: a\n"}, map[string]string{"pubspec.lock": "packages: {}\n", "pubspec.yaml": "name: b\n"}, false},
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

// A parser cannot read a companion file that the identity does not cover.
func TestReadManifestFileRefusesAFileOutsideTheIdentity(t *testing.T) {
	dir := t.TempDir()
	writeStamped(t, dir, map[string]string{"go.sum": "x\n", "other.toml": "x\n"})
	if _, ok := readManifestFile(filepath.Join(dir, "go.sum")); !ok {
		t.Fatal("go.sum was refused")
	}
	if _, ok := readManifestFile(filepath.Join(dir, "other.toml")); ok {
		t.Fatal("other.toml was read, but no identity covers it")
	}
}

// A member folder is covered only when every folder on the way to it is one that the walk enters.
func TestInputRecorderReaches(t *testing.T) {
	dir := t.TempDir()
	writeStamped(t, dir, map[string]string{"packages/lib/package.json": "{}", "packages/vendor/lib/package.json": "{}", "Vendor/lib/package.json": "{}"})
	for member, want := range map[string]bool{
		".": true, "packages/lib": true, "packages/vendor/lib": false, "Vendor/lib": false, "packages/missing": false, "packages/lib/package.json": false,
	} {
		recorder := inputRecorder{reached: map[string]bool{}}
		if got := recorder.reaches(t.Context(), dir, filepath.FromSlash(member)); got != want {
			t.Errorf("reaches(%q) = %v, want %v", member, got, want)
		}
	}
	t.Chdir(dir)
	recorder := inputRecorder{reached: map[string]bool{}}
	if !recorder.reaches(t.Context(), ".", filepath.FromSlash("packages/lib")) || !recorder.reached["packages"] {
		t.Errorf("relative scan root: reached = %v, want packages and packages/lib", recorder.reached)
	}
}

// A lockfile can name many members below one deep path, so each folder is checked once, nothing is checked after
// the first member that decides the result, and a cancelled scan stops.
func TestInputRecorderBoundsItsFolderChecks(t *testing.T) {
	dir := t.TempDir()
	writeStamped(t, dir, map[string]string{"packages/lib/package.json": "{}"})
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = root.Close() }()
	manifest := filepath.Join("packages", "lib", "package.json")

	decided := &inputRecorder{unkeyed: true, reached: map[string]bool{}}
	ParseInput{Dir: dir, inputs: decided}.readMemberManifest(t.Context(), root, manifest)
	if len(decided.reached) != 0 {
		t.Errorf("folders checked after the result was decided: %v", decided.reached)
	}

	cancelled, cancel := context.WithCancel(t.Context())
	cancel()
	if (&inputRecorder{reached: map[string]bool{}}).reaches(cancelled, dir, filepath.Dir(manifest)) {
		t.Error("a cancelled scan still checked the folders")
	}
	importers := &yaml.Node{}
	if err := yaml.Unmarshal([]byte("packages/lib: {}\n"), importers); err != nil {
		t.Fatal(err)
	}
	if _, err := pnpmWorkspaceOwners(cancelled, ParseInput{Dir: dir}, importers.Content[0], ""); !errors.Is(err, context.Canceled) {
		t.Errorf("pnpm members of a cancelled scan: err = %v, want context.Canceled", err)
	}

	recorder := &inputRecorder{reached: map[string]bool{}}
	first := recorder.reaches(t.Context(), dir, filepath.Dir(manifest))
	if err := os.RemoveAll(filepath.Join(dir, "packages")); err != nil {
		t.Fatal(err)
	}
	// The folders are gone, so only a remembered check can still succeed.
	if !first || !recorder.reaches(t.Context(), dir, filepath.Dir(manifest)) {
		t.Error("a folder that was already checked was checked again")
	}
}

// identityProducer returns the producer version an identity starts with, the part a parser change bumps.
func identityProducer(id string) string {
	version, _, _ := strings.Cut(id, "\x00")
	return version
}
