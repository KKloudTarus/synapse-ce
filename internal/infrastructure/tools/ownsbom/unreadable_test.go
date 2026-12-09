package ownsbom

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
)

// makeUnreadable removes every permission from path and skips the test when that does not stop this process
// reading it: root and Windows read past mode 000.
func makeUnreadable(t *testing.T, path string) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("mode 000 does not block reads on Windows")
	}
	info, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(path, info.Mode().Perm()) })
	var readErr error
	if info.IsDir() {
		_, readErr = os.ReadDir(path)
	} else {
		_, readErr = os.ReadFile(path)
	}
	if readErr == nil {
		t.Skip("mode 000 does not stop this process reading; running as root?")
	}
}

func writeTree(t *testing.T, root string, files map[string]string) {
	t.Helper()
	for name, body := range files {
		p := filepath.Join(root, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

// One unreadable directory costs the components under it, not the inventory. Before #1823 any unreadable
// directory outside SkipDir failed generation, so SCA did not run at all. The producer now keeps what it read
// and names what it could not: an unreadable dist (build output it reads for lockfiles), a directory in the
// source tree, and a manifest in a directory it can list but not search (mode r--). An unreadable
// node_modules, which SkipDir prunes, stays silent.
func TestGenerateKeepsComponentsAndNamesUnreadablePaths(t *testing.T) {
	root := t.TempDir()
	writeTree(t, root, map[string]string{
		"requirements.txt":                 "django==2.2.0\n",
		"src/private/requirements.txt":     "flask==0.12\n",
		"listonly/requirements.txt":        "requests==2.0.0\n",
		"dist/locked/requirements.txt":     "jinja2==2.10\n",
		"node_modules/locked/package.json": `{"name":"x","version":"1.0.0"}`,
		"svc/requirements.txt":             "urllib3==1.0\n",
	})
	makeUnreadable(t, filepath.Join(root, "svc", "requirements.txt"))
	makeUnreadable(t, filepath.Join(root, "src", "private"))
	makeUnreadable(t, filepath.Join(root, "dist", "locked"))
	makeUnreadable(t, filepath.Join(root, "node_modules", "locked"))
	listOnly := filepath.Join(root, "listonly")
	if err := os.Chmod(listOnly, 0o444); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(listOnly, 0o755) })

	reg, err := DefaultRegistry()
	if err != nil {
		t.Fatal(err)
	}
	doc, err := reg.Generate(context.Background(), root)
	if err != nil {
		t.Fatalf("an unreadable directory below the root must not fail the inventory: %v", err)
	}
	want := []string{"dist/locked", "listonly/requirements.txt", "src/private", "svc/requirements.txt"}
	if !slices.Equal(doc.Unreadable, want) || doc.UnreadableTotal != len(want) {
		t.Fatalf("unreadable = %q (total %d), want %q", doc.Unreadable, doc.UnreadableTotal, want)
	}
	var names []string
	for _, c := range doc.Components {
		names = append(names, c.Name)
	}
	if !slices.Equal(names, []string{"django"}) {
		t.Fatalf("components = %q, want the readable django only", names)
	}
	if _, cacheable, _ := reg.SBOMProducerIdentity(context.Background(), root); cacheable {
		t.Fatal("a tree with an unreadable directory must not be cacheable: its inventory is a lower bound")
	}
}

// An unreadable target still fails generation.
func TestGenerateFailsOnUnreadableTarget(t *testing.T) {
	root := t.TempDir()
	writeTree(t, root, map[string]string{"requirements.txt": "django==2.2.0\n"})
	makeUnreadable(t, root)
	reg, err := DefaultRegistry()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := reg.Generate(context.Background(), root); err == nil {
		t.Fatal("an unreadable target must fail generation")
	}
}

func TestManifestErrorsNameOnlyTheRelativePath(t *testing.T) {
	reg, err := DefaultRegistry()
	if err != nil {
		t.Fatal(err)
	}
	for _, oversized := range []bool{false, true} {
		root := t.TempDir()
		writeTree(t, root, map[string]string{"nested/package-lock.json": "{"})
		if oversized {
			if err := os.Truncate(filepath.Join(root, "nested", "package-lock.json"), maxManifestBytes+1); err != nil {
				t.Fatal(err)
			}
		}
		_, err := reg.Generate(context.Background(), root)
		if err == nil || !strings.Contains(err.Error(), "nested/package-lock.json") ||
			strings.Contains(err.Error(), root) || strings.Contains(err.Error(), filepath.ToSlash(root)) {
			t.Errorf("oversized=%v: got %v, want only the workspace-relative manifest", oversized, err)
		}
	}
}
