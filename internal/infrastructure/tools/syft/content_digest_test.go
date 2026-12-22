package syft

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func writeStampedTree(t *testing.T, dir string, files map[string]string) {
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

// TestSyftInputDigestFollowsContent covers the Syft producer's half of the cache identity: Syft may catalog
// any file, so two trees that share every path, size and modification time but differ in one byte must not
// share an identity, while the same tree in another directory keeps it.
func TestSyftInputDigestFollowsContent(t *testing.T) {
	base := t.TempDir()
	digest := func(name string, files map[string]string) string {
		t.Helper()
		dir := filepath.Join(base, name)
		writeStampedTree(t, dir, files)
		cacheable, sum, err := syftInputCacheable(context.Background(), dir)
		if err != nil || !cacheable || sum == "" {
			t.Fatalf("%s: cacheable=%v sum=%q err=%v", name, cacheable, sum, err)
		}
		return sum
	}
	a := digest("a", map[string]string{"go.mod": "require golang.org/x/crypto v0.36.0\n", "main.go": "package main\n"})
	b := digest("b", map[string]string{"go.mod": "require golang.org/x/crypto v0.52.0\n", "main.go": "package main\n"})
	again := digest("c", map[string]string{"go.mod": "require golang.org/x/crypto v0.36.0\n", "main.go": "package main\n"})
	if a == b {
		t.Fatal("trees with equal metadata and different content share a Syft identity")
	}
	if a != again {
		t.Fatal("the same tree in another directory must keep its Syft identity")
	}
}

// TestSyftInputDigestRefusesAnOversizedTree keeps the identity walk from costing more than the scan it skips.
func TestSyftInputDigestRefusesAnOversizedTree(t *testing.T) {
	dir := t.TempDir()
	f, err := os.Create(filepath.Join(dir, "big.bin"))
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Truncate(maxContentDigestBytes + 1); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	if cacheable, _, err := syftInputCacheable(context.Background(), dir); err != nil || cacheable {
		t.Fatalf("oversized tree: cacheable=%v err=%v", cacheable, err)
	}
}
