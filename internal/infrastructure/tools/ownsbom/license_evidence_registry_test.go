package ownsbom

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

// TestGenerateMergesLockfileLicensesLinearly pins that a package listed by many lockfiles is folded through the
// evidence index: 4x the lockfiles must allocate about 4x, not the 16x a set rebuilt on every merge costs.
func TestGenerateMergesLockfileLicensesLinearly(t *testing.T) {
	registry, err := DefaultRegistry()
	if err != nil {
		t.Fatal(err)
	}
	alloc := func(n int) uint64 {
		root := t.TempDir()
		for i := 0; i < n; i++ {
			dir := filepath.Join(root, fmt.Sprintf("app%d", i))
			if err := os.MkdirAll(dir, 0o750); err != nil {
				t.Fatal(err)
			}
			mustWrite(t, filepath.Join(dir, "composer.lock"), `{"packages":[{"name":"acme/lib","version":"1.0.0","license":["MIT"]}]}`)
		}
		var before, after runtime.MemStats
		runtime.GC()
		runtime.ReadMemStats(&before)
		doc, err := registry.Generate(t.Context(), root)
		runtime.ReadMemStats(&after)
		if err != nil {
			t.Fatal(err)
		}
		if len(doc.Components) != 1 || len(doc.Components[0].LicenseEvidence) != n {
			t.Fatalf("got %d components, want one with %d evidence entries", len(doc.Components), n)
		}
		return after.TotalAlloc - before.TotalAlloc
	}
	if growth := float64(alloc(2000)) / float64(alloc(500)); growth > 6 {
		t.Fatalf("4x the lockfiles allocated %.1fx the memory, want about 4x", growth)
	}
}
