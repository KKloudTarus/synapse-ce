package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestScanCacheHitAcrossRootsKeepsTheGate runs the CLI with its default-on SBOM cache over the same project
// checked out twice with equal file metadata: first under a demo/ parent, then at a plain path, which makes
// the second scan the same cache key. Both must fail --fail-on high on the lodash advisory with production
// scope: an entry stored by the demo/ checkout may not carry a demoted scope to the other one.
func TestScanCacheHitAcrossRootsKeepsTheGate(t *testing.T) {
	if testing.Short() {
		t.Skip("builds the CLI")
	}
	bin := buildCLI(t)
	osvSrv := fakeOSV(t)
	work := t.TempDir()
	cacheDir := filepath.Join(work, "scan-cache")
	stamp := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	projects := []string{filepath.Join(work, "ci", "demo", "app"), filepath.Join(work, "ci", "plain", "app")}
	for _, project := range projects {
		writeLodashProject(t, project)
		for _, name := range []string{"package.json", "package-lock.json"} {
			// Equal metadata makes the second checkout the same cache key as the first.
			if err := os.Chtimes(filepath.Join(project, name), stamp, stamp); err != nil {
				t.Fatal(err)
			}
		}
	}
	for i, project := range projects {
		code, findings := scanGate(t, bin, work, project, osvSrv.URL,
			"SYNAPSE_SCAN_CACHE_ENABLED=true", "SYNAPSE_SCAN_CACHE_DIR="+cacheDir)
		if code != exitGate {
			t.Fatalf("scan %d of %s: exit %d, want %d (gate)\nfindings: %+v", i+1, project, code, exitGate, findings)
		}
		var lodash int
		for _, f := range findings {
			if !strings.Contains(strings.ToLower(f.Title), "lodash") {
				continue
			}
			lodash++
			if f.Scope != "production" {
				t.Errorf("scan %d: lodash finding %q scope = %q, want production", i+1, f.Title, f.Scope)
			}
		}
		if lodash == 0 {
			t.Fatalf("scan %d: no lodash finding: %+v", i+1, findings)
		}
		if i == 0 {
			entries, err := os.ReadDir(cacheDir)
			if err != nil || len(entries) == 0 {
				t.Fatalf("first scan stored no cache entry in %s: %v", cacheDir, err)
			}
		}
	}
}
