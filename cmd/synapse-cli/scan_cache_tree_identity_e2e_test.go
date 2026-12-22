package main

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// writeCryptoModule writes a go.mod requiring golang.org/x/crypto at version, with a fixed
// modification time: two such trees share every byte of SBOM cache metadata.
func writeCryptoModule(t *testing.T, dir, version string) {
	t.Helper()
	if err := os.MkdirAll(dir, 0o750); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "go.mod")
	body := "module example.com/team\n\ngo 1.22\n\nrequire golang.org/x/crypto " + version + "\n"
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	stamp := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	if err := os.Chtimes(path, stamp, stamp); err != nil {
		t.Fatal(err)
	}
}

// cachedLicenseScanCryptoVersion runs `scan DIR --offline --json --mode licenses` with the SBOM cache on and
// returns the golang.org/x/crypto version the report names.
func cachedLicenseScanCryptoVersion(t *testing.T, bin, work, cacheDir, project string) string {
	t.Helper()
	cmd := exec.Command(bin, "scan", project, "--offline", "--json", "--mode", "licenses")
	cmd.Env = append(os.Environ(),
		"HOME="+work,
		"XDG_CACHE_HOME="+filepath.Join(work, ".cache"),
		"SYNAPSE_DB_DSN=",
		"SYNAPSE_SCAN_CACHE_ENABLED=true",
		"SYNAPSE_SCAN_CACHE_DIR="+cacheDir,
	)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, _ := cmd.Output()
	var report struct {
		ComponentLicenses []struct {
			PURL string `json:"purl"`
		} `json:"component_licenses"`
	}
	if err := json.Unmarshal(out, &report); err != nil {
		t.Fatalf("decode --json report for %s: %v\nstdout: %.2000s\nstderr: %.2000s", project, err, out, stderr.String())
	}
	const prefix = "pkg:golang/golang.org/x/crypto@"
	for _, c := range report.ComponentLicenses {
		if strings.HasPrefix(c.PURL, prefix) {
			return strings.TrimPrefix(c.PURL, prefix)
		}
	}
	t.Fatalf("%s: no golang.org/x/crypto component in the report\nstdout: %.2000s", project, out)
	return ""
}

// TestScanCacheKeepsEachTreesOwnPackages reproduces the reported collision through the CLI: team-a and
// team-b each hold a go.mod of the same size and modification time, requiring v0.36.0 and v0.52.0. With the
// default-on SBOM cache, each scan must report its own version in both orders, and rescanning an unchanged tree
// must reuse the stored entry rather than store another.
func TestScanCacheKeepsEachTreesOwnPackages(t *testing.T) {
	if testing.Short() {
		t.Skip("builds the CLI")
	}
	bin := buildCLI(t)
	for _, order := range [][2]string{{"v0.36.0", "v0.52.0"}, {"v0.52.0", "v0.36.0"}} {
		t.Run(order[0]+"_then_"+order[1], func(t *testing.T) {
			work := t.TempDir()
			cacheDir := filepath.Join(work, "scan-cache")
			first, second := filepath.Join(work, "team-a"), filepath.Join(work, "team-b")
			writeCryptoModule(t, first, order[0])
			writeCryptoModule(t, second, order[1])
			if got := cachedLicenseScanCryptoVersion(t, bin, work, cacheDir, first); got != order[0] {
				t.Fatalf("first scan reported %s, want %s", got, order[0])
			}
			if got := cachedLicenseScanCryptoVersion(t, bin, work, cacheDir, second); got != order[1] {
				t.Fatalf("second tree reported %s, want %s: the other tree's cache entry was served", got, order[1])
			}
			stored, err := os.ReadDir(cacheDir)
			if err != nil {
				t.Fatal(err)
			}
			if got := cachedLicenseScanCryptoVersion(t, bin, work, cacheDir, first); got != order[0] {
				t.Fatalf("rescan of the unchanged first tree reported %s, want %s", got, order[0])
			}
			after, err := os.ReadDir(cacheDir)
			if err != nil {
				t.Fatal(err)
			}
			if len(stored) == 0 || len(after) != len(stored) {
				t.Fatalf("cache entries: %d after two trees, %d after rescanning an unchanged tree; want a hit that stores nothing new", len(stored), len(after))
			}
		})
	}
}
