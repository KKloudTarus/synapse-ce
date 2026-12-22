package main

import (
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// writeMinimistService writes an npm service whose lockfile pins minimist 1.2.5 with the given SHA-512.
func writeMinimistService(t *testing.T, dir string, digest [sha512.Size]byte) {
	t.Helper()
	if err := os.MkdirAll(dir, 0o750); err != nil {
		t.Fatal(err)
	}
	files := map[string]string{
		"package.json": `{"name":"svc","version":"1.0.0","dependencies":{"minimist":"1.2.5"}}`,
		"package-lock.json": `{"name":"svc","version":"1.0.0","lockfileVersion":3,"requires":true,"packages":{` +
			`"":{"name":"svc","version":"1.0.0","dependencies":{"minimist":"1.2.5"}},` +
			`"node_modules/minimist":{"version":"1.2.5","resolved":"https://registry.npmjs.org/minimist/-/minimist-1.2.5.tgz",` +
			`"integrity":"sha512-` + base64.StdEncoding.EncodeToString(digest[:]) + `"}}}`,
	}
	for name, body := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

// Two services lock minimist 1.2.5. Through the real CLI, when their lockfiles record different digests,
// neither the JSON inventory nor the CycloneDX export gives the package a digest, whichever folder holds which
// one, and both outputs say that the lockfiles disagree. Lockfiles that record the same digest keep it in
// both outputs, with no warning.
func TestCLILeavesOutAChecksumThatLockfilesDisagreeOn(t *testing.T) {
	if testing.Short() {
		t.Skip("builds the CLI")
	}
	bin := buildCLI(t)
	work := t.TempDir()
	const note = "lockfiles record different SHA512 digests for pkg:npm/minimist@1.2.5; the inventory lists none of them"
	first, second := sha512.Sum512([]byte("first")), sha512.Sum512([]byte("second"))
	for _, tc := range []struct {
		name    string
		digests [2][sha512.Size]byte // svc-a, svc-b
		want    [][sha512.Size]byte
	}{
		{"disagreeing", [2][sha512.Size]byte{first, second}, nil},
		{"disagreeing-swapped", [2][sha512.Size]byte{second, first}, nil},
		{"agreeing", [2][sha512.Size]byte{first, first}, [][sha512.Size]byte{first}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			project := filepath.Join(work, tc.name)
			writeMinimistService(t, filepath.Join(project, "svc-a"), tc.digests[0])
			writeMinimistService(t, filepath.Join(project, "svc-b"), tc.digests[1])
			warned := tc.want == nil

			out, stderr, code := runOfflineLicenseScan(t, bin, work, project, "", "--json")
			if code != 0 {
				t.Fatalf("scan --json: exit %d\nstderr: %.2000s", code, stderr)
			}
			var report struct {
				SBOM struct {
					Components []struct {
						Name      string
						Checksums []struct {
							Algorithm string `json:"algorithm"`
							Value     string `json:"value"`
						}
					}
				} `json:"sbom"`
				SourceWarnings []string `json:"source_warnings"`
			}
			if err := json.Unmarshal(out, &report); err != nil {
				t.Fatalf("decode --json: %v\n%.2000s", err, out)
			}
			var inventory []string
			found := 0
			for _, c := range report.SBOM.Components {
				if c.Name != "minimist" {
					continue
				}
				found++
				for _, ck := range c.Checksums {
					inventory = append(inventory, ck.Algorithm+":"+ck.Value)
				}
			}
			var wantInventory, wantExport []string
			for _, digest := range tc.want {
				wantInventory = append(wantInventory, "SHA512:"+base64.StdEncoding.EncodeToString(digest[:]))
				wantExport = append(wantExport, hex.EncodeToString(digest[:]))
			}
			if found != 1 || !slices.Equal(inventory, wantInventory) {
				t.Fatalf("JSON minimist components = %d with checksums %v, want 1 with %v", found, inventory, wantInventory)
			}
			if got := slices.Contains(report.SourceWarnings, note); got != warned {
				t.Fatalf("JSON source_warnings = %q, want the disagreement named: %v", report.SourceWarnings, warned)
			}

			out, stderr, code = runOfflineLicenseScan(t, bin, work, project, "", "--sbom")
			if code != 0 {
				t.Fatalf("scan --sbom: exit %d\nstderr: %.2000s", code, stderr)
			}
			export, present := cycloneDXDigests(t, out)["pkg:npm/minimist@1.2.5"]
			if !present || !slices.Equal(export, wantExport) {
				t.Fatalf("CycloneDX minimist SHA-512 = %v (present %v), want %v", export, present, wantExport)
			}
			if got := strings.Contains(stderr, "synapse-cli: warning: "+note); got != warned {
				t.Fatalf("--sbom stderr names the disagreement: %v, want %v\nstderr: %.2000s", got, warned, stderr)
			}
		})
	}
}
