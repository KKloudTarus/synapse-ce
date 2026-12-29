package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// mixDigestLock has the shape Hex writes. Each entry has the inner checksum after the version, and most have the
// outer one, the SHA-256 of the archive, at the end. The values are SHA-256 of short words. uuid is locked from a
// package with another name, own comes from a private repository, and old has no outer checksum.
const mixDigestLock = `%{
  "jason": {:hex, :jason, "1.4.4", "8ed3f6ad685b959ead7022518e1af76cd816f8e8ec7ccdda1ed4018e8f2223f8", [:mix], [], "hexpm", "f44e64e75f3948e9f73f8dfa94721c4ce8cbb4f265c4790c702b2d41cfbf2753"},
  "old": {:hex, :old, "0.1.0", "8ed3f6ad685b959ead7022518e1af76cd816f8e8ec7ccdda1ed4018e8f2223f8", [:mix], [], "hexpm"},
  "own": {:hex, :own, "2.0.0", "8ed3f6ad685b959ead7022518e1af76cd816f8e8ec7ccdda1ed4018e8f2223f8", [:mix], [{:jason, "~> 1.0", [hex: :jason, repo: "hexpm", optional: false]}], "hexpm:acme", "be9d587defa1f0c09ef49eb17e206983a5f8f8289e4281860bd0ee5a19592c67"},
  "uuid": {:hex, :uuid_erl, "2.0.7", "8ed3f6ad685b959ead7022518e1af76cd816f8e8ec7ccdda1ed4018e8f2223f8", [:rebar3], [], "hexpm", "4f4a9410ffcdf895c4adb880659e9b5c0dd1f23a30790684340b3eaacb045398"},
}
`

// TestOfflineExportsCarryMixDigests runs the real CLI over a mix.lock and reads both outputs that carry
// components: the CycloneDX document from --sbom and the Synapse document inside the --json report.
func TestOfflineExportsCarryMixDigests(t *testing.T) {
	want := map[string][]string{
		"pkg:hex/jason@1.4.4":    {"f44e64e75f3948e9f73f8dfa94721c4ce8cbb4f265c4790c702b2d41cfbf2753"},
		"pkg:hex/old@0.1.0":      nil,
		"pkg:hex/own@2.0.0":      {"be9d587defa1f0c09ef49eb17e206983a5f8f8289e4281860bd0ee5a19592c67"},
		"pkg:hex/uuid_erl@2.0.7": {"4f4a9410ffcdf895c4adb880659e9b5c0dd1f23a30790684340b3eaacb045398"},
	}
	checkOfflineDigests(t, "mix.lock", mixDigestLock, want)
}

func TestOfflineExportsCarryUVDigests(t *testing.T) {
	low, high := strings.Repeat("a", 64), strings.Repeat("b", 64)
	lock := `[[package]]
name = "idna"
version = "3.7"
source = { registry = "https://pypi.org/simple" }
sdist = { url = "https://example.org/idna.tar.gz", hash = "sha256:` + high + `" }
wheels = [
    { url = "https://example.org/idna.whl", hash = "sha256:` + low + `" },
]

[[package]]
name = "torch"
version = "2.0.0"
source = { registry = "https://download.pytorch.org/whl/cpu" }
wheels = [{ url = "https://example.org/torch.whl" }]
`
	checkOfflineDigests(t, "uv.lock", lock, map[string][]string{
		"pkg:pypi/idna@3.7":    {low},
		"pkg:pypi/torch@2.0.0": nil,
	})
}

func checkOfflineDigests(t *testing.T, name, lock string, want map[string][]string) {
	t.Helper()
	if testing.Short() {
		t.Skip("builds the CLI")
	}
	bin := buildCLI(t)
	work := t.TempDir()
	project := filepath.Join(work, "app")
	if err := os.MkdirAll(project, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(project, name), []byte(lock), 0o600); err != nil {
		t.Fatal(err)
	}

	out, stderr, code := runOfflineLicenseScan(t, bin, work, project, "", "--sbom")
	if code != 0 || len(out) == 0 {
		t.Fatalf("--sbom: exit %d, %d stdout bytes\nstderr: %.2000s", code, len(out), stderr)
	}
	if got := dartCycloneDXDigests(t, out); !reflect.DeepEqual(got, want) {
		t.Errorf("CycloneDX SHA-256 = %v, want %v", got, want)
	}

	out, stderr, code = runOfflineLicenseScan(t, bin, work, project, "", "--json")
	if code != 0 || len(out) == 0 {
		t.Fatalf("--json: exit %d, %d stdout bytes\nstderr: %.2000s", code, len(out), stderr)
	}
	var report struct {
		SBOM struct {
			Components []struct {
				PURL      string
				Checksums []struct {
					Algorithm string `json:"algorithm"`
					Value     string `json:"value"`
				}
			}
		} `json:"sbom"`
	}
	if err := json.Unmarshal(out, &report); err != nil {
		t.Fatalf("decode --json report: %v", err)
	}
	native := map[string][]string{}
	for _, c := range report.SBOM.Components {
		native[c.PURL] = nil
		for _, ck := range c.Checksums {
			if ck.Algorithm != "SHA256" {
				t.Errorf("native: %s carries a %s checksum, want only SHA256", c.PURL, ck.Algorithm)
			}
			native[c.PURL] = append(native[c.PURL], ck.Value)
		}
	}
	if !reflect.DeepEqual(native, want) {
		t.Errorf("native SHA-256 = %v, want %v", native, want)
	}
}
