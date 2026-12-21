package main

import (
	"encoding/json"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// bunDigestLock is a lockfile written by Bun 1.2.5 (oven/bun:1.2.5-alpine, `bun install --ignore-scripts`
// against the npm registry) for a workspace monorepo, held in a Go raw string and otherwise unedited. ms@2.1.3
// sits in two slots, the alias msalias and a copy nested under @repo/app.
const bunDigestLock = `{
  "lockfileVersion": 1,
  "workspaces": {
    "": {
      "name": "mono",
      "dependencies": {
        "debug": "4.3.4",
        "ms": "2.0.0",
      },
      "devDependencies": {
        "@types/ms": "0.7.34",
      },
    },
    "packages/app": {
      "name": "@repo/app",
      "version": "1.0.0",
      "dependencies": {
        "ms": "2.1.3",
      },
      "devDependencies": {
        "@types/ms": "2.1.0",
      },
    },
    "packages/lib": {
      "name": "@repo/lib",
      "version": "1.0.0",
      "dependencies": {
        "@repo/app": "workspace:*",
        "ms": "2.0.0",
        "msalias": "npm:ms@2.1.3",
      },
    },
  },
  "packages": {
    "@repo/app": ["@repo/app@workspace:packages/app"],

    "@repo/lib": ["@repo/lib@workspace:packages/lib"],

    "@types/ms": ["@types/ms@0.7.34", "", {}, "sha512-nG96G3Wp6acyAgJqGasjODb+acrI7KltPiRxzHPXnP3NgI28bpQDRv53olbqGXbfcgF5aiiHmO3xpwEpS5Ld9g=="],

    "debug": ["debug@4.3.4", "", { "dependencies": { "ms": "2.1.2" } }, "sha512-PRWFHuSU3eDtQJPvnNY7Jcket1j0t5OuOsFzPPzsekD52Zl8qUfFIPEiswXqIvHWGVHOgX+7G/vCNNhehwxfkQ=="],

    "ms": ["ms@2.0.0", "", {}, "sha512-Tpp60P6IUJDTuOq/5Z8cdskzJujfwqfOTkrwIwj7IRISpnkJnT6SyJ4PCPnGMoFjC9ddhal5KVIYtAt97ix05A=="],

    "msalias": ["ms@2.1.3", "", {}, "sha512-6FlzubTLZG3J2a/NVCAleEhjzq5oxgHyaCU9yYXvcLsvoVaHJq/s5xXI6/XXP6tz7R9xAOtHnSO/tXtF3WRTlA=="],

    "@repo/app/@types/ms": ["@types/ms@2.1.0", "", {}, "sha512-GsCCIZDE/p3i96vtEqx+7dBUGXrc7zeSK3wwPHIaRThS+9OhWIXRqzs4d6k1SVU8g91DrNRWxWUGhp5KXQb2VA=="],

    "@repo/app/ms": ["ms@2.1.3", "", {}, "sha512-6FlzubTLZG3J2a/NVCAleEhjzq5oxgHyaCU9yYXvcLsvoVaHJq/s5xXI6/XXP6tz7R9xAOtHnSO/tXtF3WRTlA=="],

    "debug/ms": ["ms@2.1.2", "", {}, "sha512-sGkPx+VjMtmA6MX27oA4FBFELFCZZ4S4XqeGOXCv68tT+jb3vk/RyaKWP0PTKyWtmLSM0b+adUTEvbs1PEaH2w=="],
  }
}
`

// wantBunDigests holds the SHA-512 of each registry package in bunDigestLock as lowercase hex. Each value
// was decoded from the base64 in the lockfile with an independent reader (Python's base64 module).
var wantBunDigests = map[string]string{
	"pkg:npm/%40types/ms@0.7.34": "9c6f7a1b75a9e9a73202026a19ab233836fe69cac8eca96d3e2471cc73d79cfdcd808dbc6e940346fe77a256ea1976df7201796a288798edf1a701294b92ddf6",
	"pkg:npm/%40types/ms@2.1.0":  "1ac0822190c4fe9de2f7abed12ac7eedd054197adcef37922b7c303c721a453852fbd3a15885d1ab3b3877a93549553c83dd43acd456c56506869e4a5d06f654",
	"pkg:npm/debug@4.3.4":        "3d15851ee494dde0ed4093ef9cd63b25c91eb758f4b793ae3ac1733cfcec7a40f9d9997ca947c520f122b305ea22f1d61951ce817fbb1bfbc234d85e870c5f91",
	"pkg:npm/ms@2.0.0":           "4e9a7ad0fe885090d3b8eabfe59f1c76c93326e8dfc2a7ce4e4af02308fb211212a679099d3e92c89e0f08f9c63281630bd75d85a979295218b40b7dee2c74e4",
	"pkg:npm/ms@2.1.2":           "b0690fc7e56332d980e8c5f6ee80381411442c50996784b85ea7863970afebcb53fa36f7be4fd1c9a2963f43d32b25ad98b48cd1bf9a7544c4bdbb353c4687db",
	"pkg:npm/ms@2.1.3":           "e85973b9b4cb646dc9d9afcd542025784863ceae68c601f268253dc985ef70bb2fa1568726afece715c8ebf5d73fab73ed1f7100eb479d23bfb57b45dd645394",
}

func writeBunDigestProject(t *testing.T, dir, lock string) {
	t.Helper()
	if err := os.MkdirAll(dir, 0o750); err != nil {
		t.Fatal(err)
	}
	files := map[string]string{
		"package.json": `{"name":"mono","private":true,"workspaces":["packages/*"],"dependencies":{"debug":"4.3.4","ms":"2.0.0"},"devDependencies":{"@types/ms":"0.7.34"}}`,
		"bun.lock":     lock,
	}
	for name, body := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

// cycloneDXDigests returns each component's SHA-512 hash values, keyed by PURL, from a CycloneDX document.
func cycloneDXDigests(t *testing.T, out []byte) map[string][]string {
	t.Helper()
	var bom struct {
		BOMFormat  string `json:"bomFormat"`
		Components []struct {
			PURL   string `json:"purl"`
			Hashes []struct {
				Alg     string `json:"alg"`
				Content string `json:"content"`
			} `json:"hashes"`
		} `json:"components"`
	}
	if err := json.Unmarshal(out, &bom); err != nil {
		t.Fatalf("decode --sbom output: %v", err)
	}
	if bom.BOMFormat != "CycloneDX" {
		t.Fatalf("bomFormat = %q, want CycloneDX", bom.BOMFormat)
	}
	digests := map[string][]string{}
	for _, c := range bom.Components {
		digests[c.PURL] = nil
		for _, h := range c.Hashes {
			if h.Alg == "SHA-512" {
				digests[c.PURL] = append(digests[c.PURL], h.Content)
			}
		}
	}
	return digests
}

// TestOfflineSBOMExportCarriesBunDigests runs the real CLI over a Bun lockfile and reads the CycloneDX it
// writes. Before #2127 every Bun package left the export without its declared SHA-512, while the same scan of
// a pnpm lockfile kept them. Each package must carry exactly the digest its lockfile entry declares, ms@2.1.3
// once although it sits in two slots, and a package whose slots disagree must carry none.
func TestOfflineSBOMExportCarriesBunDigests(t *testing.T) {
	if testing.Short() {
		t.Skip("builds the CLI")
	}
	bin := buildCLI(t)
	work := t.TempDir()

	scan := func(name, lock string) map[string][]string {
		t.Helper()
		project := filepath.Join(work, name)
		writeBunDigestProject(t, project, lock)
		out, stderr, code := runOfflineLicenseScan(t, bin, work, project, "", "--sbom")
		if code != 0 || len(out) == 0 {
			t.Fatalf("%s: exit %d, %d stdout bytes, want exit 0 with a BOM\nstderr: %.2000s", name, code, len(out), stderr)
		}
		return cycloneDXDigests(t, out)
	}

	got := scan("agreeing", bunDigestLock)
	if keys := slices.Sorted(maps.Keys(got)); !slices.Equal(keys, slices.Sorted(maps.Keys(wantBunDigests))) {
		t.Fatalf("components = %v, want the six registry packages", keys)
	}
	for purl, want := range wantBunDigests {
		if !slices.Equal(got[purl], []string{want}) {
			t.Errorf("%s SHA-512 = %v, want [%s]", purl, got[purl], want)
		}
	}

	// The nested copy of ms@2.1.3 now declares ms@2.1.2's digest, so the two slots of ms@2.1.3 disagree.
	const agreeing = `"@repo/app/ms": ["ms@2.1.3", "", {}, "sha512-6FlzubTLZG3J2a/NVCAleEhjzq5oxgHyaCU9yYXvcLsvoVaHJq/s5xXI6/XXP6tz7R9xAOtHnSO/tXtF3WRTlA=="]`
	const disagreeing = `"@repo/app/ms": ["ms@2.1.3", "", {}, "sha512-sGkPx+VjMtmA6MX27oA4FBFELFCZZ4S4XqeGOXCv68tT+jb3vk/RyaKWP0PTKyWtmLSM0b+adUTEvbs1PEaH2w=="]`
	if strings.Count(bunDigestLock, agreeing) != 1 {
		t.Fatal("the nested ms@2.1.3 entry is not in the fixture exactly once")
	}
	conflicted := scan("disagreeing", strings.Replace(bunDigestLock, agreeing, disagreeing, 1))
	for purl, want := range wantBunDigests {
		if purl == "pkg:npm/ms@2.1.3" {
			if _, present := conflicted[purl]; !present || len(conflicted[purl]) != 0 {
				t.Errorf("%s = %v (present %v), want in the inventory with no SHA-512", purl, conflicted[purl], present)
			}
			continue
		}
		if !slices.Equal(conflicted[purl], []string{want}) {
			t.Errorf("%s SHA-512 = %v, want [%s]: a conflict elsewhere must not change it", purl, conflicted[purl], want)
		}
	}
}
