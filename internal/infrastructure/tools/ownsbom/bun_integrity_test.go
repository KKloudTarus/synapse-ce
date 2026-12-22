package ownsbom

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"maps"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/domain/sbom"
)

// bunIntegrityRealLock is a lockfile written by Bun 1.2.5 (oven/bun:1.2.5-alpine, `bun install
// --ignore-scripts` against the npm registry) for a workspace monorepo. It is held in a Go raw string and
// otherwise unedited. It has an ordinary package, a scoped one, an alias (msalias installs ms@2.1.3), a copy of
// ms@2.1.3 nested under a workspace, and two workspace entries that have no integrity at all.
const bunIntegrityRealLock = `{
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

// Two valid SHA-512 values (64 bytes each), as a lockfile writes them.
const (
	bunDigestA = "sha512-Tpp60P6IUJDTuOq/5Z8cdskzJujfwqfOTkrwIwj7IRISpnkJnT6SyJ4PCPnGMoFjC9ddhal5KVIYtAt97ix05A=="
	bunDigestB = "sha512-6FlzubTLZG3J2a/NVCAleEhjzq5oxgHyaCU9yYXvcLsvoVaHJq/s5xXI6/XXP6tz7R9xAOtHnSO/tXtF3WRTlA=="
)

// bunSHA1 returns a valid SHA-1 value (20 bytes) built from one repeated byte.
func bunSHA1(b byte) string {
	return "sha1-" + base64.StdEncoding.EncodeToString(slices.Repeat([]byte{b}, 20))
}

func parseBunChecksums(t *testing.T, lock string) map[string][]sbom.Checksum {
	t.Helper()
	components, _, err := Bun{}.Parse(context.Background(), ParseInput{Path: "bun.lock", Content: []byte(lock)})
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	out := map[string][]sbom.Checksum{}
	for _, c := range components {
		if _, dup := out[c.PURL]; dup {
			t.Fatalf("component %s emitted twice", c.PURL)
		}
		out[c.PURL] = c.Checksums
	}
	return out
}

// bunLockOf builds a bun.lock whose packages map holds the given entries, in the order given.
func bunLockOf(entries ...string) string {
	return `{"lockfileVersion":1,"packages":{` + strings.Join(entries, ",") + `}}`
}

func hexOfSRI(t *testing.T, sri string) string {
	t.Helper()
	_, b64, _ := strings.Cut(sri, "-")
	raw, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(raw)
}

// TestBunKeepsTheDigestOfEveryRegistryPackage reads a real Bun lockfile. Each registry package gets exactly
// the SHA-512 its own entry declares, whether it is ordinary, scoped or installed under an alias, and
// ms@2.1.3, which sits in two slots (the alias and a nested copy), gets one value, not two. The two
// workspace entries stay out of the inventory, as before.
func TestBunKeepsTheDigestOfEveryRegistryPackage(t *testing.T) {
	got := parseBunChecksums(t, bunIntegrityRealLock)
	want := map[string]string{
		"pkg:npm/%40types/ms@0.7.34": "9c6f7a1b75a9e9a73202026a19ab233836fe69cac8eca96d3e2471cc73d79cfdcd808dbc6e940346fe77a256ea1976df7201796a288798edf1a701294b92ddf6",
		"pkg:npm/%40types/ms@2.1.0":  "", // its digest is checked below against the lockfile text
		"pkg:npm/debug@4.3.4":        "",
		"pkg:npm/ms@2.0.0":           "4e9a7ad0fe885090d3b8eabfe59f1c76c93326e8dfc2a7ce4e4af02308fb211212a679099d3e92c89e0f08f9c63281630bd75d85a979295218b40b7dee2c74e4",
		"pkg:npm/ms@2.1.2":           "b0690fc7e56332d980e8c5f6ee80381411442c50996784b85ea7863970afebcb53fa36f7be4fd1c9a2963f43d32b25ad98b48cd1bf9a7544c4bdbb353c4687db",
		"pkg:npm/ms@2.1.3":           "e85973b9b4cb646dc9d9afcd542025784863ceae68c601f268253dc985ef70bb2fa1568726afece715c8ebf5d73fab73ed1f7100eb479d23bfb57b45dd645394",
	}
	if len(got) != len(want) {
		t.Fatalf("components = %d, want %d: %v", len(got), len(want), slices.Sorted(maps.Keys(got)))
	}
	for purl, wantHex := range want {
		checks, ok := got[purl]
		if !ok {
			t.Fatalf("%s is not in the inventory", purl)
		}
		if len(checks) != 1 || checks[0].Algorithm != "SHA512" {
			t.Fatalf("%s checksums = %+v, want one SHA512", purl, checks)
		}
		_, gotHex, valid := sbom.CanonicalHexDigest(checks[0].Algorithm, checks[0].Value)
		if !valid {
			t.Fatalf("%s: %q is not a valid SHA512 digest", purl, checks[0].Value)
		}
		if wantHex != "" && gotHex != wantHex {
			t.Errorf("%s digest = %s, want %s", purl, gotHex, wantHex)
		}
	}
	// The two packages above whose digest is not spelled out are tied to the text of their own entries.
	for purl, sri := range map[string]string{
		"pkg:npm/%40types/ms@2.1.0": "sha512-GsCCIZDE/p3i96vtEqx+7dBUGXrc7zeSK3wwPHIaRThS+9OhWIXRqzs4d6k1SVU8g91DrNRWxWUGhp5KXQb2VA==",
		"pkg:npm/debug@4.3.4":       "sha512-PRWFHuSU3eDtQJPvnNY7Jcket1j0t5OuOsFzPPzsekD52Zl8qUfFIPEiswXqIvHWGVHOgX+7G/vCNNhehwxfkQ==",
	} {
		if _, gotHex, _ := sbom.CanonicalHexDigest(got[purl][0].Algorithm, got[purl][0].Value); gotHex != hexOfSRI(t, sri) {
			t.Errorf("%s digest = %s, want %s", purl, gotHex, hexOfSRI(t, sri))
		}
	}
}

// TestBunDigestsLeaveIdentitiesScopesAndEdgesAlone pins what the digest change must not touch. The same
// lockfile gives the same components in the same order, each with the same PURL, location and scope, and the
// same dependency edge, whether or not a digest is read.
func TestBunDigestsLeaveIdentitiesScopesAndEdgesAlone(t *testing.T) {
	stripped := strings.ReplaceAll(bunIntegrityRealLock, `"sha512-`, `"x-`) // no valid digest left on any entry
	withDigests, depsWith, err := Bun{}.Parse(context.Background(), ParseInput{Path: "bun.lock", Content: []byte(bunIntegrityRealLock)})
	if err != nil {
		t.Fatal(err)
	}
	without, depsWithout, err := Bun{}.Parse(context.Background(), ParseInput{Path: "bun.lock", Content: []byte(stripped)})
	if err != nil {
		t.Fatal(err)
	}
	if len(withDigests) == 0 || len(withDigests) != len(without) {
		t.Fatalf("components with digests %d, without %d", len(withDigests), len(without))
	}
	for i := range withDigests {
		if len(without[i].Checksums) != 0 {
			t.Fatalf("%s kept a checksum with no valid digest in its entry: %+v", without[i].PURL, without[i].Checksums)
		}
		a, b := withDigests[i], without[i]
		a.Checksums, b.Checksums = nil, nil
		if fmt.Sprintf("%+v", a) != fmt.Sprintf("%+v", b) {
			t.Errorf("component %d changed: %+v vs %+v", i, a, b)
		}
	}
	if fmt.Sprintf("%+v", depsWith) != fmt.Sprintf("%+v", depsWithout) {
		t.Errorf("dependencies changed: %+v vs %+v", depsWith, depsWithout)
	}
	var debugDepends []string
	for _, d := range depsWith {
		if d.Ref == "pkg:npm/debug@4.3.4" {
			debugDepends = d.DependsOn
		}
	}
	if !slices.Equal(debugDepends, []string{"pkg:npm/ms@2.1.2"}) {
		t.Errorf("debug depends on %v, want ms@2.1.2", debugDepends)
	}
}

// TestBunSlotsOfOneVersionGiveOneDigest covers repeated slots. A slot without a digest neither supplies one
// nor contradicts the others, and the answer does not depend on which slot the walk meets first.
func TestBunSlotsOfOneVersionGiveOneDigest(t *testing.T) {
	entry := func(key, integrity string) string {
		if integrity == "" {
			return fmt.Sprintf(`%q: ["ms@2.1.3", "", {}]`, key)
		}
		return fmt.Sprintf(`%q: ["ms@2.1.3", "", {}, %q]`, key, integrity)
	}
	for name, slots := range map[string][]string{
		"all slots agree":                          {entry("a", bunDigestB), entry("b", bunDigestB), entry("c", bunDigestB)},
		"the first slot in path order has none":    {entry("a", ""), entry("b", bunDigestB), entry("c", bunDigestB)},
		"only the last slot in path order has one": {entry("a", ""), entry("b", ""), entry("c", bunDigestB)},
		"an empty string and a non-digest string":  {entry("a", "x"), entry("b", bunDigestB), `"c": ["ms@2.1.3", "", {}, ""]`},
	} {
		t.Run(name, func(t *testing.T) {
			got := parseBunChecksums(t, bunLockOf(slots...))["pkg:npm/ms@2.1.3"]
			if len(got) != 1 || got[0].Algorithm != "SHA512" || got[0].Value != strings.TrimPrefix(bunDigestB, "sha512-") {
				t.Fatalf("checksums = %+v, want the one SHA512 %s", got, bunDigestB)
			}
		})
	}
}

// TestBunSlotsThatDisagreeGiveNoDigest pins the rule that a digest is never picked by traversal order. Two
// slots of one version declare different valid SHA-512 values; the package stays in the inventory without
// one, whichever slot sorts first and however many slots side with either value.
func TestBunSlotsThatDisagreeGiveNoDigest(t *testing.T) {
	entry := func(key, integrity string) string {
		return fmt.Sprintf(`%q: ["ms@2.1.3", "", {}, %q]`, key, integrity)
	}
	for name, slots := range map[string][]string{
		"A then B":                             {entry("a", bunDigestA), entry("b", bunDigestB)},
		"B then A":                             {entry("a", bunDigestB), entry("b", bunDigestA)},
		"two for A against one B":              {entry("a", bunDigestA), entry("b", bunDigestA), entry("c", bunDigestB)},
		"one for A against two B":              {entry("a", bunDigestA), entry("b", bunDigestB), entry("c", bunDigestB)},
		"a slot without a digest between them": {entry("a", bunDigestA), `"b": ["ms@2.1.3", "", {}]`, entry("c", bunDigestB)},
	} {
		t.Run(name, func(t *testing.T) {
			all := parseBunChecksums(t, bunLockOf(slots...))
			checks, present := all["pkg:npm/ms@2.1.3"]
			if !present {
				t.Fatal("a package whose digests disagree must stay in the inventory")
			}
			if len(checks) != 0 {
				t.Fatalf("checksums = %+v, want none", checks)
			}
		})
	}
}

// TestBunAlgorithmsAreDecidedSeparately pins that a conflict removes only the algorithm that conflicts. An
// entry can carry a legacy SHA-1 beside the SHA-512, and the result lists algorithms in a fixed order.
func TestBunAlgorithmsAreDecidedSeparately(t *testing.T) {
	got := parseBunChecksums(t, bunLockOf(
		fmt.Sprintf(`"a": ["ms@2.1.3", "", {}, %q]`, bunDigestB+" "+bunSHA1(1)),
		fmt.Sprintf(`"b": ["ms@2.1.3", "", {}, %q]`, bunDigestB+" "+bunSHA1(2)),
	))["pkg:npm/ms@2.1.3"]
	if len(got) != 1 || got[0].Algorithm != "SHA512" {
		t.Fatalf("checksums = %+v, want only the SHA512 the two slots share", got)
	}
	got = parseBunChecksums(t, bunLockOf(fmt.Sprintf(`"a": ["ms@2.1.3", "", {}, %q]`, bunSHA1(1)+" "+bunDigestB)))["pkg:npm/ms@2.1.3"]
	if len(got) != 2 || got[0].Algorithm != "SHA1" || got[1].Algorithm != "SHA512" {
		t.Fatalf("checksums = %+v, want SHA1 then SHA512 whatever the order in the lockfile", got)
	}
}

// TestBunIgnoresDigestsThatAreNotDigests covers missing, malformed and short integrity values. Each leaves
// the package in the inventory with the same identity and no checksum, and none can make the parser fail.
func TestBunIgnoresDigestsThatAreNotDigests(t *testing.T) {
	short4 := "sha512-" + base64.StdEncoding.EncodeToString(make([]byte, 4))
	short := "sha512-" + base64.StdEncoding.EncodeToString(make([]byte, 32)) // a 32-byte value under sha512
	long := "sha512-" + base64.StdEncoding.EncodeToString(make([]byte, 96))  // longer than a SHA-512
	wrongAlg := "sha256-" + strings.TrimPrefix(bunDigestB, "sha512-")        // a SHA-512 value under sha256
	for name, fourth := range map[string]string{
		"no fourth element":           "",
		"null":                        `, null`,
		"a number":                    `, 7`,
		"an object":                   `, {"a":1}`,
		"an array":                    `, ["sha512-x"]`,
		"an empty string":             `, ""`,
		"only the algorithm":          `, "sha512-"`,
		"no algorithm":                `, "-` + strings.TrimPrefix(bunDigestB, "sha512-") + `"`,
		"not base64":                  `, "sha512-!!!!"`,
		"a 4-byte value":              `, "` + short4 + `"`,
		"32 bytes under sha512":       `, "` + short + `"`,
		"96 bytes under sha512":       `, "` + long + `"`,
		"a hex digest under sha512":   `, "sha512-4e9a7ad0fe885090d3b8eabfe59f1c76c93326e8dfc2a7ce4e4af02308fb211212a679099d3e92c89e0f08f9c63281630bd75d85a979295218b40b7dee2c74e4"`,
		"a sha512 value under sha256": `, "` + wrongAlg + `"`,
		"an unknown algorithm":        `, "md7-` + strings.TrimPrefix(bunDigestB, "sha512-") + `"`,
		"a git tag, not a digest":     `, "user-repo-a1b2c3d"`,
		"a valid digest in a string past the length cap": `, "` + strings.TrimPrefix(bunDigestB, "") + strings.Repeat(" x", maxBunIntegrityChars) + `"`,
	} {
		t.Run(name, func(t *testing.T) {
			entry := `"ms": ["ms@2.1.3", "", {}` + fourth + `]`
			got := parseBunChecksums(t, bunLockOf(entry))
			checks, present := got["pkg:npm/ms@2.1.3"]
			if !present || len(got) != 1 {
				t.Fatalf("components = %v, want only ms@2.1.3", got)
			}
			if len(checks) != 0 {
				t.Fatalf("checksums = %+v, want none", checks)
			}
		})
	}
}

// TestBunKeepsTheValidDigestBesideAnInvalidOne pins that one bad token in an integrity string does not
// discard a good one next to it.
func TestBunKeepsTheValidDigestBesideAnInvalidOne(t *testing.T) {
	got := parseBunChecksums(t, bunLockOf(fmt.Sprintf(`"ms": ["ms@2.1.3", "", {}, %q]`, "sha512-AAAA== "+bunDigestB)))["pkg:npm/ms@2.1.3"]
	if len(got) != 1 || got[0].Value != strings.TrimPrefix(bunDigestB, "sha512-") {
		t.Fatalf("checksums = %+v, want the one valid SHA512", got)
	}
}

// TestBunDigestSurvivesTheGeneratedSBOM runs the registry over a directory, so the digest also has to survive
// the cross-parser pass that merges components.
func TestBunDigestSurvivesTheGeneratedSBOM(t *testing.T) {
	registry, err := DefaultRegistry()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	mustWrite(t, filepath.Join(dir, "bun.lock"), bunIntegrityRealLock)
	mustWrite(t, filepath.Join(dir, "package.json"), `{"name":"mono","private":true,"workspaces":["packages/*"],"dependencies":{"debug":"4.3.4","ms":"2.0.0"},"devDependencies":{"@types/ms":"0.7.34"}}`)
	doc, err := registry.Generate(context.Background(), dir)
	if err != nil {
		t.Fatal(err)
	}
	found := 0
	for _, c := range doc.Components {
		if c.PURL != "pkg:npm/ms@2.0.0" {
			continue
		}
		found++
		if len(c.Checksums) != 1 || c.Checksums[0].Algorithm != "SHA512" {
			t.Fatalf("ms@2.0.0 checksums = %+v", c.Checksums)
		}
		if _, gotHex, _ := sbom.CanonicalHexDigest(c.Checksums[0].Algorithm, c.Checksums[0].Value); gotHex != "4e9a7ad0fe885090d3b8eabfe59f1c76c93326e8dfc2a7ce4e4af02308fb211212a679099d3e92c89e0f08f9c63281630bd75d85a979295218b40b7dee2c74e4" {
			t.Fatalf("ms@2.0.0 digest = %s", gotHex)
		}
	}
	if found != 1 {
		t.Fatalf("ms@2.0.0 appears %d times in the SBOM, want 1", found)
	}
}

// TestBunDigestGraphSkipsThePreviousCacheEntry pins the producer bump that goes with reading the digest. An
// SBOM cached under the previous identity for this tree has no checksum on any Bun package, so the current
// identity has to differ from it.
func TestBunDigestGraphSkipsThePreviousCacheEntry(t *testing.T) {
	const previousBunProducer = "ownsbom/0.21.0"
	registry, err := DefaultRegistry()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	mustWrite(t, filepath.Join(dir, "bun.lock"), bunIntegrityRealLock)
	mustWrite(t, filepath.Join(dir, "package.json"), `{"name":"mono"}`)
	id, cacheable, err := registry.SBOMProducerIdentity(context.Background(), dir)
	if err != nil {
		t.Fatal(err)
	}
	if identityProducer(id) == previousBunProducer {
		t.Fatalf("producer identity is still %q, so an SBOM cached before the digests were read would be reused", id)
	}
	if identityProducer(id) != ownsbomVersion || !cacheable {
		t.Fatalf("identity %q cacheable=%v, want %q and cacheable", id, cacheable, ownsbomVersion)
	}
}
