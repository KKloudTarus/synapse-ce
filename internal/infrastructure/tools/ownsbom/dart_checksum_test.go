package ownsbom

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"path/filepath"
	"strings"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/domain/sbom"
)

// The digests below are SHA-256 values of short words, written the way pub writes them: 64 lowercase
// hexadecimal characters.
const (
	dartDigestAlpha   = "8ed3f6ad685b959ead7022518e1af76cd816f8e8ec7ccdda1ed4018e8f2223f8"
	dartDigestBeta    = "f44e64e75f3948e9f73f8dfa94721c4ce8cbb4f265c4790c702b2d41cfbf2753"
	dartDigestGamma   = "be9d587defa1f0c09ef49eb17e206983a5f8f8289e4281860bd0ee5a19592c67"
	dartDigestDelta   = "4f4a9410ffcdf895c4adb880659e9b5c0dd1f23a30790684340b3eaacb045398"
	dartDigestEpsilon = "6ebf3c8d63ef6b217bcee69e31f77f3634bbbef1346de27e229c17122974e27b"
)

// dartRecord builds one package record in the field order pub writes, with an optional hosted sha256 line.
func dartRecord(name, version, sha256Line, url string) string {
	return fmt.Sprintf(`  %s:
    dependency: transitive
    description:
      name: %s
%s      url: %s
    source: hosted
    version: %q
`, name, name, sha256Line, url, version)
}

func parseDartChecksums(t *testing.T, lock string) map[string][]sbom.Checksum {
	t.Helper()
	comps, _, err := Dart{}.Parse(context.Background(), ParseInput{Path: "pubspec.lock", Content: []byte(lock)})
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	out := map[string][]sbom.Checksum{}
	for _, c := range comps {
		out[c.Name] = c.Checksums
	}
	return out
}

func wantOneSHA256(t *testing.T, name string, got []sbom.Checksum, want string) {
	t.Helper()
	if len(got) != 1 || got[0].Algorithm != "SHA256" || got[0].Value != want {
		t.Errorf("%s checksums = %+v, want one SHA256 %s", name, got, want)
	}
}

// TestDartHostedPackagesKeepTheirDeclaredSHA256 covers quoted and unquoted values, a value in capitals, a
// package on another registry, and the records that must carry nothing: a hosted package that declares none,
// a Git package and a record with no source that have a sha256 line anyway. A path package stays out of the
// inventory as before.
func TestDartHostedPackagesKeepTheirDeclaredSHA256(t *testing.T) {
	lock := "packages:\n" +
		dartRecord("quoted", "1.0.0", fmt.Sprintf("      sha256: %q\n", dartDigestAlpha), `"https://pub.dev"`) +
		dartRecord("bare", "2.0.0", "      sha256: "+dartDigestBeta+"\n", `"https://pub.dev"`) +
		dartRecord("capitals", "3.0.0", "      sha256: "+strings.ToUpper(dartDigestGamma)+"\n", `"https://pub.dev"`) +
		dartRecord("private", "4.0.0", "      sha256: "+dartDigestDelta+"\n", `"https://pub.example.org/team"`) +
		dartRecord("nodigest", "5.0.0", "", `"https://pub.dev"`) + `  gitpkg:
    dependency: "direct main"
    description:
      path: "."
      ref: main
      resolved-ref: "0123456789abcdef0123456789abcdef01234567"
      sha256: ` + dartDigestEpsilon + `
      url: "https://git.example.org/team/gitpkg.git"
    source: git
    version: "6.0.0"
  localpkg:
    dependency: "direct main"
    description:
      path: ../local
      relative: true
      sha256: ` + dartDigestEpsilon + `
    source: path
    version: "7.0.0"
  nosource:
    dependency: transitive
    description:
      name: nosource
      sha256: ` + dartDigestEpsilon + `
      url: "https://pub.dev"
    version: "8.0.0"
`
	got := parseDartChecksums(t, lock)
	wantOneSHA256(t, "quoted", got["quoted"], dartDigestAlpha)
	wantOneSHA256(t, "bare", got["bare"], dartDigestBeta)
	wantOneSHA256(t, "capitals", got["capitals"], dartDigestGamma) // lowercase, as the other readers store hex
	wantOneSHA256(t, "private", got["private"], dartDigestDelta)
	for _, name := range []string{"nodigest", "gitpkg", "nosource"} {
		if checks, present := got[name]; !present || len(checks) != 0 {
			t.Errorf("%s = %+v (present %v), want in the inventory with no checksum", name, checks, present)
		}
	}
	if _, present := got["localpkg"]; present {
		t.Error("a path package is not an external package and stays out of the inventory, with or without a digest line")
	}
}

// TestDartChecksumsDoNotCarryOverToAnAdjacentRecord puts a record that declares a digest next to ones that do
// not, in every order, and each record must keep only its own.
func TestDartChecksumsDoNotCarryOverToAnAdjacentRecord(t *testing.T) {
	with := func(name string, digest string) string {
		return dartRecord(name, "1.0.0", "      sha256: "+digest+"\n", `"https://pub.dev"`)
	}
	without := func(name string) string { return dartRecord(name, "1.0.0", "", `"https://pub.dev"`) }
	git := `  gitpkg:
    dependency: transitive
    description:
      url: "https://git.example.org/team/gitpkg.git"
    source: git
    version: "1.0.0"
`
	for name, tc := range map[string]struct {
		lock string
		want map[string]string // package -> its own digest; "" means it declares none
	}{
		"digest then none":         {"packages:\n" + with("a", dartDigestAlpha) + without("b"), map[string]string{"a": dartDigestAlpha, "b": ""}},
		"none then digest":         {"packages:\n" + without("a") + with("b", dartDigestBeta), map[string]string{"a": "", "b": dartDigestBeta}},
		"digest, none, digest":     {"packages:\n" + with("a", dartDigestAlpha) + without("b") + with("c", dartDigestGamma), map[string]string{"a": dartDigestAlpha, "b": "", "c": dartDigestGamma}},
		"digest then a git record": {"packages:\n" + with("a", dartDigestAlpha) + git, map[string]string{"a": dartDigestAlpha, "gitpkg": ""}},
		"git record then none":     {"packages:\n" + git + without("b"), map[string]string{"gitpkg": "", "b": ""}},
		"digest before a section":  {"packages:\n" + without("a") + with("b", dartDigestBeta) + "sdks:\n  dart: \">=3.0.0 <4.0.0\"\n", map[string]string{"a": "", "b": dartDigestBeta}},
	} {
		t.Run(name, func(t *testing.T) {
			got := parseDartChecksums(t, tc.lock)
			if len(got) != len(tc.want) {
				t.Fatalf("packages = %+v, want %d", got, len(tc.want))
			}
			for pkg, digest := range tc.want {
				if digest == "" {
					if checks, present := got[pkg]; !present || len(checks) != 0 {
						t.Errorf("%s carries %+v, but its own record declares none", pkg, checks)
					}
					continue
				}
				wantOneSHA256(t, pkg, got[pkg], digest)
			}
		})
	}
}

// TestDartChecksumIsReadWhateverTheFieldOrder pins that the digest is tied to the package it sits in even
// when source and version come before description, as in a lockfile that was edited by hand.
func TestDartChecksumIsReadWhateverTheFieldOrder(t *testing.T) {
	const lock = `packages:
  shuffled:
    source: hosted
    version: "1.0.0"
    dependency: transitive
    description:
      url: "https://pub.dev"
      sha256: ` + dartDigestAlpha + `
      name: shuffled
  next:
    source: hosted
    version: "2.0.0"
    description:
      url: "https://pub.dev"
      name: next
`
	got := parseDartChecksums(t, lock)
	wantOneSHA256(t, "shuffled", got["shuffled"], dartDigestAlpha)
	if len(got["next"]) != 0 {
		t.Errorf("next = %+v, want none", got["next"])
	}
}

// TestDartOnlyTheDescriptionDeclaresADigest pins that a sha256 line elsewhere in a record is not a package
// digest: a sibling key of the description, the package's own level, and a deeper level.
func TestDartOnlyTheDescriptionDeclaresADigest(t *testing.T) {
	const lock = `packages:
  sibling:
    dependency: transitive
    description:
      name: sibling
      url: "https://pub.dev"
    other:
      sha256: ` + dartDigestAlpha + `
    source: hosted
    version: "1.0.0"
  toplevel:
    dependency: transitive
    description:
      name: toplevel
      url: "https://pub.dev"
    sha256: ` + dartDigestBeta + `
    source: hosted
    version: "1.0.0"
  deeper:
    dependency: transitive
    description:
      name: deeper
      url: "https://pub.dev"
      nested:
        sha256: ` + dartDigestGamma + `
    source: hosted
    version: "1.0.0"
`
	for name, checks := range parseDartChecksums(t, lock) {
		if len(checks) != 0 {
			t.Errorf("%s carries %+v from a sha256 line that is not in its description", name, checks)
		}
	}
}

// TestDartIgnoresDigestsThatAreNotSHA256 covers missing, short, long and malformed declarations. Each leaves
// the package in the inventory with its identity and no checksum.
func TestDartIgnoresDigestsThatAreNotSHA256(t *testing.T) {
	for name, value := range map[string]string{
		"empty":                   `""`,
		"63 characters":           dartDigestAlpha[:63],
		"65 characters":           dartDigestAlpha + "0",
		"not hexadecimal":         strings.Replace(dartDigestAlpha, "8e", "zz", 1),
		"an MD5-sized value":      dartDigestAlpha[:32],
		"a SHA-512-sized value":   dartDigestAlpha + dartDigestBeta,
		"base64 of 32 bytes":      base64.StdEncoding.EncodeToString(mustHex(t, dartDigestAlpha)),
		"a prefix":                "sha256:" + dartDigestAlpha,
		"a 0x prefix":             "0x" + dartDigestAlpha[2:],
		"hex with a space":        dartDigestAlpha[:32] + " " + dartDigestAlpha[33:],
		"two digests":             dartDigestAlpha + " " + dartDigestBeta,
		"a quoted wrong length":   `"` + dartDigestAlpha[:62] + `"`,
		"a value that is a field": "url:",
	} {
		t.Run(name, func(t *testing.T) {
			lock := "packages:\n" + dartRecord("pkg", "1.0.0", "      sha256: "+value+"\n", `"https://pub.dev"`)
			got := parseDartChecksums(t, lock)
			if checks, present := got["pkg"]; !present || len(got) != 1 || len(checks) != 0 {
				t.Fatalf("components = %+v, want only pkg with no checksum", got)
			}
		})
	}
}

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// TestDartDigestsLeaveIdentitiesScopesAndEdgesAlone compares the same project with and without the sha256
// lines: the components differ only in Checksums, and the dependencies are the same.
func TestDartDigestsLeaveIdentitiesScopesAndEdgesAlone(t *testing.T) {
	lock := "packages:\n" +
		dartRecord("http", "0.13.5", "      sha256: "+dartDigestAlpha+"\n", `"https://pub.dev"`) +
		dartRecord("meta", "1.8.0", "      sha256: "+dartDigestBeta+"\n", `"https://pub.example.org/team"`) +
		`  lints:
    dependency: "direct dev"
    description:
      name: lints
      sha256: ` + dartDigestGamma + `
      url: "https://pub.dev"
    source: hosted
    version: "2.0.0"
`
	var bare strings.Builder
	for _, line := range strings.SplitAfter(lock, "\n") {
		if !strings.Contains(line, "sha256:") {
			bare.WriteString(line)
		}
	}
	const manifest = `name: app
version: 1.0.0
dependencies:
  http: ^0.13.0
  meta: ">=1.0.0 <2.0.0"
dev_dependencies:
  lints: ^2.0.0
`
	generate := func(lockfile string) *sbom.SBOM {
		t.Helper()
		dir := t.TempDir()
		mustWrite(t, filepath.Join(dir, "pubspec.lock"), lockfile)
		mustWrite(t, filepath.Join(dir, "pubspec.yaml"), manifest)
		reg, err := New(Dart{})
		if err != nil {
			t.Fatal(err)
		}
		doc, err := reg.Generate(context.Background(), dir)
		if err != nil {
			t.Fatal(err)
		}
		return doc
	}
	with, without := generate(lock), generate(bare.String())
	if len(with.Components) != 3 || len(with.Components) != len(without.Components) {
		t.Fatalf("components with %d, without %d, want 3", len(with.Components), len(without.Components))
	}
	for i := range with.Components {
		a, b := with.Components[i], without.Components[i]
		if len(a.Checksums) != 1 || len(b.Checksums) != 0 {
			t.Errorf("%s checksums with %+v, without %+v", a.PURL, a.Checksums, b.Checksums)
		}
		a.Checksums, a.Location, b.Location = nil, "", ""
		if fmt.Sprintf("%+v", a) != fmt.Sprintf("%+v", b) {
			t.Errorf("component %d changed beyond Checksums: %+v vs %+v", i, a, b)
		}
	}
	if fmt.Sprintf("%+v", with.Dependencies) != fmt.Sprintf("%+v", without.Dependencies) || len(with.Dependencies) == 0 {
		t.Errorf("dependencies changed or are empty: %+v vs %+v", with.Dependencies, without.Dependencies)
	}
}

// TestDartDigestGraphSkipsThePreviousCacheEntry pins the producer bump that goes with reading the digest. An
// SBOM cached under the previous identity for this tree has no checksum on any Dart package.
func TestDartDigestGraphSkipsThePreviousCacheEntry(t *testing.T) {
	const previousDartProducer = "ownsbom/0.22.0"
	registry, err := DefaultRegistry()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	mustWrite(t, filepath.Join(dir, "pubspec.lock"), "packages:\n"+dartRecord("http", "0.13.5", "      sha256: "+dartDigestAlpha+"\n", `"https://pub.dev"`))
	mustWrite(t, filepath.Join(dir, "pubspec.yaml"), "name: app\n")
	id, cacheable, err := registry.SBOMProducerIdentity(context.Background(), dir)
	if err != nil {
		t.Fatal(err)
	}
	if identityProducer(id) == previousDartProducer {
		t.Fatalf("producer identity is still %q, so an SBOM cached before the digests were read would be reused", id)
	}
	if identityProducer(id) != ownsbomVersion || !cacheable {
		t.Fatalf("identity %q cacheable=%v, want %q and cacheable", id, cacheable, ownsbomVersion)
	}
	doc, err := registry.Generate(context.Background(), dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(doc.Components) != 1 || len(doc.Components[0].Checksums) != 1 || doc.Components[0].Checksums[0].Value != dartDigestAlpha {
		t.Fatalf("generated components = %+v, want http with its digest", doc.Components)
	}
}
