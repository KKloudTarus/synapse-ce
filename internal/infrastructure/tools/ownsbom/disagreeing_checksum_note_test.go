package ownsbom

import (
	"crypto/sha512"
	"encoding/base64"
	"fmt"
	"reflect"
	"strings"
	"testing"
)

func disputedSRI(seed string) string {
	sum := sha512.Sum512([]byte(seed))
	return "sha512-" + base64.StdEncoding.EncodeToString(sum[:])
}

// disputedNPMLock is a package-lock.json that pins each package at 1.0.0 with integrity(name), or with no
// integrity where that returns "".
func disputedNPMLock(integrity func(name string) string, names ...string) string {
	rows := `"":{"name":"svc","version":"1.0.0"}`
	for _, name := range names {
		rows += `,"node_modules/` + name + `":{"version":"1.0.0"`
		if digest := integrity(name); digest != "" {
			rows += `,"integrity":"` + digest + `"`
		}
		rows += "}"
	}
	return `{"name":"svc","version":"1.0.0","lockfileVersion":3,"requires":true,"packages":{` + rows + `}}`
}

func generateWarnings(t *testing.T, files map[string]string) []string {
	t.Helper()
	reg, err := DefaultRegistry()
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	writeTree(t, root, files)
	doc, err := reg.Generate(t.Context(), root)
	if err != nil {
		t.Fatal(err)
	}
	return doc.Warnings
}

// A package version whose lockfiles record different digests loses the digest, and the inventory says so in
// one warning that names the algorithm and the package, whichever folder holds which digest. Equal digests and
// a digest only one lockfile records give no warning.
func TestRegistryWarnsWhenLockfilesDisagreeOnAChecksum(t *testing.T) {
	a, b := disputedSRI("first"), disputedSRI("second")
	npm := func(digests ...string) map[string]string {
		files := map[string]string{}
		for i, digest := range digests {
			files[fmt.Sprintf("svc-%d/package-lock.json", i+1)] = disputedNPMLock(func(string) string { return digest }, "minimist")
		}
		return files
	}
	hexA, hexB := strings.Repeat("a", 64), strings.Repeat("b", 64)
	const npmNote = "lockfiles record different SHA512 digests for pkg:npm/minimist@1.0.0; the inventory lists none of them"
	for _, tc := range []struct {
		name  string
		files map[string]string
		want  []string
	}{
		{"npm, different digests", npm(a, b), []string{npmNote}},
		{"npm, different digests, swapped folders", npm(b, a), []string{npmNote}},
		{"npm, a third lockfile repeats a digest", npm(a, b, a), []string{npmNote}},
		{"npm, same digest", npm(a, a), nil},
		{"npm, only one lockfile records a digest", npm("", a), nil},
		{"Bundler, different digests", map[string]string{"one/Gemfile.lock": gemLockWithDigest(hexA), "two/Gemfile.lock": gemLockWithDigest(hexB)},
			[]string{"lockfiles record different SHA256 digests for pkg:gem/racc@1.7.3; the inventory lists none of them"}},
		{"Bundler, same digest", map[string]string{"one/Gemfile.lock": gemLockWithDigest(hexA), "two/Gemfile.lock": gemLockWithDigest(hexA)}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := generateWarnings(t, tc.files); !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("warnings = %q, want %q", got, tc.want)
			}
		})
	}
}

// Two lockfiles disagree on every package. The warnings follow the order of the components, so they are the
// same on every run.
func TestRegistryListsChecksumWarningsInComponentOrder(t *testing.T) {
	names := []string{"pkg-a", "pkg-b", "pkg-c", "pkg-d", "pkg-e", "pkg-f", "pkg-g", "pkg-h"}
	files := map[string]string{
		"svc-1/package-lock.json": disputedNPMLock(func(name string) string { return disputedSRI("first " + name) }, names...),
		"svc-2/package-lock.json": disputedNPMLock(func(name string) string { return disputedSRI("second " + name) }, names...),
	}
	var want []string
	for _, name := range names {
		want = append(want, "lockfiles record different SHA512 digests for pkg:npm/"+name+"@1.0.0; the inventory lists none of them")
	}
	for run := range 3 {
		if got := generateWarnings(t, files); !reflect.DeepEqual(got, want) {
			t.Fatalf("run %d: warnings = %q, want %q", run, got, want)
		}
	}
}

// An SBOM cached under ownsbom/0.38.0 was stored without this warning and has none to replay, so the producer
// version moves and such a document is generated again.
func TestChecksumWarningMovesTheProducerVersion(t *testing.T) {
	if ownsbomVersion == "ownsbom/0.38.0" {
		t.Fatal("ownsbomVersion is still ownsbom/0.38.0, so an SBOM cached without the warning would be reused")
	}
}
