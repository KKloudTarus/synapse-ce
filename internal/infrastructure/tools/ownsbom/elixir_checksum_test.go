package ownsbom

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/domain/sbom"
)

// mixDigest is the SHA-256 of a word, written the way Hex writes a checksum: 64 lowercase hex characters.
func mixDigest(word string) string {
	sum := sha256.Sum256([]byte(word))
	return hex.EncodeToString(sum[:])
}

// mixEntry is one entry in the shape Hex writes, with the inner checksum after the version. tail is what follows
// the deps list.
func mixEntry(app, pkg, version, tail string) string {
	return `  "` + app + `": {:hex, :` + pkg + `, "` + version + `", "` + mixDigest("inner "+app) + `", [:mix], [{:leaf, "~> 1.0", [hex: :leaf, repo: "hexpm", optional: false]}]` + tail + "},\n"
}

// mixChecksums parses entries and returns the checksums of every component by PURL.
func mixChecksums(t *testing.T, entries ...string) map[string][]sbom.Checksum {
	t.Helper()
	comps, _ := parseMixLock(t, "%{\n"+strings.Join(entries, "")+"}\n")
	got := map[string][]sbom.Checksum{}
	for _, c := range comps {
		got[c.PURL] = c.Checksums
	}
	return got
}

// TestElixirPackagesKeepTheirArchiveChecksum covers the shapes of an entry. Only the outer checksum is the hash
// of the archive. The inner one, which every entry here has, is never reported, and a package without a valid
// outer checksum stays in the inventory with none.
func TestElixirPackagesKeepTheirArchiveChecksum(t *testing.T) {
	outer := mixDigest("outer")
	raw := sha256.Sum256([]byte("outer"))
	for name, tc := range map[string]struct {
		tail string
		want string // "" for no checksum
	}{
		"public repository":              {`, "hexpm", "` + outer + `"`, outer},
		"repository of an organization":  {`, "hexpm:acme", "` + outer + `"`, outer},
		"another repository":             {`, "oban", "` + outer + `"`, outer},
		"capitals":                       {`, "hexpm", "` + strings.ToUpper(outer) + `"`, outer},
		"no spaces":                      {`,"hexpm","` + outer + `"`, outer},
		"a field that Hex may add later": {`, "hexpm", "` + outer + `", "more"`, outer},
		"no outer checksum":              {`, "hexpm"`, ""},
		"no repository":                  {``, ""},
		"outer checksum is nil":          {`, "hexpm", nil`, ""},
		"empty":                          {`, "hexpm", ""`, ""},
		"too short":                      {`, "hexpm", "` + outer[:62] + `"`, ""},
		"too long":                       {`, "hexpm", "` + outer + `00"`, ""},
		"odd length":                     {`, "hexpm", "` + outer[:63] + `"`, ""},
		"not hex":                        {`, "hexpm", "` + outer[:63] + `g"`, ""},
		"base64":                         {`, "hexpm", "` + base64.StdEncoding.EncodeToString(raw[:]) + `"`, ""},
		"with an algorithm prefix":       {`, "hexpm", "sha256:` + outer + `"`, ""},
	} {
		t.Run(name, func(t *testing.T) {
			got, present := mixChecksums(t, mixEntry("app", "pkg", "1.0.0", tc.tail))["pkg:hex/pkg@1.0.0"]
			if !present {
				t.Fatal("the package is not in the inventory")
			}
			var want []sbom.Checksum
			if tc.want != "" {
				want = []sbom.Checksum{{Algorithm: "SHA256", Value: tc.want}}
			}
			if !reflect.DeepEqual(got, want) {
				t.Errorf("checksums = %+v, want %+v", got, want)
			}
		})
	}
}

// TestElixirChecksumStaysWithItsEntry puts entries with and without an outer checksum next to each other, with a
// Git dependency between them.
func TestElixirChecksumStaysWithItsEntry(t *testing.T) {
	got := mixChecksums(t,
		mixEntry("a", "a", "1.0.0", `, "hexpm", "`+mixDigest("a")+`"`),
		mixEntry("b", "b", "1.0.0", `, "hexpm"`),
		`  "g": {:git, "https://git.example.org/g.git", "0123456789abcdef0123456789abcdef01234567", [tag: "v1"]},`+"\n",
		mixEntry("c", "c", "1.0.0", ``),
		mixEntry("d", "d", "1.0.0", `, "hexpm", "`+mixDigest("d")+`"`),
	)
	want := map[string][]sbom.Checksum{
		"pkg:hex/a@1.0.0": {{Algorithm: "SHA256", Value: mixDigest("a")}},
		"pkg:hex/b@1.0.0": nil,
		"pkg:hex/c@1.0.0": nil,
		"pkg:hex/d@1.0.0": {{Algorithm: "SHA256", Value: mixDigest("d")}},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("checksums = %+v, want %+v", got, want)
	}
}

// TestElixirEntriesOfOnePackageHaveToAgreeOnItsChecksum locks one package and version under several applications.
// They are one component, so it has a checksum only when no two entries disagree. Another version of the package
// is not part of the comparison.
func TestElixirEntriesOfOnePackageHaveToAgreeOnItsChecksum(t *testing.T) {
	one, two := mixDigest("one"), mixDigest("two")
	for name, tc := range map[string]struct {
		outers []string // "" for an entry without one
		want   string
	}{
		"equal":                          {[]string{one, one}, one},
		"equal, one in capitals":         {[]string{one, strings.ToUpper(one)}, one},
		"different":                      {[]string{one, two}, ""},
		"different, other order":         {[]string{two, one}, ""},
		"a third repeats the first":      {[]string{one, two, one}, ""},
		"only the first declares one":    {[]string{one, ""}, one},
		"only the second declares one":   {[]string{"", one}, one},
		"one between two that differ":    {[]string{one, "", two}, ""},
		"none of them declares a digest": {[]string{"", ""}, ""},
	} {
		t.Run(name, func(t *testing.T) {
			entries := []string{mixEntry("other", "pkg", "2.0.0", `, "hexpm", "`+mixDigest("other")+`"`)}
			for i, outer := range tc.outers {
				tail := `, "hexpm"`
				if i%2 == 1 {
					tail = `, "hexpm:acme"`
				}
				if outer != "" {
					tail += `, "` + outer + `"`
				}
				entries = append(entries, mixEntry("app"+string(rune('a'+i)), "pkg", "1.0.0", tail))
			}
			want := map[string][]sbom.Checksum{
				"pkg:hex/pkg@1.0.0": nil,
				"pkg:hex/pkg@2.0.0": {{Algorithm: "SHA256", Value: mixDigest("other")}},
			}
			if tc.want != "" {
				want["pkg:hex/pkg@1.0.0"] = []sbom.Checksum{{Algorithm: "SHA256", Value: tc.want}}
			}
			if got := mixChecksums(t, entries...); !reflect.DeepEqual(got, want) {
				t.Errorf("checksums = %+v, want %+v", got, want)
			}
		})
	}
}

// TestElixirChecksumsChangeNothingElse parses one lock with and without its outer checksums. Everything but the
// checksums is the same.
func TestElixirChecksumsChangeNothingElse(t *testing.T) {
	outer := `, "` + mixDigest("outer") + `"`
	with := "%{\n" + mixEntry("leaf", "leaf", "1.2.0", `, "hexpm"`+outer) + mixEntry("uuid", "uuid_erl", "2.0.7", `, "hexpm"`+outer) + mixEntry("own", "own", "1.0.0", `, "hexpm:acme"`+outer) + "}\n"
	comps, deps := parseMixLock(t, with)
	plainComps, plainDeps := parseMixLock(t, strings.ReplaceAll(with, outer, ""))
	if len(comps) != 3 || len(deps) != 2 {
		t.Fatalf("%d components and %d dependency rows, want 3 and 2", len(comps), len(deps))
	}
	for i := range comps {
		if len(comps[i].Checksums) != 1 || len(plainComps[i].Checksums) != 0 {
			t.Errorf("%s checksums = %+v and %+v, want one and none", comps[i].PURL, comps[i].Checksums, plainComps[i].Checksums)
		}
		comps[i].Checksums = nil
	}
	if !reflect.DeepEqual(comps, plainComps) || !reflect.DeepEqual(deps, plainDeps) {
		t.Errorf("components %+v and edges %+v differ from %+v and %+v", comps, deps, plainComps, plainDeps)
	}
}

// TestElixirChecksumsSkipThePreviousCacheEntry pins the producer bump that goes with the checksums. An SBOM
// cached under the previous identity for this tree has none.
func TestElixirChecksumsSkipThePreviousCacheEntry(t *testing.T) {
	const previousProducer = "ownsbom/0.42.0"
	registry, err := DefaultRegistry()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	mustWrite(t, filepath.Join(dir, "mix.lock"), "%{\n"+mixEntry("a", "a", "1.0.0", `, "hexpm", "`+mixDigest("a")+`"`)+"}\n")
	id, cacheable, err := registry.SBOMProducerIdentity(context.Background(), dir)
	if err != nil {
		t.Fatal(err)
	}
	if producer := identityProducer(id); producer == previousProducer || producer != ownsbomVersion || !cacheable {
		t.Fatalf("identity %q cacheable=%v, want %q and cacheable, and not %q", id, cacheable, ownsbomVersion, previousProducer)
	}
}
