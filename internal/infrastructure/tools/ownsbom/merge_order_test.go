package ownsbom

import (
	"fmt"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/domain/sbom"
)

func mergedComponent(t *testing.T, name string, files map[string]string) (string, sbom.Component) {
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
	got := componentsNamed(doc, name)
	if len(got) != 1 {
		t.Fatalf("%s components = %d, want 1: %+v", name, len(got), got)
	}
	return root, got[0]
}

func gemLockWithDigest(sum string) string {
	return "GEM\n  remote: https://rubygems.org/\n  specs:\n    racc (1.7.3)\n\nPLATFORMS\n  ruby\n\nDEPENDENCIES\n  racc\n\n" +
		"CHECKSUMS\n  racc (1.7.3) sha256=" + sum + "\n"
}

// The walk reads a/ before a-b/, but "a-b/Gemfile.lock" sorts before "a/Gemfile.lock".
func TestRegistrySortsLocationsThatTheWalkReadsInAnotherOrder(t *testing.T) {
	lock := gemLockWithDigest(strings.Repeat("a", 64))
	root, got := mergedComponent(t, "racc", map[string]string{"a/Gemfile.lock": lock, "a-b/Gemfile.lock": lock})
	want := []string{filepath.Join(root, "a-b", "Gemfile.lock"), filepath.Join(root, "a", "Gemfile.lock")}
	if !reflect.DeepEqual(got.Locations, want) {
		t.Fatalf("locations = %v, want %v", got.Locations, want)
	}
}

// Once two lockfiles disagree about a digest, a third one that repeats either value does not settle it.
func TestRegistryDropsAConflictingChecksumInEveryFolderOrder(t *testing.T) {
	a, b := strings.Repeat("a", 64), strings.Repeat("b", 64)
	for _, order := range [][3]string{{a, a, b}, {a, b, a}, {b, a, a}} {
		_, got := mergedComponent(t, "racc", map[string]string{
			"one/Gemfile.lock": gemLockWithDigest(order[0]), "three/Gemfile.lock": gemLockWithDigest(order[1]), "two/Gemfile.lock": gemLockWithDigest(order[2]),
		})
		if got.Checksums != nil {
			t.Errorf("digests %.1s, %.1s, %.1s: checksums = %+v, want none", order[0], order[1], order[2], got.Checksums)
		}
	}
}

// Python lockfiles record one hash per artifact file and may list the same files in another order.
func TestRegistryKeepsOnePythonChecksumWhateverTheHashOrder(t *testing.T) {
	low, high, other := strings.Repeat("1", 64), strings.Repeat("2", 64), strings.Repeat("3", 64)
	pipfile := func(hashes ...string) string {
		return `{"_meta":{},"default":{"idna":{"version":"==3.7","hashes":["sha256:` + strings.Join(hashes, `","sha256:`) + `"]}},"develop":{}}`
	}
	files := func(hashes ...string) string {
		out := ""
		for _, h := range hashes {
			out += "    {file = \"idna-3.7.whl\", hash = \"sha256:" + h + "\"},\n"
		}
		return out + "]\n"
	}
	poetry := func(hashes ...string) string {
		return "[[package]]\nname = \"idna\"\nversion = \"3.7\"\nfiles = [\n" + files(hashes...)
	}
	poetryV1 := func(hashes ...string) string {
		return "[[package]]\nname = \"idna\"\nversion = \"3.7\"\n\n[metadata.files]\nidna = [\n" + files(hashes...)
	}
	kept := []sbom.Checksum{{Algorithm: "SHA256", Value: low}}
	for _, tc := range []struct {
		name  string
		files map[string]string
		want  []sbom.Checksum
	}{
		{"two Pipfile.lock", map[string]string{"a/Pipfile.lock": pipfile(high, low), "b/Pipfile.lock": pipfile(low, high)}, kept},
		{"Pipfile.lock and poetry.lock", map[string]string{"a/Pipfile.lock": pipfile(low, high), "b/poetry.lock": poetry(high, low)}, kept},
		{"both poetry.lock layouts", map[string]string{"a/poetry.lock": poetry(low, high), "b/poetry.lock": poetryV1(high, low)}, kept},
		{"one Pipfile.lock", map[string]string{"Pipfile.lock": pipfile(high, low)}, kept},
		{"one lockfile lists another file", map[string]string{"a/poetry.lock": poetry(other, low, high), "b/poetry.lock": poetry(other, high)}, []sbom.Checksum{{Algorithm: "SHA256", Value: high}}},
		{"one lockfile lists another file, swapped folders", map[string]string{"a/poetry.lock": poetry(other, high), "b/poetry.lock": poetry(other, low, high)}, []sbom.Checksum{{Algorithm: "SHA256", Value: high}}},
		{"no file in all three lockfiles", map[string]string{"a/Pipfile.lock": pipfile(low, high), "b/Pipfile.lock": pipfile(high, other), "c/Pipfile.lock": pipfile(low, other)}, nil},
		{"different hashes", map[string]string{"a/Pipfile.lock": pipfile(low), "b/Pipfile.lock": pipfile(other)}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, got := mergedComponent(t, "idna", tc.files); !reflect.DeepEqual(got.Checksums, tc.want) {
				t.Fatalf("checksums = %+v, want %+v", got.Checksums, tc.want)
			}
		})
	}
}

// A lockfile at the root and one in packages/ both list the member packages/lib. It has one manifest, so it
// lists that file once, in the form a member of a single lockfile has.
func TestRegistryListsAPnpmMemberOfTwoLockfilesOnce(t *testing.T) {
	lock := func(member string) string {
		return "lockfileVersion: '9.0'\n\nimporters:\n  .: {}\n  " + member + ": {}\n"
	}
	root, got := mergedComponent(t, "lib", map[string]string{
		"pnpm-lock.yaml": lock("packages/lib"), "packages/pnpm-lock.yaml": lock("lib"),
		"packages/lib/package.json": `{"name":"lib","version":"1.0.0"}`,
	})
	if want := []string{"packages/lib/package.json"}; !reflect.DeepEqual(got.Locations, want) {
		t.Fatalf("locations = %v, want %v", got.Locations, want)
	}
	if want := filepath.Join(root, "packages", "lib", "package.json"); got.Location != want {
		t.Fatalf("location = %q, want %q", got.Location, want)
	}
}

// Copying the path list for every lockfile allocates memory with the square of their number. The limit is on
// allocated bytes, which do not depend on how busy the machine is. One list of 4,000 paths takes 64 KB, and a
// copy for every lockfile takes 128 MB.
func TestLockPinsAllocateInProportionToTheLockfiles(t *testing.T) {
	const locks = 4000
	paths := make([]string, locks)
	for i := range paths {
		paths[i] = fmt.Sprintf("svc-%04d/Gemfile.lock", locks-i)
	}
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	c := sbom.Component{Location: paths[0]}
	pins := lockPins{checksums: LockChecksums{}}
	for _, path := range paths {
		pins.add(sbom.Component{Location: path})
	}
	pins.apply(&c)
	runtime.ReadMemStats(&after)
	if len(c.Locations) != locks || c.Locations[0] != "svc-0001/Gemfile.lock" {
		t.Fatalf("locations = %d starting at %q, want %d sorted", len(c.Locations), c.Locations[0], locks)
	}
	if got := after.TotalAlloc - before.TotalAlloc; got > 4<<20 {
		t.Fatalf("merging %d lockfiles allocated %d bytes, want at most 4 MiB", locks, got)
	}
}
