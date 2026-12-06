package jsresolve

import (
	"fmt"
	"strings"
	"testing"
)

// bunLockNestedMemberReal is what Bun 1.2.5 (lockfileVersion 1) wrote for bunNestedMemberManifests. Bun 1.4.5
// writes the same packages with lockfileVersion 2, and the same bytes for `--linker hoisted` and `--linker isolated`.
// The member @repo/plugin lives inside the directory of the member @repo/app. Both the root and @repo/plugin pin
// ms 2.0.0, so it is hoisted; @repo/app pins 2.1.1, which Bun nests under "@repo/app/".
const bunLockNestedMemberReal = `{
  "lockfileVersion": 1,
  "workspaces": {
    "": {
      "name": "root",
      "dependencies": {
        "ms": "2.0.0",
      },
    },
    "packages/app": {
      "name": "@repo/app",
      "dependencies": {
        "ms": "2.1.1",
      },
    },
    "packages/app/plugin": {
      "name": "@repo/plugin",
      "dependencies": {
        "ms": "2.0.0",
      },
    },
  },
  "packages": {
    "@repo/app": ["@repo/app@workspace:packages/app"],

    "@repo/plugin": ["@repo/plugin@workspace:packages/app/plugin"],

    "ms": ["ms@2.0.0", "", {}, "sha512-Tpp60P6IUJDTuOq/5Z8cdskzJujfwqfOTkrwIwj7IRISpnkJnT6SyJ4PCPnGMoFjC9ddhal5KVIYtAt97ix05A=="],

    "@repo/app/ms": ["ms@2.1.1", "", {}, "sha512-tgp+dl5cGk28utYktBsrFqA7HKgrhgPsg6Z/EfhWI4gl1Hwq8B/GmY/0oXZ6nF8hDVesS/FpnYaD/kOWhYQvyg=="],
  }
}
`

func bunNestedMemberManifests(t *testing.T, root string) {
	t.Helper()
	writeJSON(t, r2bJoin(root, "package.json"), map[string]any{
		"name": "root", "private": true, "workspaces": []string{"packages/app", "packages/app/plugin"},
		"dependencies": map[string]string{"ms": "2.0.0"},
	})
	writeJSON(t, r2bJoin(root, "packages", "app", "package.json"), map[string]any{
		"name": "@repo/app", "dependencies": map[string]string{"ms": "2.1.1"},
	})
	writeJSON(t, r2bJoin(root, "packages", "app", "plugin", "package.json"), map[string]any{
		"name": "@repo/plugin", "dependencies": map[string]string{"ms": "2.0.0"},
	})
}

// bun.lock resolves @repo/plugin's ms to the hoisted 2.0.0. What Node loads depends on the linker, which bun.lock
// does not record. With the hoisted linker (the only one in Bun 1.2.5) ms 2.1.1 sits in packages/app/node_modules,
// and Node finds it there before the root's node_modules: require("ms") from packages/app/plugin returned 2.1.1.
// With the isolated linker it returned 2.0.0. Neither version may be claimed for the plugin, while the root and
// @repo/app, whose answer does not depend on the linker, keep theirs.
func TestBunLockMemberInsideAnotherMembersDirectorySelectsNothingTheOuterCopyShadows(t *testing.T) {
	t.Parallel()

	root := t.TempDir()
	bunNestedMemberManifests(t, root)
	writeFile(t, r2bJoin(root, "bun.lock"), bunLockNestedMemberReal)
	doc := docWith("pkg:npm/ms@2.0.0", "pkg:npm/ms@2.1.1")

	got, _ := resolveImport(t, root, "src/index.ts", "ms", doc)
	wantVersion(t, got, "2.0.0")
	got, _ = resolveImport(t, root, "packages/app/src/index.ts", "ms", doc)
	wantVersion(t, got, "2.1.1")
	got, _ = resolveImport(t, root, "packages/app/plugin/src/index.ts", "ms", doc)
	wantAmbiguous(t, got)
}

// A member's own nested copy is in its own node_modules, which Node searches first under either linker, so an outer
// member's copy does not shadow it.
func TestBunLockNestedMemberKeepsItsOwnNestedCopy(t *testing.T) {
	t.Parallel()

	resolutions := &importerResolutions{
		byImporter: map[string]map[string]string{}, declaredWithoutVersion: map[string]map[string]struct{}{},
	}
	lock := `{"lockfileVersion": 2, "workspaces": {
    "": {"name": "root", "dependencies": {"ms": "2.0.0"}},
    "packages/app": {"name": "@repo/app", "dependencies": {"ms": "2.1.1"}},
    "packages/app/plugin": {"name": "@repo/plugin", "dependencies": {"ms": "2.1.3"}},
  },
  "packages": {
    "@repo/app": ["@repo/app@workspace:packages/app"],
    "@repo/plugin": ["@repo/plugin@workspace:packages/app/plugin"],
    "ms": ["ms@2.0.0", "", {}, "sha512-a"],
    "@repo/app/ms": ["ms@2.1.1", "", {}, "sha512-b"],
    "@repo/plugin/ms": ["ms@2.1.3", "", {}, "sha512-c"],
  }}`
	if !parseBunImporters([]byte(lock), resolutions) {
		t.Fatalf("a valid lockfile was refused")
	}
	if got := resolutions.byImporter["packages/app/plugin"]["ms"]; got != "2.1.3" {
		t.Fatalf("plugin ms = %q, want its own nested 2.1.3", got)
	}
}

// An outer member this reader cannot follow may hold a copy under a prefix it does not know, so a nested member's
// dependency resolved to the hoisted copy selects nothing.
func TestBunLockMemberInsideAnUnfollowedMemberSelectsNothingFromTheHoistedCopy(t *testing.T) {
	t.Parallel()

	resolutions := &importerResolutions{
		byImporter: map[string]map[string]string{}, declaredWithoutVersion: map[string]map[string]struct{}{},
	}
	// The root's registry dependency "app" takes the key of the member named app, so the member is not followed.
	lock := `{"lockfileVersion": 2, "workspaces": {
    "": {"name": "root", "dependencies": {"ms": "2.0.0", "app": "1.0.0"}},
    "packages/app": {"name": "app", "dependencies": {"ms": "2.1.1"}},
    "packages/app/plugin": {"name": "@repo/plugin", "dependencies": {"ms": "2.0.0"}},
  },
  "packages": {
    "app": ["app@1.0.0", "", {}, "sha512-a"],
    "@repo/plugin": ["@repo/plugin@workspace:packages/app/plugin"],
    "ms": ["ms@2.0.0", "", {}, "sha512-b"],
  }}`
	if !parseBunImporters([]byte(lock), resolutions) {
		t.Fatalf("a valid lockfile was refused")
	}
	if got, ok := resolutions.byImporter["packages/app/plugin"]["ms"]; ok {
		t.Fatalf("plugin ms = %q, want no version", got)
	}
	if _, ok := resolutions.declaredWithoutVersion["packages/app/plugin"]["ms"]; !ok {
		t.Fatalf("plugin ms is not recorded as declared without a version, so a lookup would fall through to the root")
	}
	if got := resolutions.byImporter["."]["ms"]; got != "2.0.0" {
		t.Fatalf("root ms = %q, want 2.0.0", got)
	}
}

// The search for outer members is bounded. Past the bound a member's dependency resolved to the hoisted copy
// selects nothing, and one resolved to its own nested copy keeps it.
func TestBunLockMemberDeeperThanTheOuterSearchSelectsOnlyItsOwnCopy(t *testing.T) {
	t.Parallel()

	resolutions := &importerResolutions{
		byImporter: map[string]map[string]string{}, declaredWithoutVersion: map[string]map[string]struct{}{},
	}
	dir := strings.TrimSuffix(strings.Repeat("d/", bunMaxOuterDepth+2), "/")
	lock := fmt.Sprintf(`{"lockfileVersion": 2, "workspaces": {
    "": {"name": "root", "dependencies": {"ms": "2.0.0"}},
    %q: {"name": "deep", "dependencies": {"ms": "2.0.0", "debug": "4.3.4"}},
  },
  "packages": {
    "deep": ["deep@workspace:%s"],
    "ms": ["ms@2.0.0", "", {}, "sha512-a"],
    "deep/debug": ["debug@4.3.4", "", {}, "sha512-b"],
  }}`, dir, dir)
	if !parseBunImporters([]byte(lock), resolutions) {
		t.Fatalf("a valid lockfile was refused")
	}
	if got, ok := resolutions.byImporter[dir]["ms"]; ok {
		t.Fatalf("deep member ms = %q, want no version", got)
	}
	if got := resolutions.byImporter[dir]["debug"]; got != "4.3.4" {
		t.Fatalf("deep member debug = %q, want its own nested 4.3.4", got)
	}
}
