package jsresolve

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/domain/jsresolution"
	"github.com/KKloudTarus/synapse-ce/internal/domain/sbom"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/tools/ownsbom"
)

// The project the real lockfiles were written for: a root and two workspaces. The root and @repo/lib pin ms
// 2.0.0, so it is hoisted; @repo/app pins ms 2.1.3 and @types/ms 2.1.0, which Bun nests under "@repo/app/".
// debug 4.3.4 brings its own ms 2.1.2 under "debug/ms".
func bunMonorepoManifests(t *testing.T, root string) {
	t.Helper()
	writeJSON(t, r2bJoin(root, "package.json"), map[string]any{
		"name": "mono", "private": true, "workspaces": []string{"packages/*"},
		"dependencies":    map[string]string{"ms": "2.0.0", "debug": "4.3.4"},
		"devDependencies": map[string]string{"@types/ms": "0.7.34"},
	})
	writeJSON(t, r2bJoin(root, "packages", "app", "package.json"), map[string]any{
		"name": "@repo/app", "version": "1.0.0",
		"dependencies":    map[string]string{"ms": "2.1.3"},
		"devDependencies": map[string]string{"@types/ms": "2.1.0"},
	})
	writeJSON(t, r2bJoin(root, "packages", "lib", "package.json"), map[string]any{
		"name": "@repo/lib", "version": "1.0.0",
		"dependencies": map[string]string{"ms": "2.0.0", "@repo/app": "workspace:*", "msalias": "npm:ms@2.1.3"},
	})
}

// bunNoAliasManifests is bunMonorepoManifests without @repo/lib's msalias.
func bunNoAliasManifests(t *testing.T, root string) {
	t.Helper()
	bunMonorepoManifests(t, root)
	writeJSON(t, r2bJoin(root, "packages", "lib", "package.json"), map[string]any{
		"name": "@repo/lib", "version": "1.0.0",
		"dependencies": map[string]string{"ms": "2.0.0", "@repo/app": "workspace:*"},
	})
}

func bunV3Manifests(t *testing.T, root string) {
	t.Helper()
	writeJSON(t, r2bJoin(root, "package.json"), map[string]any{
		"name": "mono", "private": true, "workspaces": []string{"packages/*"},
		"dependencies": map[string]string{"ms": "2.0.0", "debug": "4.3.4"},
		"overrides":    map[string]any{"debug": map[string]string{"ms": "2.1.3"}},
	})
	writeJSON(t, r2bJoin(root, "packages", "app", "package.json"), map[string]any{
		"name": "@repo/app", "version": "1.0.0", "dependencies": map[string]string{"ms": "2.1.3"},
	})
}

func bunUnresolvedManifests(t *testing.T, root string) {
	t.Helper()
	writeJSON(t, r2bJoin(root, "package.json"), map[string]any{
		"name": "mono", "private": true, "workspaces": []string{"packages/*"},
		"dependencies":    map[string]string{"ms": "2.0.0", "debug": "4.3.4"},
		"devDependencies": map[string]string{"@types/ms": "0.7.34"},
	})
	writeJSON(t, r2bJoin(root, "packages", "app", "package.json"), map[string]any{
		"name": "@repo/app", "version": "1.0.0",
		"dependencies":         map[string]string{"ms": "2.1.3"},
		"optionalDependencies": map[string]string{"debug": "^99.0.0"},
	})
}

// bunMsAndTypes is every version of ms and @types/ms in the real lockfiles.
func bunMsAndTypes() *sbom.SBOM {
	return docWith(
		"pkg:npm/ms@2.0.0", "pkg:npm/ms@2.1.2", "pkg:npm/ms@2.1.3",
		"pkg:npm/%40types/ms@0.7.34", "pkg:npm/%40types/ms@2.1.0",
		"pkg:npm/debug@4.3.4",
	)
}

func resolveImport(t *testing.T, root, importer, specifier string, doc *sbom.SBOM) (jsresolution.ImportResolution, []jsresolution.CoverageIssue) {
	t.Helper()
	result, err := NewResolver().Resolve(context.Background(), root, graphFrom(importer, specifier), doc)
	if err != nil {
		t.Fatalf("resolve %s from %s: %v", specifier, importer, err)
	}
	return resolutionsBySpecifier(result.Imports)[specifier], result.Coverage
}

func wantVersion(t *testing.T, got jsresolution.ImportResolution, version string) {
	t.Helper()
	if got.Status != jsresolution.StatusComponent || got.Package.Version != version {
		t.Fatalf("%s: status %q version %q (candidates %+v), want one component at %s", got.Specifier, got.Status, got.Package.Version, got.Candidates, version)
	}
}

func wantAmbiguous(t *testing.T, got jsresolution.ImportResolution) {
	t.Helper()
	if got.Status != jsresolution.StatusAmbiguous {
		t.Fatalf("%s: status %q version %q, want ambiguous: the lockfile does not select a version", got.Specifier, got.Status, got.Package.Version)
	}
}

// The point of reading bun.lock: three versions of ms and two of @types/ms are installed, so the SBOM alone is
// ambiguous, and the lockfile says which one each importer gets. The files are the ones Bun wrote.
func TestBunLockSelectsTheVersionEachImporterResolves(t *testing.T) {
	t.Parallel()

	type lookup struct{ importer, specifier, want string }
	// The root and @repo/app, in the project with and without the alias in @repo/lib.
	common := []lookup{
		// The root pins ms 2.0.0 and @types/ms 0.7.34, both hoisted.
		{"src/index.ts", "ms", "2.0.0"},
		{"src/index.ts", "@types/ms", "0.7.34"},
		// @repo/app pins its own, which Bun installs under "@repo/app/".
		{"packages/app/src/index.ts", "ms", "2.1.3"},
		{"packages/app/src/index.ts", "@types/ms", "2.1.0"},
	}
	for _, test := range []struct {
		name      string
		manifests func(*testing.T, string)
		lock      string
		lookups   []lookup
	}{
		{"lockfileVersion 1 written by Bun 1.2.5", bunMonorepoManifests, bunLockV1Real, common},
		{"lockfileVersion 2 written by Bun 1.4.5", bunMonorepoManifests, bunLockV2Real, common},
		// @repo/lib pins the root's ms, so it uses the hoisted copy.
		{"lockfileVersion 2 without an alias", bunNoAliasManifests, bunLockNoAliasReal, append([]lookup{{"packages/lib/src/index.ts", "ms", "2.0.0"}}, common...)},
	} {
		test := test
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			root := t.TempDir()
			test.manifests(t, root)
			writeFile(t, r2bJoin(root, "bun.lock"), test.lock)
			doc := bunMsAndTypes()
			for _, l := range test.lookups {
				got, _ := resolveImport(t, root, l.importer, l.specifier, doc)
				if got.Status != jsresolution.StatusComponent || got.Package.Version != l.want {
					t.Errorf("%s from %s: status %q version %q (candidates %+v), want %s", l.specifier, l.importer, got.Status, got.Package.Version, got.Candidates, l.want)
				}
			}
		})
	}
}

// A scan builds the SBOM from the same bun.lock with the owned Bun parser, so the components the reader selects
// among are the ones that parser emits, not a list written for the test. Every selection above must hold for
// them, and every version it selects must be one of them.
func TestBunLockSelectionHoldsAgainstTheComponentsTheOwnedParserEmits(t *testing.T) {
	t.Parallel()

	for _, test := range []struct {
		name      string
		manifests func(*testing.T, string)
		lock      string
		want      map[string]string // "importer|specifier" -> version
	}{
		{"lockfileVersion 2", bunMonorepoManifests, bunLockV2Real, map[string]string{
			"src/index.ts|ms": "2.0.0", "src/index.ts|@types/ms": "0.7.34",
			"packages/app/src/index.ts|ms": "2.1.3", "packages/app/src/index.ts|@types/ms": "2.1.0",
		}},
		{"lockfileVersion 2 without an alias", bunNoAliasManifests, bunLockNoAliasReal, map[string]string{
			"src/index.ts|ms": "2.0.0", "packages/lib/src/index.ts|ms": "2.0.0", "packages/app/src/index.ts|ms": "2.1.3",
		}},
	} {
		test := test
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			root := t.TempDir()
			test.manifests(t, root)
			writeFile(t, r2bJoin(root, "bun.lock"), test.lock)
			components, _, err := ownsbom.Bun{}.Parse(context.Background(), ownsbom.ParseInput{Dir: root, Root: root, Path: r2bJoin(root, "bun.lock"), Content: []byte(test.lock)})
			if err != nil {
				t.Fatalf("owned Bun parser: %v", err)
			}
			doc := &sbom.SBOM{Components: components}
			for key, version := range test.want {
				importer, specifier, _ := strings.Cut(key, "|")
				got, _ := resolveImport(t, root, importer, specifier, doc)
				if got.Status != jsresolution.StatusComponent || got.Package.Version != version {
					t.Errorf("%s: status %q version %q (candidates %+v), want %s", key, got.Status, got.Package.Version, got.Candidates, version)
				}
			}
		})
	}
}

// @repo/lib declares msalias, an alias of ms@2.1.3, and ms 2.0.0. The resolver looks an import up by the package
// it names, so an import of msalias asks for ms, and so does an import of ms: it cannot tell the two copies
// apart. Neither is given a version, instead of one of them getting the other's.
func TestBunLockImporterThatAliasesAPackageSelectsNoVersionForIt(t *testing.T) {
	t.Parallel()

	root := t.TempDir()
	bunMonorepoManifests(t, root)
	writeFile(t, r2bJoin(root, "bun.lock"), bunLockV2Real)
	doc := bunMsAndTypes()

	for _, specifier := range []string{"msalias", "ms"} {
		got, _ := resolveImport(t, root, "packages/lib/src/index.ts", specifier, doc)
		wantAmbiguous(t, got)
	}
	// The rest of the repository is unaffected.
	got, _ := resolveImport(t, root, "packages/app/src/index.ts", "ms", doc)
	wantVersion(t, got, "2.1.3")
}

func TestBunLockVersion3IsRead(t *testing.T) {
	t.Parallel()

	root := t.TempDir()
	bunV3Manifests(t, root)
	writeFile(t, r2bJoin(root, "bun.lock"), bunLockV3Real)
	doc := docWith("pkg:npm/ms@2.0.0", "pkg:npm/ms@2.1.3", "pkg:npm/debug@4.3.4")

	got, _ := resolveImport(t, root, "src/index.ts", "ms", doc)
	wantVersion(t, got, "2.0.0")
	got, _ = resolveImport(t, root, "packages/app/src/index.ts", "ms", doc)
	wantVersion(t, got, "2.1.3")
}

// Bun wrote "unresolved" for debug under @repo/app, although the root resolves debug to 4.3.4. A lookup that
// walked outward from the workspace would hand the workspace the root's copy.
func TestBunLockUnresolvedOptionalIsNotBoundToTheRootsCopy(t *testing.T) {
	t.Parallel()

	root := t.TempDir()
	bunUnresolvedManifests(t, root)
	writeFile(t, r2bJoin(root, "bun.lock"), bunLockUnresolvedReal)
	doc := docWith("pkg:npm/debug@4.3.4", "pkg:npm/debug@4.4.3", "pkg:npm/ms@2.0.0", "pkg:npm/ms@2.1.3", "pkg:npm/ms@2.1.2")

	got, _ := resolveImport(t, root, "src/index.ts", "debug", doc)
	wantVersion(t, got, "4.3.4")
	got, _ = resolveImport(t, root, "packages/app/src/index.ts", "debug", doc)
	wantAmbiguous(t, got)
	// Its resolved dependency is still read.
	got, _ = resolveImport(t, root, "packages/app/src/index.ts", "ms", doc)
	wantVersion(t, got, "2.1.3")
}

// A dependency an importer declares but the lockfile resolves to something that is not a registry version of
// that name gives no version, and must not fall back to the one the root resolves.
//
// These lockfiles are written by hand from the shapes Bun's writer documents (src/install/lockfile/bun.lock.rs:
// "name@file:path", "name@workspace:path", "name@github:user/repo"), because they are rare to produce.
func TestBunLockDeclaredDependencyWithoutRegistryVersionIsNotTheRootsCopy(t *testing.T) {
	t.Parallel()

	for name, row := range map[string]string{
		"a folder":    `["ms@file:../ms", {}]`,
		"a symlink":   `["ms@link:../ms", {}]`,
		"a github":    `["ms@github:owner/ms", {}, "abc123"]`,
		"a git url":   `["ms@git+https://example.com/ms.git", {}, "abc123"]`,
		"a tarball":   `["ms@https://example.com/ms.tgz", {}]`,
		"another npm": `["other@2.1.3", "", {}, "sha512-x"]`,
	} {
		row := row
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			root := t.TempDir()
			writeJSON(t, r2bJoin(root, "package.json"), map[string]any{"name": "mono", "private": true, "workspaces": []string{"packages/*"}, "dependencies": map[string]string{"ms": "2.0.0"}})
			writeJSON(t, r2bJoin(root, "packages", "x", "package.json"), map[string]any{"name": "x", "version": "1.0.0", "dependencies": map[string]string{"ms": "x"}})
			writeFile(t, r2bJoin(root, "bun.lock"), fmt.Sprintf(`{
  "lockfileVersion": 2,
  "workspaces": {
    "": { "name": "mono", "dependencies": { "ms": "2.0.0" } },
    "packages/x": { "name": "x", "version": "1.0.0", "dependencies": { "ms": "x" } },
  },
  "packages": {
    "x": ["x@workspace:packages/x"],
    "ms": ["ms@2.0.0", "", {}, "sha512-a"],
    "x/ms": %s,
  }
}
`, row))
			doc := docWith("pkg:npm/ms@2.0.0", "pkg:npm/ms@2.1.3")

			got, _ := resolveImport(t, root, "src/index.ts", "ms", doc)
			wantVersion(t, got, "2.0.0")
			got, _ = resolveImport(t, root, "packages/x/src/index.ts", "ms", doc)
			wantAmbiguous(t, got)
		})
	}
}

// The key is the name the importer uses, and the first element is the package's own name. When they differ the
// dependency is an npm alias, and its version is not a version of the name the importer looks up.
func TestBunLockAliasKeyIsNotAVersionOfTheKeyName(t *testing.T) {
	t.Parallel()

	for key, want := range map[string]string{"msalias": "", "ms": "2.1.3"} {
		resolutions := &importerResolutions{
			byImporter: map[string]map[string]string{}, declaredWithoutVersion: map[string]map[string]struct{}{},
		}
		lock := fmt.Sprintf(`{"lockfileVersion": 2, "workspaces": {"": {"name": "m", "dependencies": {%q: "npm:ms@2.1.3"}}},
  "packages": {%q: ["ms@2.1.3", "", {}, "sha512-x"]}}`, key, key)
		if !parseBunImporters([]byte(lock), resolutions) {
			t.Fatalf("a valid lockfile was refused")
		}
		got := resolutions.byImporter["."][key]
		if got != want {
			t.Errorf("key %q: version %q, want %q", key, got, want)
		}
	}
}

func TestBunRegistrySpec(t *testing.T) {
	t.Parallel()

	for _, test := range []struct {
		spec, name, version string
		ok                  bool
	}{
		{"ms@2.1.3", "ms", "2.1.3", true},
		{"@types/ms@2.1.0", "@types/ms", "2.1.0", true},
		{"ms@2.1.3-beta.1", "ms", "2.1.3-beta.1", true},
		{"ms@1.0.0+build.5", "ms", "1.0.0+build.5", true},
		{"@repo/app@workspace:packages/app", "", "", false},
		{"ms@file:../ms", "", "", false},
		{"ms@link:../ms", "", "", false},
		{"ms@github:owner/ms", "", "", false},
		{"ms@git+ssh://git@github.com/owner/ms.git", "", "", false},
		{"ms@https://example.com/ms.tgz", "", "", false},
		{"mono@root:", "", "", false},
		{"ms@latest", "", "", false},
		// A version never carries a colon or a slash, so one that does is some other kind of source.
		{"ms@2.0.0:extra", "", "", false},
		{"ms@2.0.0/extra", "", "", false},
		{"ms@", "", "", false},
		{"ms", "", "", false},
		{"@", "", "", false},
		{"", "", "", false},
	} {
		name, version, ok := bunRegistrySpec(test.spec)
		if name != test.name || version != test.version || ok != test.ok {
			t.Errorf("bunRegistrySpec(%q) = %q, %q, %t; want %q, %q, %t", test.spec, name, version, ok, test.name, test.version, test.ok)
		}
	}
}

// A lockfile this reader cannot interpret selects nothing and says so, rather than selecting from a layout
// nobody checked.
func TestBunLockThatCannotBeInterpretedSelectsNothingAndReportsIt(t *testing.T) {
	t.Parallel()

	valid := func(version string) string {
		return fmt.Sprintf(`{"lockfileVersion": %s, "workspaces": {"": {"name": "m", "dependencies": {"ms": "2.0.0"}}},
  "packages": {"ms": ["ms@2.0.0", "", {}, "sha512-x"]}}`, version)
	}
	for name, lock := range map[string]string{
		"lockfileVersion 0, which no release wrote": valid("0"),
		"a lockfileVersion from the future":         valid("4"),
		"no lockfileVersion":                        `{"workspaces": {"": {"name": "m", "dependencies": {"ms": "2.0.0"}}}, "packages": {"ms": ["ms@2.0.0"]}}`,
		"not JSON":                                  `lockfileVersion: 2`,
		"no root workspace":                         `{"lockfileVersion": 2, "workspaces": {"packages/x": {"name": "x"}}, "packages": {}}`,
		"a member without a name":                   `{"lockfileVersion": 2, "workspaces": {"": {"name": "m"}, "packages/x": {"version": "1.0.0"}}, "packages": {}}`,
		"a duplicate package key":                   `{"lockfileVersion": 2, "workspaces": {"": {"name": "m", "dependencies": {"ms": "2.0.0"}}}, "packages": {"ms": ["ms@2.0.0"], "ms": ["ms@2.1.3"]}}`,
		"a packages row that is not an array":       `{"lockfileVersion": 2, "workspaces": {"": {"name": "m", "dependencies": {"ms": "2.0.0"}}}, "packages": {"ms": "ms@2.0.0"}}`,
		"a dependency range that is not a string":   `{"lockfileVersion": 2, "workspaces": {"": {"name": "m", "dependencies": {"ms": 2}}}, "packages": {}}`,
		"two keys for one directory":                `{"lockfileVersion": 2, "workspaces": {"": {"name": "m"}, "packages/x": {"name": "x"}, "./packages/x/": {"name": "y"}}, "packages": {}}`,
	} {
		lock := lock
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			root := t.TempDir()
			writeJSON(t, r2bJoin(root, "package.json"), map[string]any{"name": "m", "version": "1.0.0", "dependencies": map[string]string{"ms": "2.0.0"}})
			writeFile(t, r2bJoin(root, "bun.lock"), lock)
			got, coverage := resolveImport(t, root, "src/index.ts", "ms", docWith("pkg:npm/ms@2.0.0", "pkg:npm/ms@2.1.3"))
			wantAmbiguous(t, got)
			var found bool
			for _, issue := range coverage {
				if issue.Kind == jsresolution.CoverageUnsupportedPackageManager && issue.Path == bunLockfileName && strings.Contains(issue.Detail, "bun.lock") {
					found = true
				}
			}
			if !found {
				t.Fatalf("an unreadable bun.lock left no coverage issue that names it: %+v", coverage)
			}
		})
	}
}

// Comments, trailing commas and a byte order mark are all something Bun, or an editor, can leave in the file.
func TestBunLockToleratesCommentsTrailingCommasAndABOM(t *testing.T) {
	t.Parallel()

	root := t.TempDir()
	writeJSON(t, r2bJoin(root, "package.json"), map[string]any{"name": "m", "version": "1.0.0", "dependencies": map[string]string{"ms": "2.0.0"}})
	writeFile(t, r2bJoin(root, "bun.lock"), string([]byte{0xef, 0xbb, 0xbf})+"// written by bun\n"+`{
  "lockfileVersion": 2, // inline
  "workspaces": { "": { "name": "m", "dependencies": { "ms": "2.0.0", }, }, },
  "packages": { "ms": ["ms@2.0.0", "", {}, "sha512-//not-a-comment",], },
}
`)
	got, _ := resolveImport(t, root, "src/index.ts", "ms", docWith("pkg:npm/ms@2.0.0", "pkg:npm/ms@2.1.3"))
	wantVersion(t, got, "2.0.0")
}

// Two workspaces with one name, and a workspace whose name a root dependency has taken, are not followed: Bun
// writes their dependencies under a prefix this reader does not interpret.
func TestBunLockWorkspacesItCannotFollowSelectNothing(t *testing.T) {
	t.Parallel()

	for name, lock := range map[string]string{
		"two members with one name": `{
  "lockfileVersion": 2,
  "workspaces": {
    "": { "name": "mono", "dependencies": { "ms": "2.0.0" } },
    "packages/a": { "name": "x", "dependencies": { "ms": "2.1.3" } },
    "packages/b": { "name": "x", "dependencies": { "ms": "2.1.3" } },
  },
  "packages": { "ms": ["ms@2.0.0", "", {}, "sha512-a"], "x/ms": ["ms@2.1.3", "", {}, "sha512-b"] }
}`,
		"a root dependency with the member's name": `{
  "lockfileVersion": 2,
  "workspaces": {
    "": { "name": "mono", "dependencies": { "ms": "2.0.0", "x": "1.0.0" } },
    "packages/a": { "name": "x", "dependencies": { "ms": "2.1.3" } },
  },
  "packages": { "ms": ["ms@2.0.0", "", {}, "sha512-a"], "x": ["x@1.0.0", "", {}, "sha512-c"], "x/ms": ["ms@2.1.3", "", {}, "sha512-b"] }
}`,
	} {
		lock := lock
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			root := t.TempDir()
			writeJSON(t, r2bJoin(root, "package.json"), map[string]any{"name": "mono", "private": true, "workspaces": []string{"packages/*"}})
			writeJSON(t, r2bJoin(root, "packages", "a", "package.json"), map[string]any{"name": "x", "version": "1.0.0", "dependencies": map[string]string{"ms": "2.1.3"}})
			writeFile(t, r2bJoin(root, "bun.lock"), lock)
			doc := docWith("pkg:npm/ms@2.0.0", "pkg:npm/ms@2.1.3")

			got, _ := resolveImport(t, root, "packages/a/src/index.ts", "ms", doc)
			wantAmbiguous(t, got)
		})
	}
}
