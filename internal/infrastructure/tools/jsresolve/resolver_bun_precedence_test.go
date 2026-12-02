package jsresolve

import (
	"os"
	"strings"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/domain/jsresolution"
)

// bunProjectWith writes the real monorepo with the root's packageManager set to manager ("" leaves it out), the
// real bun.lock for it, and the lockfiles named in others. The bun.lock says @repo/app gets ms 2.1.3. The npm
// lockfile written here says it gets 2.0.0, so the version that is selected shows which lockfile was read.
func bunProjectWith(t *testing.T, manager string, others ...string) string {
	t.Helper()
	root := t.TempDir()
	bunMonorepoManifests(t, root)
	if manager != "" {
		writeJSON(t, r2bJoin(root, "package.json"), map[string]any{
			"name": "mono", "private": true, "workspaces": []string{"packages/*"}, "packageManager": manager,
			"dependencies":    map[string]string{"ms": "2.0.0", "debug": "4.3.4"},
			"devDependencies": map[string]string{"@types/ms": "0.7.34"},
		})
	}
	writeFile(t, r2bJoin(root, "bun.lock"), bunLockV2Real)
	for _, other := range others {
		switch other {
		case npmLockfileName:
			writeJSON(t, r2bJoin(root, other), map[string]any{
				"name": "mono", "lockfileVersion": 3,
				"packages": map[string]any{
					"":                map[string]any{"dependencies": map[string]string{"ms": "2.0.0"}},
					"packages/app":    map[string]any{"name": "@repo/app", "version": "1.0.0", "dependencies": map[string]string{"ms": "2.1.3"}},
					"node_modules/ms": map[string]any{"version": "2.0.0"},
				},
			})
		case yarnLockfileName:
			writeFile(t, r2bJoin(root, other), "# yarn lockfile v1\n")
		default:
			writeFile(t, r2bJoin(root, other), "")
		}
	}
	return root
}

func TestBunLockWithNoCompetingLockfileIsUsedWhateverTheRootSays(t *testing.T) {
	t.Parallel()

	for name, manager := range map[string]string{"no packageManager": "", "packageManager bun": "bun@1.4.5"} {
		manager := manager
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			root := bunProjectWith(t, manager)
			got, coverage := resolveImport(t, root, "packages/app/src/index.ts", "ms", bunMsAndTypes())
			wantVersion(t, got, "2.1.3")
			if hasCoverageKind(coverage, jsresolution.CoverageUnsupportedPackageManager) {
				t.Fatalf("a bun.lock with nothing competing reported an unsupported package manager: %+v", coverage)
			}
		})
	}
}

// When the root selects Bun, the other lockfiles are leftovers, the way a root that selects Yarn makes the npm
// and pnpm ones.
func TestBunSelectedByTheRootMakesTheOtherLockfilesLeftovers(t *testing.T) {
	t.Parallel()

	root := bunProjectWith(t, "bun@1.4.5", npmLockfileName, pnpmLockfileName, yarnLockfileName)
	got, coverage := resolveImport(t, root, "packages/app/src/index.ts", "ms", bunMsAndTypes())
	wantVersion(t, got, "2.1.3")
	if hasCoverageKind(coverage, jsresolution.CoverageUnsupportedPackageManager) {
		t.Fatalf("leftover lockfiles beside a Bun root were reported: %+v", coverage)
	}
}

// Without a root that says which manager installed the dependencies, a bun.lock beside another lockfile is not
// evidence for the install. It says so, and the other lockfile is read as before.
func TestBunLockBesideAnotherLockfileIsNotEvidenceWithoutThePackageManager(t *testing.T) {
	t.Parallel()

	for _, other := range []string{npmLockfileName, npmShrinkwrapName, pnpmLockfileName, yarnLockfileName} {
		other := other
		t.Run(other, func(t *testing.T) {
			t.Parallel()
			root := bunProjectWith(t, "", other)
			got, coverage := resolveImport(t, root, "packages/app/src/index.ts", "ms", bunMsAndTypes())
			if got.Status == jsresolution.StatusComponent && got.Package.Version == "2.1.3" {
				t.Fatalf("bun.lock selected a version beside %s although the root does not select Bun: %+v", other, got)
			}
			var found bool
			for _, issue := range coverage {
				if issue.Kind == jsresolution.CoverageUnsupportedPackageManager && issue.Path == bunLockfileName && strings.Contains(issue.Detail, other) {
					found = true
				}
			}
			if !found {
				t.Fatalf("no coverage issue names bun.lock and %s: %+v", other, coverage)
			}
		})
	}
}

// The npm lockfile is still what selects the version there, so the new reader does not change what a repository
// with both gets today.
func TestBunLockBesideNPMLockfileLeavesTheNPMSelectionAlone(t *testing.T) {
	t.Parallel()

	root := bunProjectWith(t, "", npmLockfileName)
	got, _ := resolveImport(t, root, "packages/app/src/index.ts", "ms", bunMsAndTypes())
	wantVersion(t, got, "2.0.0")
}

// A root that selects another manager makes a bun.lock a leftover, silently: nothing is unreadable.
func TestBunLockIsIgnoredWhenTheRootSelectsAnotherManager(t *testing.T) {
	t.Parallel()

	for _, manager := range []string{"npm@10.9.0", "pnpm@9.0.0", "yarn@4.5.0"} {
		manager := manager
		t.Run(manager, func(t *testing.T) {
			t.Parallel()
			root := bunProjectWith(t, manager)
			got, coverage := resolveImport(t, root, "packages/app/src/index.ts", "ms", bunMsAndTypes())
			wantAmbiguous(t, got)
			for _, issue := range coverage {
				if issue.Kind == jsresolution.CoverageUnsupportedPackageManager {
					t.Fatalf("a leftover bun.lock was reported as unsupported: %+v", issue)
				}
			}
		})
	}
}

// The package.json packageManager field is read for Bun the way it is for the others.
func TestBunPackageManagerFieldIsReadLikeTheOthers(t *testing.T) {
	t.Parallel()

	for value, want := range map[string]string{
		"bun@1.4.5":               "bun",
		"BUN@1.4.5":               "bun",
		"bun@1.4.5+sha512.abcdef": "bun",
		"bunx@1.0.0":              "",
		"deno@2.0.0":              "",
		"pnpm@9.0.0":              "pnpm",
		"yarn@4.5.0":              "yarn",
		"npm@10.9.0":              "npm",
	} {
		root := t.TempDir()
		writeJSON(t, r2bJoin(root, "package.json"), map[string]any{"name": "m", "packageManager": value})
		rootDir, err := os.OpenRoot(root)
		if err != nil {
			t.Fatal(err)
		}
		got := readRootPackageManagerFamily(rootDir, 1<<20)
		_ = rootDir.Close()
		if got != want {
			t.Errorf("packageManager %q: family %q, want %q", value, got, want)
		}
	}
}
