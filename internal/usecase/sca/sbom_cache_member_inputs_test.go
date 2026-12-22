package sca

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/sbom"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/cache/sbomcache"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/tools/ownsbom"
)

// writeStampedFiles writes files with one modification time, so trees with the same paths and sizes share every
// byte of SBOM cache metadata. A value that starts with "->" is the target of a symlink.
func writeStampedFiles(t *testing.T, dir string, files map[string]string) {
	t.Helper()
	stamp := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	for name, body := range files {
		path := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if len(body) > 2 && body[:2] == "->" {
			if err := os.Symlink(filepath.FromSlash(body[2:]), path); err != nil {
				t.Fatal(err)
			}
			continue
		}
		if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(path, stamp, stamp); err != nil {
			t.Fatal(err)
		}
	}
}

// inventorySummary is the part of a document that a workspace member can change.
func inventorySummary(doc *sbom.SBOM) string {
	out := ""
	for _, c := range doc.Components {
		out += c.Name + "@" + c.Version + " "
	}
	return fmt.Sprintf("%speers=%+v", out, doc.BunPeers)
}

// A lockfile can name a workspace member that the cache identity does not cover: one in a directory the walk
// skips, or one behind a symlink. The second of two trees that differ only there must get its own inventory.
func TestSBOMCacheNeverServesAnotherTreesWorkspaceMember(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("needs symlinks")
	}
	registry, err := ownsbom.DefaultRegistry()
	if err != nil {
		t.Fatal(err)
	}
	member := func(version string) string { return `{"name":"lib","version":"` + version + `"}` }
	pnpm := func(dir string) string {
		return "lockfileVersion: '9.0'\n\nimporters:\n  .: {}\n  " + dir + ": {}\n"
	}
	bun := func(dir string) string {
		return `{"lockfileVersion":1,"workspaces":{"":{"name":"app","dependencies":{"plugin":"1.0.0"}},"` + dir + `":{"name":"lib"}},` +
			`"packages":{"lib":["lib@workspace:` + dir + `"],"plugin":["plugin@1.0.0","",{"peerDependencies":{"lib":"^1.0.0"}},""]}}`
	}
	type tree = map[string]string
	in := func(lockName, lock, dir, version string) tree {
		return tree{lockName: lock, dir + "/package.json": member(version)}
	}
	linked := func(lockName, lock, target string) tree {
		return tree{lockName: lock, "one/package.json": member("1.0.0"), "two/package.json": member("2.0.0"), "packages/lib": "->../" + target}
	}
	unlinked := linked("pnpm-lock.yaml", pnpm("packages/lib"), "one")
	delete(unlinked, "packages/lib")
	for _, tc := range []struct {
		name          string
		first, second tree
	}{
		{"pnpm member in vendor", in("pnpm-lock.yaml", pnpm("vendor/lib"), "vendor/lib", "1.0.0"), in("pnpm-lock.yaml", pnpm("vendor/lib"), "vendor/lib", "2.0.0")},
		{"pnpm member in .vscode", in("pnpm-lock.yaml", pnpm(".vscode/lib"), ".vscode/lib", "1.0.0"), in("pnpm-lock.yaml", pnpm(".vscode/lib"), ".vscode/lib", "2.0.0")},
		{"pnpm member link retargeted", linked("pnpm-lock.yaml", pnpm("packages/lib"), "one"), linked("pnpm-lock.yaml", pnpm("packages/lib"), "two")},
		{"pnpm member link added", unlinked, linked("pnpm-lock.yaml", pnpm("packages/lib"), "two")},
		{"bun member in vendor", in("bun.lock", bun("vendor/lib"), "vendor/lib", "1.0.0"), in("bun.lock", bun("vendor/lib"), "vendor/lib", "2.0.0")},
		{"bun member link retargeted", linked("bun.lock", bun("packages/lib"), "one"), linked("bun.lock", bun("packages/lib"), "two")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, work := context.Background(), t.TempDir()
			svc := identityService(registry, sbomcache.New(filepath.Join(work, "cache")))
			first, second := filepath.Join(work, "first"), filepath.Join(work, "second")
			writeStampedFiles(t, first, tc.first)
			writeStampedFiles(t, second, tc.second)
			other, err := registry.Generate(ctx, first)
			if err != nil {
				t.Fatal(err)
			}
			want, err := registry.Generate(ctx, second)
			if err != nil {
				t.Fatal(err)
			}
			if inventorySummary(other) == inventorySummary(want) {
				t.Fatalf("fixture trees must have different inventories: %s", inventorySummary(want))
			}
			if _, _, err := svc.loadOrGenerateSBOM(ctx, first); err != nil {
				t.Fatal(err)
			}
			got, hit, err := svc.loadOrGenerateSBOM(ctx, second)
			if err != nil {
				t.Fatal(err)
			}
			if hit || inventorySummary(got) != inventorySummary(want) {
				t.Fatalf("second tree: hit=%v inventory %s, want a miss with %s", hit, inventorySummary(got), inventorySummary(want))
			}
		})
	}
}

// A workspace whose members are ordinary folders is still cached.
func TestSBOMCacheStillServesOrdinaryWorkspaces(t *testing.T) {
	registry, err := ownsbom.DefaultRegistry()
	if err != nil {
		t.Fatal(err)
	}
	work := t.TempDir()
	svc := identityService(registry, sbomcache.New(filepath.Join(work, "cache")))
	dir := filepath.Join(work, "tree")
	writeStampedFiles(t, dir, map[string]string{
		"pnpm-lock.yaml":            "lockfileVersion: '9.0'\n\nimporters:\n  .: {}\n  packages/lib: {}\n",
		"packages/lib/package.json": `{"name":"lib","version":"1.0.0"}`,
	})
	for _, wantHit := range []bool{false, true} {
		if _, hit, err := svc.loadOrGenerateSBOM(context.Background(), dir); err != nil || hit != wantHit {
			t.Fatalf("hit = %v, err = %v, want hit %v", hit, err, wantHit)
		}
	}
}

// swappingRegistry replaces an input after the cache lookup and before the producer reads it.
type swappingRegistry struct {
	*ownsbom.Registry
	swap func()
}

func (r swappingRegistry) Generate(ctx context.Context, dir string) (*sbom.SBOM, error) {
	r.swap()
	return r.Registry.Generate(ctx, dir)
}

// The inventory of a manifest that was swapped in after the lookup must not be stored under the old key.
func TestSBOMCacheSkipsTheStoreWhenAnInputChangesDuringTheScan(t *testing.T) {
	registry, err := ownsbom.DefaultRegistry()
	if err != nil {
		t.Fatal(err)
	}
	ctx, work := context.Background(), t.TempDir()
	cache := sbomcache.New(filepath.Join(work, "cache"))
	dir := filepath.Join(work, "tree")
	writeTeamModule(t, dir, "v0.36.0")
	swapping := swappingRegistry{registry, func() { writeTeamModule(t, dir, "v0.52.0") }}
	if doc, _, err := identityService(swapping, cache).loadOrGenerateSBOM(ctx, dir); err != nil || cryptoVersion(doc) != "v0.52.0" {
		t.Fatalf("scan during the swap: version=%q err=%v", cryptoVersion(doc), err)
	}
	writeTeamModule(t, dir, "v0.36.0")
	doc, hit, err := identityService(registry, cache).loadOrGenerateSBOM(ctx, dir)
	if err != nil || hit || cryptoVersion(doc) != "v0.36.0" {
		t.Fatalf("original manifest: hit=%v version=%q err=%v, want a miss reporting v0.36.0", hit, cryptoVersion(doc), err)
	}
}
