package sca

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/advisory"
	"github.com/KKloudTarus/synapse-ce/internal/domain/sbom"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/cache/sbomcache"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/persistence/memory"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/tools/ownadvisory"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/tools/ownsbom"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

// copyTreeKeepTimes copies the regular files of src into dst with their modification times, which is what
// a fresh checkout of the same commit into another directory looks like to the content-keyed cache.
func copyTreeKeepTimes(t *testing.T, src, dst string) {
	t.Helper()
	err := filepath.WalkDir(src, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(src, p)
		if err != nil {
			return err
		}
		target := filepath.Join(dst, rel)
		if d.IsDir() {
			return os.MkdirAll(target, 0o750)
		}
		data, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		if err := os.WriteFile(target, data, 0o600); err != nil {
			return err
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		return os.Chtimes(target, info.ModTime(), info.ModTime())
	})
	if err != nil {
		t.Fatal(err)
	}
}

// TestSBOMCacheHitRebasesPathsOntoTheCurrentRoot pins the stale-path fix: the cache is keyed by content, so
// scanning a copy of the tree at another path is a hit, and that hit must report the copy's paths. The copy
// that stores the entry sits under a demo/ directory, so a scope classified on the absolute path would be
// cached and served to the clean copy; every scope must still come out as the project itself says.
func TestSBOMCacheHitRebasesPathsOntoTheCurrentRoot(t *testing.T) {
	ctx := context.Background()
	base := t.TempDir()
	dirA := filepath.Join(base, "first", "demo", "app")
	dirB := filepath.Join(base, "second", "app")
	files := map[string]string{
		"package-lock.json": `{"name":"app","lockfileVersion":3,"packages":{"":{"name":"app"},"node_modules/lodash":{"version":"4.17.0"}}}`,
		"examples/web/package-lock.json": `{"name":"web","lockfileVersion":3,"packages":{"":{"name":"web"},` +
			`"node_modules/left-pad":{"version":"1.3.0"}}}`,
	}
	for name, body := range files {
		p := filepath.Join(dirA, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	copyTreeKeepTimes(t, dirA, dirB)

	registry, err := ownsbom.DefaultRegistry()
	if err != nil {
		t.Fatal(err)
	}
	producer := &countedRealProducer{generator: registry, identity: registry}
	cache := &observedRealCache{cache: sbomcache.New(t.TempDir())}
	store := memory.NewAdvisoryStore()
	if err := store.Upsert(ctx, advisory.Advisory{ID: "CVE-2019-10744", Summary: "Prototype pollution in lodash", Severity: shared.SeverityCritical,
		Affected: []advisory.AffectedPackage{{Ecosystem: "npm", Package: "lodash", Ranges: []advisory.Range{{Type: "SEMVER",
			Events: []advisory.Event{{Introduced: "0"}, {Fixed: "4.17.12"}}}}, FixedVersion: "4.17.12"}}}); err != nil {
		t.Fatal(err)
	}
	scan := func(dir string) *ScanResult {
		t.Helper()
		svc := NewService(&fakeEngRepo{eng: engagementWithScope(t, "myrepo")}, nil, nil, nil, nil, nil, nil, nil,
			ports.Provenance{}, fakeClock{t: time.Unix(0, 0).UTC()}, &fakeAudit{}, shared.SeverityHigh, 0,
			&fakeAcquirer{dir: dir}, &fakeDetector{}, producer,
			[]ports.DetectionSource{ownadvisory.New(store)}, nil, fakeLic{}, nil)
		svc.SetSBOMCache(cache)
		res, err := svc.Scan(ctx, "operator", "e1", ports.AcquireRequest{Kind: "local", Value: "myrepo"})
		if err != nil {
			t.Fatalf("scan %s: %v", dir, err)
		}
		if len(cache.errs) != 0 {
			t.Fatalf("cache errors: %v", cache.errs)
		}
		return res
	}

	first := scan(dirA)
	second := scan(dirB)
	if producer.calls != 1 || cache.hits != 1 {
		t.Fatalf("generations = %d, cache hits = %d; want the copy served from the cache (1, 1)", producer.calls, cache.hits)
	}
	if second.SBOM.TargetRef != dirB {
		t.Errorf("cached TargetRef = %q, want %q", second.SBOM.TargetRef, dirB)
	}
	for _, c := range second.SBOM.Components {
		for _, loc := range append([]string{c.Location}, c.Locations...) {
			if loc == "" {
				continue
			}
			if !strings.HasPrefix(loc, dirB+string(filepath.Separator)) {
				t.Errorf("%s: cached location %q does not name the scanned root %q", c.Name, loc, dirB)
			}
			if strings.Contains(loc, "\x00") {
				t.Errorf("%s: cache token leaked into location %q", c.Name, loc)
			}
		}
	}
	// Everything but the root prefix is identical: components, scopes, and findings.
	type row struct{ name, version, scope, rel string }
	rows := func(res *ScanResult, dir string) []row {
		var out []row
		for _, c := range res.SBOM.Components {
			rel, _ := filepath.Rel(dir, c.Location)
			out = append(out, row{c.Name, c.Version, c.Scope, filepath.ToSlash(rel)})
		}
		sort.Slice(out, func(i, j int) bool { return out[i].name+out[i].version < out[j].name+out[j].version })
		return out
	}
	if a, b := rows(first, dirA), rows(second, dirB); !reflect.DeepEqual(a, b) {
		t.Errorf("components differ between the two roots:\n A %+v\n B %+v", a, b)
	}
	wantScope := map[string]string{"lodash": sbom.ScopeProduction, "left-pad": sbom.ScopeExample}
	for _, r := range rows(second, dirB) {
		if want, ok := wantScope[r.name]; ok && r.scope != want {
			t.Errorf("%s scope = %q, want %q", r.name, r.scope, want)
		}
	}
	keys := func(res *ScanResult) []string {
		var out []string
		for _, f := range res.Findings {
			out = append(out, f.DedupKey+"|"+f.Scope)
		}
		sort.Strings(out)
		return out
	}
	if a, b := keys(first), keys(second); len(a) == 0 || !reflect.DeepEqual(a, b) {
		t.Errorf("findings differ between the two roots:\n A %v\n B %v", a, b)
	}
}

// TestSBOMCachePathsRoundTrip covers the path mapping itself: paths under the stored root become
// root-relative, everything else (Syft's source-rooted locations, paths outside the workspace) is kept, and
// the stored document is a copy the running scan can keep using.
func TestSBOMCachePathsRoundTrip(t *testing.T) {
	root := filepath.Join(t.TempDir(), "a")
	other := filepath.Join(t.TempDir(), "b")
	under := filepath.Join(root, "sub", "package-lock.json")
	sibling := root + "x" + string(filepath.Separator) + "package-lock.json" // shares the prefix, not the root
	doc := &sbom.SBOM{TargetRef: root, Components: []sbom.Component{
		{Name: "a", Location: under, Locations: []string{under, "/package-lock.json"}},
		{Name: "b", Location: "/package-lock.json"},
		{Name: "c", Location: sibling},
		{Name: "d"},
	}}
	stored := sbomForCache(doc, root)
	if doc.Components[0].Location != under || doc.Components[0].Locations[0] != under || doc.TargetRef != root {
		t.Fatal("sbomForCache mutated the live document")
	}
	if stored.TargetRef != cacheRootToken || stored.Components[0].Location != cacheRootToken+"sub/package-lock.json" {
		t.Fatalf("stored paths not root-relative: %+v", stored)
	}
	if stored.Components[1].Location != "/package-lock.json" || stored.Components[2].Location != sibling {
		t.Fatalf("paths outside the root were rewritten: %+v", stored.Components)
	}
	got, ok := rebaseCachedSBOM(stored, other)
	if !ok {
		t.Fatal("a document sbomForCache wrote was refused on rebase")
	}
	if got.TargetRef != other {
		t.Errorf("TargetRef = %q, want %q", got.TargetRef, other)
	}
	if want := filepath.Join(other, "sub", "package-lock.json"); got.Components[0].Location != want || got.Components[0].Locations[0] != want {
		t.Errorf("Location = %q / %v, want %q", got.Components[0].Location, got.Components[0].Locations, want)
	}
	if got.Components[0].Locations[1] != "/package-lock.json" || got.Components[1].Location != "/package-lock.json" ||
		got.Components[2].Location != sibling || got.Components[3].Location != "" {
		t.Errorf("non-root paths changed on rebase: %+v", got.Components)
	}
}

// TestSBOMCacheIgnoresEntriesStoredBeforeRebasing keeps an entry written by an earlier build out of reach:
// it holds the storing scan's absolute paths and the scopes classified on them, so serving it would bring
// both bugs back. The layout version in the cache identity makes it a miss.
func TestSBOMCacheIgnoresEntriesStoredBeforeRebasing(t *testing.T) {
	cache := newRecordingCache()
	ctx := context.Background()
	gen := &identifiedGenerator{identity: "ownsbom/0.12.0", source: "ownsbom", version: "ownsbom/0.12.0"}
	svc := identityService(gen, cache)
	legacyKey := "ownsbom/0.12.0\x00enry/2.9.0\x00synapse/1.2.3"
	cache.entries["/ws\x00"+legacyKey] = &sbom.SBOM{TargetRef: "/old/demo/ws", Source: "ownsbom",
		Components: []sbom.Component{{Name: "stale", Location: "/old/demo/ws/package-lock.json", Scope: sbom.ScopeExample}}}
	doc, hit, err := svc.loadOrGenerateSBOM(ctx, "/ws")
	if err != nil {
		t.Fatal(err)
	}
	if hit || gen.generated != 1 || doc.Components[0].Name == "stale" {
		t.Fatalf("a pre-rebase cache entry was served: hit=%v generated=%d doc=%+v", hit, gen.generated, doc)
	}
	if len(cache.loadKeys) != 1 || cache.loadKeys[0] == legacyKey {
		t.Fatalf("lookup used the legacy identity: %q", cache.loadKeys)
	}
}

// A cache entry whose tokenised path would leave the root once rebased cannot come from sbomForCache; it was
// altered on disk. Rebase refuses it so the scan regenerates instead of serving locations outside the
// project, and sbomForCache never stores a ".." remainder for a spelling that points elsewhere.
func TestRebaseRefusesAPathThatLeavesTheRoot(t *testing.T) {
	root := filepath.Join(t.TempDir(), "app")
	for _, loc := range []string{
		cacheRootToken + "../../etc/passwd",
		cacheRootToken + "sub/../../x",
		cacheRootToken + "/abs",
	} {
		doc := &sbom.SBOM{TargetRef: cacheRootToken, Components: []sbom.Component{{Name: "x", Location: loc}}}
		if _, ok := rebaseCachedSBOM(doc, root); ok {
			t.Errorf("rebase accepted %q", loc)
		}
	}
	other := filepath.Join(filepath.Dir(root), "other", "package-lock.json")
	tricky := filepath.Join(root, "..", "other", "package-lock.json")
	stored := sbomForCache(&sbom.SBOM{Components: []sbom.Component{{Name: "y", Location: root + string(filepath.Separator) + ".." + string(filepath.Separator) + "other" + string(filepath.Separator) + "package-lock.json"}}}, root)
	if got := stored.Components[0].Location; strings.HasPrefix(got, cacheRootToken) {
		t.Errorf("a path that points outside the root was stored as in-root: %q (cleaned %q, want %q)", got, tricky, other)
	}
}
