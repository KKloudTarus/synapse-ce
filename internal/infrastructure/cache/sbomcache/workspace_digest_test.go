package sbomcache

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/sbom"
)

// fixedTime is the modification time every fixture in this file is written with (unless the case bumps
// it), so a change the test did not intend can never look like a metadata change.
var fixedTime = time.Unix(1700000000, 500000000)

// writeAt writes name with body and pins its mtime, so size-only and mtime-only cases are exact.
func writeAt(t *testing.T, dir, name, body string, mt time.Time) {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(p, mt, mt); err != nil {
		t.Fatal(err)
	}
}

// mustStore seeds one entry for (ws, version), fails the test on a Store error, and verifies the entry
// hits, so a broken key or entry write fails here rather than in every later Load assertion.
func mustStore(t *testing.T, c *Cache, ws, version string, doc *sbom.SBOM) {
	t.Helper()
	if err := c.Store(context.Background(), ws, version, doc); err != nil {
		t.Fatalf("Store: %v", err)
	}
	if _, ok, err := c.Load(context.Background(), ws, version); err != nil || !ok {
		t.Fatalf("Load right after Store must hit: ok=%v err=%v", ok, err)
	}
}

// keyOf computes the cache key for (ws, version) directly, for tests that seed the cache directory by
// hand. An empty key means the digest could not be computed and the test fails.
func keyOf(t *testing.T, c *Cache, ws, version string) string {
	t.Helper()
	k := c.key(context.Background(), ws, version)
	if k == "" {
		t.Fatal("expected a computable cache key")
	}
	return k
}

// entryFile is the path a Store for (ws, version) writes.
func entryFile(c *Cache, ws, version string) string {
	k := c.key(context.Background(), ws, version)
	if k == "" {
		return ""
	}
	return filepath.Join(c.root, k+".json")
}

// seedLegacyEntry writes a cache entry under the OLD key formula (one line per file, sort, Join, then
// sha256→hex of the joined lines, folded with the version), so the test proves the format change turns
// prior entries into a miss rather than serving a stale document.
func seedLegacyEntry(t *testing.T, c *Cache, ws, version string) {
	t.Helper()
	lines := legacyWorkspaceMetaDigest(t, ws)
	lineSum := sha256.Sum256([]byte(lines))
	digest := hex.EncodeToString(lineSum[:])
	sum := sha256.Sum256([]byte(digest + "\x00" + version))
	entry := filepath.Join(c.root, hex.EncodeToString(sum[:])+".json")
	doc := sampleSBOM()
	data, err := json.Marshal(envelope{SBOM: doc, Raw: doc.Raw})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(entry, data, 0o644); err != nil {
		t.Fatal(err)
	}
}

// legacyWorkspaceMetaDigest reproduces the previous sorted-record digest preimage for seeding: one line
// per file, sorted, joined with "\n"; the old code then hashed this to hex before the version fold.
func legacyWorkspaceMetaDigest(t *testing.T, dir string) string {
	t.Helper()
	var lines []string
	err := filepath.WalkDir(dir, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() {
			if d.Name() == ".git" {
				return filepath.SkipDir
			}
			return nil
		}
		if !d.Type().IsRegular() {
			return nil
		}
		info, e := d.Info()
		if e != nil {
			return nil
		}
		rel := strings.TrimPrefix(strings.TrimPrefix(path, dir), string(os.PathSeparator))
		lines = append(lines, rel+"\x00"+fmt.Sprintf("%d", info.Size())+"\x00"+fmt.Sprintf("%d", info.ModTime().UnixNano()))
		return nil
	})
	if err != nil || len(lines) == 0 {
		t.Fatal("legacy digest fixture walk failed")
	}
	sort.Strings(lines)
	return strings.Join(lines, "\n")
}

func TestLegacyEntryMissesAfterFormatChange(t *testing.T) {
	ws := t.TempDir()
	writeAt(t, ws, "go.mod", "module x\n", fixedTime)
	c := New(t.TempDir())
	seedLegacyEntry(t, c, ws, "v1")
	// The old entry must NOT be served: the format change costs one cold miss per old entry.
	if _, ok, err := c.Load(context.Background(), ws, "v1"); ok || err != nil {
		t.Fatalf("a legacy-format entry must miss after the format change, ok=%v err=%v", ok, err)
	}
	// A fresh Store must then produce a hit.
	mustStore(t, c, ws, "v1", sampleSBOM())
	if _, ok, err := c.Load(context.Background(), ws, "v1"); err != nil || !ok {
		t.Fatalf("fresh Store must hit after the format change, ok=%v err=%v", ok, err)
	}
}

// readablePlusUnreadable writes a readable file and an unreadable directory where permissions can be
// enforced, so the digest must abort (no key, no write) instead of silently fingerprinting a subtree.
// The walk reports a directory it cannot open as a callback error; the digest must propagate it rather
// than silently fingerprinting a partial tree. Platforms that do not enforce directory permissions
// (root, or a filesystem that still allows the read) skip the case instead of asserting a false failure.
func readablePlusUnreadable(t *testing.T) (string, string) {
	t.Helper()
	if os.Geteuid() == 0 {
		t.Skip("permission bits are not enforced for root")
	}
	ws := t.TempDir()
	writeAt(t, ws, "readable.go", "package x\n", fixedTime)
	blocked := filepath.Join(ws, "locked")
	if err := os.Mkdir(blocked, 0o000); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(blocked, 0o750) })
	if _, err := os.ReadDir(blocked); err == nil {
		t.Skip("directory permissions are not enforced on this platform")
	}
	return ws, blocked
}

func TestUnreadableSubtreeYieldsNoKeyAndNoStore(t *testing.T) {
	ws, _ := readablePlusUnreadable(t)
	c := New(t.TempDir())
	if k := c.key(context.Background(), ws, "v1"); k != "" {
		t.Fatalf("an unreadable subtree must yield no key, got %q", k)
	}
	if err := c.Store(context.Background(), ws, "v1", sampleSBOM()); err != nil {
		t.Fatalf("Store must be a clean no-op on an unusable key, got %v", err)
	}
	entries, err := os.ReadDir(c.root)
	if err == nil && len(entries) != 0 {
		t.Fatalf("Store must not write an entry when the digest aborts, wrote %d files", len(entries))
	}
}

func TestRenamedFileInvalidates(t *testing.T) {
	ws := t.TempDir()
	writeAt(t, ws, "a.go", "package x\n", fixedTime)
	c := New(t.TempDir())
	mustStore(t, c, ws, "v1", sampleSBOM())
	if err := os.Rename(filepath.Join(ws, "a.go"), filepath.Join(ws, "b.go")); err != nil {
		t.Fatal(err)
	}
	if _, ok, _ := c.Load(context.Background(), ws, "v1"); ok {
		t.Error("a renamed file must invalidate the entry")
	}
}

func TestRemovedFileInvalidates(t *testing.T) {
	ws := t.TempDir()
	writeAt(t, ws, "a.go", "package x\n", fixedTime)
	writeAt(t, ws, "b.go", "package x\n", fixedTime)
	c := New(t.TempDir())
	mustStore(t, c, ws, "v1", sampleSBOM())
	if err := os.Remove(filepath.Join(ws, "a.go")); err != nil {
		t.Fatal(err)
	}
	if _, ok, _ := c.Load(context.Background(), ws, "v1"); ok {
		t.Error("a removed file (another file remains) must invalidate the entry")
	}
}

func TestSizeOnlyChangeInvalidates(t *testing.T) {
	ws := t.TempDir()
	writeAt(t, ws, "a.go", "package x\n", fixedTime)
	c := New(t.TempDir())
	mustStore(t, c, ws, "v1", sampleSBOM())
	writeAt(t, ws, "a.go", "package x\n// added\n", fixedTime) // mtime restored
	if _, ok, _ := c.Load(context.Background(), ws, "v1"); ok {
		t.Error("a size-only change (mtime restored) must invalidate the entry")
	}
}

func TestMtimeOnlyChangeInvalidates(t *testing.T) {
	ws := t.TempDir()
	writeAt(t, ws, "a.go", "package x\n", fixedTime)
	c := New(t.TempDir())
	mustStore(t, c, ws, "v1", sampleSBOM())
	if err := os.Chtimes(filepath.Join(ws, "a.go"), fixedTime.Add(time.Second), fixedTime.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, ok, _ := c.Load(context.Background(), ws, "v1"); ok {
		t.Error("an mtime-only change (identical bytes) must invalidate the entry")
	}
}

func TestNestedEditWithRootMtimeRestoredInvalidates(t *testing.T) {
	ws := t.TempDir()
	writeAt(t, ws, "keep.go", "package x\n", fixedTime)
	nested := filepath.Join(ws, "sub")
	if err := os.Mkdir(nested, 0o750); err != nil {
		t.Fatal(err)
	}
	writeAt(t, ws, filepath.Join("sub", "edit.go"), "package x\n", fixedTime)
	// Pin the root mtime so editing the nested file does not bump the directory itself.
	rootInfo, err := os.Stat(ws)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chtimes(ws, rootInfo.ModTime(), rootInfo.ModTime()) })
	subInfo, err := os.Stat(nested)
	if err != nil {
		t.Fatal(err)
	}
	c := New(t.TempDir())
	mustStore(t, c, ws, "v1", sampleSBOM())
	writeAt(t, ws, filepath.Join("sub", "edit.go"), "package x\n// nested\n", fixedTime)
	_ = os.Chtimes(nested, subInfo.ModTime(), subInfo.ModTime())
	_ = os.Chtimes(ws, rootInfo.ModTime(), rootInfo.ModTime())
	if _, ok, _ := c.Load(context.Background(), ws, "v1"); ok {
		t.Error("a nested edit with the root and sub mtime restored must still invalidate the entry")
	}
}

// TestWalkOrderIsTheKeyNoGlobalSort uses a/x.go and a.txt: WalkDir enters directory "a" and visits
// "a/x.go" before "a.txt", while a global sort of the relative paths would put "a.txt" first ('.' sorts
// before '/'). Both roots and both creation orders must still produce the same key, and a populated
// cache must hit across roots.
func TestWalkOrderIsTheKeyNoGlobalSort(t *testing.T) {
	mk := func(t *testing.T, flatFirst bool) string {
		t.Helper()
		ws := t.TempDir()
		if flatFirst {
			writeAt(t, ws, "a.txt", "flat\n", fixedTime)
			writeAt(t, ws, filepath.Join("a", "x.go"), "nested\n", fixedTime)
		} else {
			writeAt(t, ws, filepath.Join("a", "x.go"), "nested\n", fixedTime)
			writeAt(t, ws, "a.txt", "flat\n", fixedTime)
		}
		return ws
	}
	a1, a2 := mk(t, true), mk(t, false)
	b1, b2 := mk(t, true), mk(t, false)
	ctx := context.Background()
	ka1 := keyOf(t, New(t.TempDir()), a1, "v")
	ka2 := keyOf(t, New(t.TempDir()), a2, "v")
	if ka1 != ka2 {
		t.Fatalf("creation order must not change the key: %q vs %q", ka1, ka2)
	}
	// Same content in two different directories: keys must match.
	kb1 := keyOf(t, New(t.TempDir()), b1, "v")
	if kb1 != ka1 {
		t.Fatalf("same content in different roots must share a key: %q vs %q", ka1, kb1)
	}
	// And a populated cache must hit across roots.
	c := New(t.TempDir())
	mustStore(t, c, a1, "v", sampleSBOM())
	if _, ok, _ := c.Load(ctx, b2, "v"); !ok {
		t.Fatal("a same-content root must hit")
	}
}

// TestRecordBatchFlushKeepsEveryRecord uses enough files for the record batch to be flushed into the hash
// several times, then changes the first and the last record: a batch dropped before hashing would let
// either edit reuse the stale entry.
func TestRecordBatchFlushKeepsEveryRecord(t *testing.T) {
	ws := t.TempDir()
	const n = 1000
	name := func(i int) string {
		return filepath.Join(fmt.Sprintf("dir%02d", i%10), fmt.Sprintf("member-file-with-a-long-name-%05d.go", i))
	}
	for i := 0; i < n; i++ {
		writeAt(t, ws, name(i), "x", fixedTime)
	}
	c := New(t.TempDir())
	mustStore(t, c, ws, "v1", sampleSBOM())
	for _, rel := range []string{name(0), name(n - 1)} {
		p := filepath.Join(ws, rel)
		if err := os.Chtimes(p, fixedTime, fixedTime.Add(time.Nanosecond)); err != nil {
			t.Fatal(err)
		}
		if _, ok, _ := c.Load(context.Background(), ws, "v1"); ok {
			t.Errorf("an mtime change to %s must invalidate the entry", rel)
		}
		if err := os.Chtimes(p, fixedTime, fixedTime); err != nil {
			t.Fatal(err)
		}
		if _, ok, _ := c.Load(context.Background(), ws, "v1"); !ok {
			t.Fatalf("restoring the mtime of %s must hit again", rel)
		}
	}
}

func TestPopulatedCacheCancellationMisses(t *testing.T) {
	ws := t.TempDir()
	writeAt(t, ws, "a.go", "package x\n", fixedTime)
	c := New(t.TempDir())
	mustStore(t, c, ws, "v1", sampleSBOM())
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, ok, err := c.Load(ctx, ws, "v1"); ok || err != nil {
		t.Fatalf("cancelled Load on a populated cache must miss cleanly, ok=%v err=%v", ok, err)
	}
}

// cancelAfterContext cancels from the Nth Err poll, so the check after the entry read and decode is
// reached deterministically (the walk and key checks all see a live context). Same pattern as
// infrastructure/tools/codeanalysis/text_test.go's cancelAfterContext.
type cancelAfterContext struct {
	context.Context
	checks int
	after  int
}

func (c *cancelAfterContext) Err() error {
	c.checks++
	if c.checks > c.after {
		return context.Canceled
	}
	return nil
}

// TestLoadCancellationAfterDecodeDeterministic proves Load's post-decode cancellation recheck: with the
// key computation and the read/decode both finishing under a live context, the recheck after decode must
// still refuse the hit.
func TestLoadCancellationAfterDecodeDeterministic(t *testing.T) {
	ws := t.TempDir()
	writeAt(t, ws, "a.go", "package x\n", fixedTime)
	c := New(t.TempDir())
	mustStore(t, c, ws, "v1", sampleSBOM())
	// Load polls Err in key() (walk + post-walk), then once after decode; allow exactly those.
	ctx := &cancelAfterContext{Context: context.Background(), after: 3}
	got, ok, err := c.Load(ctx, ws, "v1")
	if ok || err != nil || got != nil {
		t.Fatalf("cancellation after decode must miss cleanly, ok=%v err=%v got=%v", ok, err, got)
	}
	if ctx.checks <= 3 {
		t.Fatalf("post-decode recheck not reached: %d Err polls", ctx.checks)
	}
}

func TestWhitespaceProducerNeverCaches(t *testing.T) {
	ws := t.TempDir()
	writeAt(t, ws, "a.go", "package x\n", fixedTime)
	c := New(t.TempDir())
	// The same whitespace version on both sides: any trimming mismatch between Store and Load would
	// split one logical entry into two keys, and this must fail loudly either way.
	const wsVersion = "   \t "
	if err := c.Store(context.Background(), ws, wsVersion, sampleSBOM()); err != nil {
		t.Fatalf("Store with a whitespace-only producer must be a no-op, got %v", err)
	}
	if _, ok, _ := c.Load(context.Background(), ws, wsVersion); ok {
		t.Error("a whitespace-only producer must never serve an entry")
	}
}

func TestGitOnlyChangeKeepsEntry(t *testing.T) {
	ws := t.TempDir()
	writeAt(t, ws, "a.go", "package x\n", fixedTime)
	gitDir := filepath.Join(ws, ".git")
	if err := os.Mkdir(gitDir, 0o750); err != nil {
		t.Fatal(err)
	}
	c := New(t.TempDir())
	mustStore(t, c, ws, "v1", sampleSBOM())
	// Changes under .git are excluded from the digest, so the entry must still hit.
	writeAt(t, ws, filepath.Join(".git", "HEAD"), "ref: refs/heads/main\n", fixedTime)
	if _, ok, _ := c.Load(context.Background(), ws, "v1"); !ok {
		t.Error("a .git-only change must not invalidate the entry")
	}
}

func TestEmptyAndMissingRootsMiss(t *testing.T) {
	empty := t.TempDir()
	c := New(t.TempDir())
	if err := c.Store(context.Background(), empty, "v1", sampleSBOM()); err != nil {
		t.Fatalf("Store on an empty tree must be a no-op, got %v", err)
	}
	if _, ok, _ := c.Load(context.Background(), empty, "v1"); ok {
		t.Error("an empty tree must miss")
	}
	missing := filepath.Join(t.TempDir(), "nope")
	if _, ok, _ := c.Load(context.Background(), missing, "v1"); ok {
		t.Error("a missing tree must miss")
	}
}

func TestCorruptEntryIsAMiss(t *testing.T) {
	ws := t.TempDir()
	writeAt(t, ws, "a.go", "package x\n", fixedTime)
	c := New(t.TempDir())
	mustStore(t, c, ws, "v1", sampleSBOM())
	f := entryFile(c, ws, "v1")
	if f == "" {
		t.Fatal("entry path needed")
	}
	if err := os.WriteFile(f, []byte("{not json"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, ok, err := c.Load(context.Background(), ws, "v1"); ok || err != nil {
		t.Fatalf("a corrupt entry must miss cleanly, ok=%v err=%v", ok, err)
	}
}

// TestCacheRoundTripDeepEquality checks inventory AND dependency edges AND exact Raw against the original
// document through a Store/Load round trip.
func TestCacheRoundTripDeepEquality(t *testing.T) {
	ws := t.TempDir()
	writeAt(t, ws, "package-lock.json", "irrelevant\n", fixedTime)
	c := New(t.TempDir())
	doc := &sbom.SBOM{
		ID: "s1", Source: "ownsbom", GeneratorVersion: "ownsbom/1",
		Components: []sbom.Component{
			{Name: "lodash", Version: "4.17.0", PURL: "pkg:npm/lodash@4.17.0", Scope: sbom.ScopeProduction, Location: filepath.Join(ws, "package-lock.json")},
			{Name: "left-pad", Version: "1.3.0", PURL: "pkg:npm/left-pad@1.3.0", Scope: sbom.ScopeExample},
		},
		Dependencies: []sbom.Dependency{
			{Ref: "pkg:npm/lodash@4.17.0", DependsOn: []string{"pkg:npm/left-pad@1.3.0"}, Scope: sbom.ScopeProduction},
			{Ref: "root", DependsOn: []string{"pkg:npm/lodash@4.17.0"}, ProjectRoot: true},
		},
		Raw: []byte("{  \"noncanonical\" : \"whitespace\"  }"),
	}
	mustStore(t, c, ws, "v1", doc)
	got, ok, err := c.Load(context.Background(), ws, "v1")
	if err != nil || !ok {
		t.Fatalf("hit expected: ok=%v err=%v", ok, err)
	}
	if !reflect.DeepEqual(doc, got) {
		t.Fatalf("round trip is not deep-equal:\n orig=%+v\n  got=%+v", doc, got)
	}
	if !bytes.Equal(got.Raw, doc.Raw) {
		t.Fatalf("Raw not exact: %q", string(got.Raw))
	}
}

// producerFixture is a deterministic local producer: it reads one workspace file and returns a document
// whose Raw embeds those bytes with noncanonical JSON whitespace, so the parity check proves the cache
// hands back the exact original document bytes and the full inventory.
type producerFixture struct{ generated int }

func (p *producerFixture) SBOMProducerIdentity(context.Context, string) (string, bool, error) {
	return "fixture/1.0.0", true, nil
}

func (p *producerFixture) Generate(_ context.Context, dir string) (*sbom.SBOM, error) {
	p.generated++
	data, err := os.ReadFile(filepath.Join(dir, "input.txt"))
	if err != nil {
		return nil, err
	}
	raw := []byte(fmt.Sprintf("{  \"input\" : %q  }", string(data)))
	return &sbom.SBOM{
		ID: "s1", Source: "fixture", GeneratorVersion: "fixture/1.0.0",
		Components:   []sbom.Component{{Name: "x", Version: "1", PURL: "pkg:generic/x@1", Scope: sbom.ScopeProduction, Location: filepath.Join(dir, "input.txt")}},
		Dependencies: []sbom.Dependency{{Ref: "pkg:generic/x@1", DependsOn: []string{"pkg:generic/y@2"}}},
		Raw:          raw,
	}, nil
}

func TestCacheHitParityWithFreshGeneration(t *testing.T) {
	ws := t.TempDir()
	writeAt(t, ws, "input.txt", "payload-v1\n", fixedTime)
	prod := &producerFixture{}
	c := New(t.TempDir())
	ctx := context.Background()
	if _, ok, _ := c.Load(ctx, ws, "fixture/1.0.0"); ok {
		t.Fatal("precondition miss")
	}
	first, err := prod.Generate(ctx, ws)
	if err != nil {
		t.Fatal(err)
	}
	mustStore(t, c, ws, "fixture/1.0.0", first)
	got, ok, err := c.Load(ctx, ws, "fixture/1.0.0")
	if err != nil || !ok {
		t.Fatalf("hit expected: ok=%v err=%v", ok, err)
	}
	fresh, err := prod.Generate(ctx, ws)
	if err != nil {
		t.Fatal(err)
	}
	if prod.generated != 2 {
		t.Fatalf("producer calls = %d, want 2", prod.generated)
	}
	// Inventory including dependency edges:
	if !reflect.DeepEqual(fresh.Components, got.Components) || !reflect.DeepEqual(fresh.Dependencies, got.Dependencies) {
		t.Fatalf("cached inventory differs from fresh generation:\n fresh=%+v\n  hit=%+v", fresh, got)
	}
	if !bytes.Equal(fresh.Raw, got.Raw) {
		t.Fatalf("cached Raw differs from fresh: %q vs %q", string(fresh.Raw), string(got.Raw))
	}
}

func TestCacheHitParityWithFreshGenerationNoncanonical(t *testing.T) {
	ws := t.TempDir()
	writeAt(t, ws, "input.txt", "payload-v1\n", fixedTime)
	prod := &producerFixture{}
	c := New(t.TempDir())
	ctx := context.Background()
	doc, err := prod.Generate(ctx, ws)
	if err != nil {
		t.Fatal(err)
	}
	mustStore(t, c, ws, "fixture/1.0.0", doc)
	got, ok, _ := c.Load(ctx, ws, "fixture/1.0.0")
	if !ok || !bytes.Equal(got.Raw, doc.Raw) || !strings.Contains(string(got.Raw), "  \"input\" : ") {
		t.Fatalf("noncanonical whitespace not preserved: %q", string(got.Raw))
	}
}
