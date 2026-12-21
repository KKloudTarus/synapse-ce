//go:build synapse2156bench

package sbomcache

// Paired baseline-vs-branch harness, compiled only under -tags synapse2156bench so normal test and
// production builds carry none of it. Two halves:
//
//   - workspace_digest_paired_baseline_test.go half: upstream's (pre-2156) digest, key and Load, copied
//     verbatim from git show upstream/main:internal/infrastructure/cache/sbomcache/cache.go and
//     retargeted at an arbitrary Cache root, so the baseline side reads exactly what a Store under that
//     root wrote.
//
//   - harness half: TestPairedBaselineVersusBranch alternates A (baseline) and B (branch) over the same
//     fixtures for N paired rounds (AB, BA, AB, ...) — SYNAPSE_BENCH_PAIRS=<n> selects N — and appends
//     one CSV row per measured round to SYNAPSE_BENCH_CSV, so the paired analysis in notes/2156-fixed.md
//     runs off real per-round numbers. Fixture creation, cache population and CSV writes stay outside
//     the measured rounds; the round order alternates so filesystem drift hits both sides equally.

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/sbom"
)

// --- baseline half -----------------------------------------------------------

// baselineKey is upstream's Cache.key, retargeted at an arbitrary cache root. The digest half is
// verbatim upstream.
func baselineKey(ctx context.Context, c *Cache, dir, producerVersion string) string {
	if strings.TrimSpace(producerVersion) == "" {
		return ""
	}
	digest := baselineWorkspaceMetaDigest(ctx, dir)
	if digest == "" {
		return ""
	}
	sum := sha256.Sum256([]byte(digest + "\x00" + producerVersion))
	return hex.EncodeToString(sum[:])
}

// baselineLoad is upstream's Cache.Load, reading the entry the same formula upstream's Store writes.
func baselineLoad(ctx context.Context, c *Cache, dir, producerVersion string) (*sbom.SBOM, bool, error) {
	key := baselineKey(ctx, c, dir, producerVersion)
	if key == "" {
		return nil, false, nil
	}
	data, err := os.ReadFile(filepath.Join(c.root, key+".json"))
	if err != nil {
		return nil, false, nil // miss (not found / unreadable)
	}
	var env envelope
	if err := json.Unmarshal(data, &env); err != nil || env.SBOM == nil {
		return nil, false, nil // a corrupt entry is a miss, not a failure
	}
	env.SBOM.Raw = env.Raw
	if ctx.Err() != nil {
		return nil, false, nil
	}
	return env.SBOM, true, nil
}

// baselineWorkspaceMetaDigest is upstream's workspaceMetaDigest verbatim: one string per file, sorted,
// joined, then hashed whole.
func baselineWorkspaceMetaDigest(ctx context.Context, dir string) string {
	var lines []string
	count := 0
	err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if d.IsDir() {
			if d.Name() == ".git" {
				return filepath.SkipDir
			}
			return nil
		}
		if !d.Type().IsRegular() {
			return nil // never follow a symlink out of the tree
		}
		if count++; count > maxDigestFiles {
			return errTooLarge
		}
		info, e := d.Info()
		if e != nil {
			return nil
		}
		rel := strings.TrimPrefix(strings.TrimPrefix(path, dir), string(os.PathSeparator))
		lines = append(lines, rel+"\x00"+strconv.FormatInt(info.Size(), 10)+"\x00"+strconv.FormatInt(info.ModTime().UnixNano(), 10))
		return nil
	})
	if err != nil {
		return "" // too large, cancelled, or a walk error
	}
	if len(lines) == 0 {
		return "" // empty or missing tree
	}
	sort.Strings(lines)
	sum := sha256.Sum256([]byte(strings.Join(lines, "\n")))
	return hex.EncodeToString(sum[:])
}

// --- harness half ------------------------------------------------------------

// roundSample is one measured round of one case on one side (A=baseline, B=branch).
type roundSample struct {
	side         string  // "A" (baseline) or "B" (branch)
	caseName     string  // "key-4096", "hit-4096", ...
	wallMS       float64 // wall time for the round, milliseconds
	cpuMS        float64 // user+system CPU (getrusage) for the round, milliseconds
	ops          int     // operations in the round
	allocBytes   uint64  // cumulative bytes allocated in the round
	allocObjects uint64  // cumulative allocation objects in the round
	digestOrID   string  // sanity: digest (key cases) or SBOM ID (hit cases) the side produced
}

// TestPairedBaselineVersusBranch alternates A and B over the same fixtures and appends CSV rows.
func TestPairedBaselineVersusBranch(t *testing.T) {
	pairsStr := os.Getenv("SYNAPSE_BENCH_PAIRS")
	if pairsStr == "" {
		t.Skip("paired harness: set SYNAPSE_BENCH_PAIRS=<n> and SYNAPSE_BENCH_CSV=<file> to run")
	}
	pairs, err := strconv.Atoi(pairsStr)
	if err != nil || pairs < 1 {
		t.Fatalf("SYNAPSE_BENCH_PAIRS must be a positive integer, got %q", pairsStr)
	}
	outPath := os.Getenv("SYNAPSE_BENCH_CSV")
	if outPath == "" {
		t.Fatal("SYNAPSE_BENCH_CSV must name the CSV output file")
	}
	f, err := os.OpenFile(outPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	w := bufio.NewWriter(f)
	defer w.Flush()
	fmt.Fprintln(w, "round,side,case,wall_ms,cpu_ms,ops,alloc_bytes,alloc_objects,digest_or_id")

	ctx := context.Background()
	const ver = "bench-v1"
	wsBig := benchTree(t, 4096)
	wsSmall := benchTree(t, 128)

	// Each side gets its own populated cache on each tree so hits exercise only the lookup path and the
	// two sides never share entries. The two key formulas differ, so side A's entry is written under the
	// baseline key: a branch Store produces the bytes, then the file is copied under baselineKey's name.
	populate := func(ws string) *Cache {
		c := New(t.TempDir())
		if err := c.Store(ctx, ws, ver, sampleSBOM()); err != nil {
			t.Fatalf("populate: %v", err)
		}
		return c
	}
	// entryBytes returns one cache entry's bytes from a branch-populated cache.
	entryBytes := func(c *Cache, ws string) []byte {
		t.Helper()
		data, err := os.ReadFile(filepath.Join(c.root, c.key(ctx, ws, ver)+".json"))
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	bigBranch, smallBranch := populate(wsBig), populate(wsSmall)
	bigBase, smallBase := New(t.TempDir()), New(t.TempDir())
	seedBaseline := func(c *Cache, src *Cache, ws string) {
		t.Helper()
		k := baselineKey(ctx, c, ws, ver)
		if k == "" {
			t.Fatal("baseline key required")
		}
		if err := os.WriteFile(filepath.Join(c.root, k+".json"), entryBytes(src, ws), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	seedBaseline(bigBase, bigBranch, wsBig)
	seedBaseline(smallBase, smallBranch, wsSmall)
	big := [2]*Cache{bigBase, bigBranch}
	small := [2]*Cache{smallBase, smallBranch}
	keyOfSide := func(side int, c *Cache) func(context.Context, string, string) string {
		if side == 0 {
			return func(ctx context.Context, dir, pv string) string { return baselineKey(ctx, c, dir, pv) }
		}
		return c.key
	}
	loadOfSide := func(side int, c *Cache) func(context.Context, string, string) (*sbom.SBOM, bool, error) {
		if side == 0 {
			return func(ctx context.Context, dir, pv string) (*sbom.SBOM, bool, error) {
				return baselineLoad(ctx, c, dir, pv)
			}
		}
		return c.Load
	}
	// Both sides must hit their own entry before measurement, per tree.
	for side := 0; side < 2; side++ {
		if _, ok, _ := loadOfSide(side, big[side])(ctx, wsBig, ver); !ok {
			t.Fatalf("side %s warmup hit expected on the big tree", sideName(side))
		}
		if _, ok, _ := loadOfSide(side, small[side])(ctx, wsSmall, ver); !ok {
			t.Fatalf("side %s warmup hit expected on the small tree", sideName(side))
		}
	}

	type oneCase struct {
		name string
		ws   string
		c    [2]*Cache
		ops  int
	}
	cases := []oneCase{
		{"key-4096", wsBig, big, 100},
		{"hit-4096", wsBig, big, 100},
		{"absent-4096", wsBig, big, 100},
		{"key-128", wsSmall, small, 400},
		{"hit-128", wsSmall, small, 400},
	}

	runRound := func(side int, tc oneCase) roundSample {
		t.Helper()
		keyFn := keyOfSide(side, tc.c[side])
		loadFn := loadOfSide(side, tc.c[side])
		var s roundSample
		s.side, s.caseName, s.ops = sideName(side), tc.name, tc.ops
		runtime.GC()
		var mb, ma runtime.MemStats
		runtime.ReadMemStats(&mb)
		cpu0 := BenchRUsage()
		t0 := time.Now()
		switch {
		case tc.name == "key-4096" || tc.name == "key-128":
			for i := 0; i < tc.ops; i++ {
				s.digestOrID = keyFn(ctx, tc.ws, ver)
			}
		case tc.name == "absent-4096":
			for i := 0; i < tc.ops; i++ {
				if got, ok, err := loadFn(ctx, tc.ws, "absent-version"); ok || err != nil || got != nil {
					t.Fatalf("%s %s: absent must miss: ok=%v err=%v", s.side, tc.name, ok, err)
				}
			}
		default: // hit-4096, hit-128
			for i := 0; i < tc.ops; i++ {
				got, ok, err := loadFn(ctx, tc.ws, ver)
				if err != nil || !ok {
					t.Fatalf("%s %s: hit expected: ok=%v err=%v", s.side, tc.name, ok, err)
				}
				s.digestOrID = string(got.ID)
			}
		}
		s.wallMS = float64(time.Since(t0).Microseconds()) / 1000.0
		s.cpuMS = (BenchRUsage() - cpu0) * 1000.0
		runtime.ReadMemStats(&ma)
		s.allocBytes = ma.TotalAlloc - mb.TotalAlloc
		s.allocObjects = ma.Mallocs - mb.Mallocs
		return s
	}

	// Unmeasured warm-up so dentries/inodes are hot for both trees and both caches.
	for _, tc := range cases {
		for side := 0; side < 2; side++ {
			_ = runRound(side, tc)
		}
	}

	for i := 0; i < pairs; i++ {
		order := []int{0, 1}
		if i%2 == 1 {
			order = []int{1, 0} // alternate AB, BA so drift hits both sides equally
		}
		for _, side := range order {
			for _, tc := range cases {
				s := runRound(side, tc)
				fmt.Fprintf(w, "%d,%s,%s,%.3f,%.3f,%d,%d,%d,%s\n",
					i, s.side, s.caseName, s.wallMS, s.cpuMS, s.ops, s.allocBytes, s.allocObjects, s.digestOrID)
			}
		}
	}
}

func sideName(side int) string {
	if side == 0 {
		return "A"
	}
	return "B"
}
