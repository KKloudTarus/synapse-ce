package sbomcache

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

// benchTree writes a flat tree of n 16-byte Go files with fixed names and fixed modification times, so
// every round measures the same metadata. Creation and population stay outside the measured loop.
func benchTree(b testing.TB, n int) string {
	b.Helper()
	ws := b.TempDir()
	mt := time.Unix(1700000000, 123456789)
	body := "package x\n\n// 4\n" // exactly 16 bytes
	for i := 0; i < n; i++ {
		p := filepath.Join(ws, fmt.Sprintf("f%04d.go", i))
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			b.Fatal(err)
		}
		if err := os.Chtimes(p, mt, mt); err != nil {
			b.Fatal(err)
		}
	}
	return ws
}

// BenchmarkWorkspaceDigest measures the work a warm cache lookup spends: the key calculation (the
// workspace metadata walk), a confirmed hit, an absent-version miss, an upper-bound control that times only
// the entry read, envelope decode and Raw restoration with the key precomputed, and an mtime-only change
// with identical bytes, which a content-only fingerprint could not see.
//
// Skipped fingerprint reuse, recorded alongside the control: reusing an existing fingerprint of the same
// input (infrastructure/reachcache/fingerprint.go hashes paths, modes and bytes; usecase/sca/reprodigest.go
// fingerprints producer outputs) was rejected because neither attests the materialized workspace tree this
// cache keys on — reachcache could hash the same directory later, but it reads every byte and omits
// modification times, so it would wrongly reuse an entry after an mtime-only change; a reprodigest covers a
// producer's output, not its input tree. A directory name, Git HEAD, image manifest or root mtime likewise
// cannot attest the tree, so no verified-immutable bypass exists and the control below is only an upper
// bound on savings, not a production fast path. The mtime-only-miss case is the reason a content-only
// shortcut stays invalid: identical bytes with a bumped mtime must miss.
// BenchRUsage reports cumulative user+system CPU (getrusage) of this process in seconds. Benchmarks
// call it around a loop and divide by the operation count, so CPU per operation is recorded next to
// wall time.
func BenchRUsage() (cpuSeconds float64) {
	var ru syscall.Rusage
	if err := syscall.Getrusage(syscall.RUSAGE_SELF, &ru); err != nil {
		return 0
	}
	return (time.Duration(ru.Utime.Sec)*time.Second + time.Duration(ru.Utime.Usec)*time.Microsecond +
		time.Duration(ru.Stime.Sec)*time.Second + time.Duration(ru.Stime.Usec)*time.Microsecond).Seconds()
}

func BenchmarkWorkspaceDigest(b *testing.B) {
	for _, n := range []int{128, 4096} {
		b.Run(fmt.Sprintf("files-%d", n), func(b *testing.B) {
			ctx := context.Background()
			const ver = "bench-v1"
			ws := benchTree(b, n)
			c := New(b.TempDir())
			doc := sampleSBOM()
			// Populate and warm outside measurement.
			if err := c.Store(ctx, ws, ver, doc); err != nil {
				b.Fatalf("Store: %v", err)
			}
			if _, ok, _ := c.Load(ctx, ws, ver); !ok {
				b.Fatal("warmup Load must hit after Store")
			}
			wantRaw := doc.Raw

			b.Run("key", func(b *testing.B) {
				b.ReportAllocs()
				for b.Loop() {
					if c.key(ctx, ws, ver) == "" {
						b.Fatal("key must not be empty")
					}
				}
			})
			b.Run("load-hit", func(b *testing.B) {
				b.ReportAllocs()
				for b.Loop() {
					got, ok, err := c.Load(ctx, ws, ver)
					if err != nil || !ok || got == nil || !bytes.Equal(got.Raw, wantRaw) {
						b.Fatalf("confirmed hit expected: ok=%v err=%v", ok, err)
					}
				}
			})
			b.Run("load-absent", func(b *testing.B) {
				b.ReportAllocs()
				for b.Loop() {
					if got, ok, err := c.Load(ctx, ws, "absent-version"); ok || err != nil || got != nil {
						b.Fatalf("absent version must miss cleanly: ok=%v err=%v", ok, err)
					}
				}
			})
			b.Run("control-fastpath", func(b *testing.B) {
				// Upper bound on savings: with the exact key precomputed on this immutable fixed fixture,
				// time only the entry read, envelope decode and Raw restoration. No production bypass.
				key := c.key(ctx, ws, ver)
				if key == "" {
					b.Fatal("control needs a computable key")
				}
				entry := filepath.Join(c.root, key+".json")
				b.ReportAllocs()
				for b.Loop() {
					data, err := os.ReadFile(entry)
					if err != nil {
						b.Fatal(err)
					}
					var env envelope
					if err := json.Unmarshal(data, &env); err != nil || env.SBOM == nil {
						b.Fatalf("control decode: %v", err)
					}
					env.SBOM.Raw = env.Raw
					if !bytes.Equal(env.SBOM.Raw, wantRaw) {
						b.Fatal("control Raw parity failed")
					}
				}
			})
			b.Run("mtime-only-miss", func(b *testing.B) {
				// One file keeps identical bytes but a bumped mtime: the entry must miss. A content-only
				// fingerprint of the bytes would wrongly reuse it, which is why fingerprint reuse is skipped.
				p := filepath.Join(ws, "f0000.go")
				mt := time.Unix(1700000001, 123456789)
				if err := os.Chtimes(p, mt, mt); err != nil {
					b.Fatal(err)
				}
				b.ReportAllocs()
				for b.Loop() {
					if got, ok, err := c.Load(ctx, ws, ver); ok || err != nil || got != nil {
						b.Fatalf("mtime-only change must miss: ok=%v err=%v", ok, err)
					}
				}
			})
		})
	}
}
