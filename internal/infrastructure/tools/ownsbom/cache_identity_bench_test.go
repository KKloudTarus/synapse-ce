package ownsbom

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// identityBenchTree writes n small source files plus a Go module and an npm project whose lockfile and
// go.sum carry realistic sizes (about 180 KiB and 520 KiB), so the identity walk reads the manifest bytes a
// warm cache lookup now hashes.
func identityBenchTree(b testing.TB, n int) string {
	b.Helper()
	dir := b.TempDir()
	write := func(name, body string) {
		path := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			b.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
			b.Fatal(err)
		}
	}
	for i := 0; i < n; i++ {
		write(fmt.Sprintf("src/f%04d.go", i), "package x\n\n// 4\n")
	}
	var sum, lock strings.Builder
	for i := 0; i < 2000; i++ {
		fmt.Fprintf(&sum, "example.com/m%04d v1.0.0 h1:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n", i)
	}
	lock.WriteString(`{"name":"app","lockfileVersion":3,"packages":{"":{"name":"app"}`)
	for i := 0; i < 2500; i++ {
		fmt.Fprintf(&lock, `,"node_modules/p%04d":{"version":"1.0.0","resolved":"https://registry.npmjs.org/p%04d/-/p%04d-1.0.0.tgz","integrity":"sha512-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=="}`, i, i, i)
	}
	lock.WriteString("}}")
	write("go.mod", "module example.com/app\n\ngo 1.22\n")
	write("go.sum", sum.String())
	write("package.json", `{"name":"app","version":"1.0.0"}`)
	write("package-lock.json", lock.String())
	return dir
}

// BenchmarkProducerIdentity times the owned producer's identity walk, the part of a warm SBOM cache lookup
// this producer adds on top of the cache's metadata digest.
func BenchmarkProducerIdentity(b *testing.B) {
	registry, err := DefaultRegistry()
	if err != nil {
		b.Fatal(err)
	}
	for _, n := range []int{128, 4096} {
		b.Run(fmt.Sprintf("files-%d", n), func(b *testing.B) {
			dir := identityBenchTree(b, n)
			ctx := context.Background()
			if _, ok, err := registry.SBOMProducerIdentity(ctx, dir); err != nil || !ok {
				b.Fatalf("tree must be cacheable: ok=%v err=%v", ok, err)
			}
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				if _, ok, err := registry.SBOMProducerIdentity(ctx, dir); err != nil || !ok {
					b.Fatalf("identity: ok=%v err=%v", ok, err)
				}
			}
		})
	}
}
