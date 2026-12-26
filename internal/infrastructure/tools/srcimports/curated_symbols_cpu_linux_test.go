//go:build linux

package srcimports

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/usecase/symreach"
)

// benchmarkScannerCPUPerScan measures the process CPU (user + system) of repeated full scans with
// syscall.Getrusage deltas taken around the fixed scan loop, so fixture setup and calibration stay outside
// the measured window. It reports cpu-ns/op per scan.
func benchmarkScannerCPUPerScan(
	b *testing.B,
	extension, comment string,
	declarations func(int) string,
	scan func(context.Context, string) ([]string, []symreach.SymbolReference, error),
	refsCount, localCount int,
) {
	b.Helper()
	dir := b.TempDir()
	padding := comment + " benchmark padding\n" + strings.Repeat(comment+" padding\n", 256)
	var sourceBytes int64
	for index := range 64 {
		body := declarations(index) + padding
		sourceBytes += int64(len(body))
		if err := os.WriteFile(filepath.Join(dir, fmt.Sprintf("source_%03d%s", index, extension)), []byte(body), 0o600); err != nil {
			b.Fatal(err)
		}
	}
	b.SetBytes(sourceBytes)
	b.ReportAllocs()
	// Assert the scan output once so a guard or fixture change that loses matches fails the benchmark
	// instead of measuring a smaller scan.
	refs, local, err := scan(context.Background(), dir)
	if err != nil {
		b.Fatal(err)
	}
	if len(refs) != refsCount || len(local) != localCount {
		b.Fatalf("scan counts = %d refs, %d local, want %d refs, %d local", len(refs), len(local), refsCount, localCount)
	}
	for range 2 { // warm-up and calibration outside the measured window
		if _, _, err := scan(context.Background(), dir); err != nil {
			b.Fatal(err)
		}
	}
	runtime.GC()
	var before syscall.Rusage
	if err := syscall.Getrusage(syscall.RUSAGE_SELF, &before); err != nil {
		b.Fatal(err)
	}
	b.ResetTimer()
	for range b.N {
		if _, _, err := scan(context.Background(), dir); err != nil {
			b.Fatal(err)
		}
	}
	b.StopTimer()
	var after syscall.Rusage
	if err := syscall.Getrusage(syscall.RUSAGE_SELF, &after); err != nil {
		b.Fatal(err)
	}
	cpuNanos := (after.Utime.Nano() - before.Utime.Nano()) + (after.Stime.Nano() - before.Stime.Nano())
	b.ReportMetric(float64(cpuNanos)/float64(b.N), "cpu-ns/op")
}

func BenchmarkCPUPHPSymbolScannerProvenance(b *testing.B) {
	benchmarkScannerCPUPerScan(b, ".php", "//", func(index int) string {
		return fmt.Sprintf("function target_%d(): void {}\ntarget_%d();\n", index, index)
	}, NewPHPSymbolScanner().ScanSymbolRefsWithProvenance, 0, 64)
}

func BenchmarkCPURubySymbolScannerProvenance(b *testing.B) {
	benchmarkScannerCPUPerScan(b, ".rb", "#", func(index int) string {
		return fmt.Sprintf("def target_%d; end\ntarget_%d\n", index, index)
	}, NewRubySymbolScanner().ScanSymbolRefsWithProvenance, 0, 64)
}

func BenchmarkCPUPHPSymbolScannerProvenanceDense(b *testing.B) {
	benchmarkScannerCPUPerScan(b, ".php", "//", densePHPSource, NewPHPSymbolScanner().ScanSymbolRefsWithProvenance, 512, 512)
}

func BenchmarkCPURubySymbolScannerProvenanceDense(b *testing.B) {
	benchmarkScannerCPUPerScan(b, ".rb", "#", denseRubySource, NewRubySymbolScanner().ScanSymbolRefsWithProvenance, 512, 512)
}
