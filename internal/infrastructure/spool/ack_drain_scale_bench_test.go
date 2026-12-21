package spool

import (
	"bufio"
	"context"
	"fmt"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/fleetagent"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

// BenchmarkSpoolDrainScale drains a full single-epoch P3 lane at 65,536 to 262,144
// records. It writes about 1 KiB per record to disk, so it only runs when
// SYNAPSE_SPOOL_SCALE_BENCH=1. Run one sub-benchmark per process to read a meaningful
// peak RSS. The state commit is stubbed so the timings measure the in-memory lane
// work rather than fsync latency; segment reclamation still deletes files.
//
// Reported metrics: ack-ms (time spent inside Ack), drain-ms (the whole drain loop)
// and peak-rss-MiB (VmHWM of the test process, Linux only).
func BenchmarkSpoolDrainScale(b *testing.B) {
	if os.Getenv("SYNAPSE_SPOOL_SCALE_BENCH") != "1" {
		b.Skip("set SYNAPSE_SPOOL_SCALE_BENCH=1 to run the large drain benchmark")
	}
	ctx := context.Background()
	for _, mode := range []string{"ack", "drain"} {
		for _, total := range []int{65536, 131072, 262144} {
			for _, batch := range []int{64, 256, 1024} {
				b.Run(fmt.Sprintf("mode=%s/records=%d/batch=%d", mode, total, batch), func(b *testing.B) {
					benchSpoolDrain(ctx, b, mode, total, batch)
				})
			}
		}
	}
}

// benchSpoolDrain runs one drain per iteration. Mode ack acknowledges batch after batch
// without reading the records, which isolates the acknowledgement cost; mode drain
// reads each batch with Peek first, as the agent's sender does.
func benchSpoolDrain(ctx context.Context, b *testing.B, mode string, total, batch int) {
	var ackTime, drainTime time.Duration
	for i := 0; i < b.N; i++ {
		b.StopTimer()
		s, err := Open(scaleBenchConfig(b.TempDir(), batch))
		if err != nil {
			b.Fatal(err)
		}
		s.persistState = func(string, *diskState) error { return nil }
		var epoch uint64
		for j := 1; j <= total; j++ {
			position, err := s.Enqueue(ctx, testItem(fleetagent.PriorityP3, fmt.Sprintf("evt-%06d", j), 1024))
			if err != nil {
				b.Fatal(err)
			}
			epoch = position.Epoch
		}
		b.StartTimer()
		started := time.Now()
		drained := 0
		for drained < total {
			ack := ports.SpoolACK{Priority: fleetagent.PriorityP3, Epoch: epoch, Through: uint64(min(drained+batch, total))}
			if mode == "drain" {
				records, err := s.Peek(ctx, ports.PeekSpoolRequest{MaxRecords: batch, MaxBytes: 64 << 20})
				if err != nil {
					b.Fatal(err)
				}
				if len(records) == 0 {
					break
				}
				ack.Through = records[len(records)-1].Position.Sequence
			}
			ackStarted := time.Now()
			result, err := s.Ack(ctx, ack)
			if err != nil {
				b.Fatal(err)
			}
			ackTime += time.Since(ackStarted)
			drained += result.RemovedRecords
		}
		drainTime += time.Since(started)
		b.StopTimer()
		if drained != total {
			b.Fatalf("drained %d records, want %d", drained, total)
		}
		_ = s.Close()
	}
	b.ReportMetric(float64(ackTime.Microseconds())/1000/float64(b.N), "ack-ms")
	b.ReportMetric(float64(drainTime.Microseconds())/1000/float64(b.N), "drain-ms")
	if rss, ok := peakRSSMiB(); ok {
		b.ReportMetric(rss, "peak-rss-MiB")
	}
}

func scaleBenchConfig(dir string, batch int) Config {
	return Config{
		Dir: dir, Session: "session-1", Boot: "boot-1",
		MaxBytes: 2 << 30, SegmentBytes: 1 << 20, MaxRecordBytes: 4 << 10,
		PeekRecords: batch, PeekBytes: 64 << 20,
		BatchInterval: 1 << 62, BatchBytes: 64 << 20,
		Sync: map[fleetagent.DeliveryPriority]SyncPolicy{
			fleetagent.PriorityP0: SyncAlways, fleetagent.PriorityP1: SyncAlways,
			fleetagent.PriorityP2: SyncAlways, fleetagent.PriorityP3: SyncBatch,
		},
		Now: func() time.Time { return testNow },
	}
}

// peakRSSMiB reads the process high-water resident set size from /proc.
func peakRSSMiB() (float64, bool) {
	f, err := os.Open("/proc/self/status")
	if err != nil {
		return 0, false
	}
	defer func() { _ = f.Close() }()
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) < 2 || fields[0] != "VmHWM:" {
			continue
		}
		kib, err := strconv.ParseFloat(fields[1], 64)
		if err != nil {
			return 0, false
		}
		return kib / 1024, true
	}
	return 0, false
}
