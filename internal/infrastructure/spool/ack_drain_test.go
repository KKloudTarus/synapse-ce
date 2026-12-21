package spool

import (
	"context"
	"errors"
	"fmt"
	"math/rand"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/fleetagent"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

// drainConfig keeps segments small so a drain crosses many segment boundaries and
// exercises reclamation on almost every batch.
func drainConfig(t testing.TB, dir string) Config {
	cfg := Config{
		Dir: dir, Session: "session-1", Boot: "boot-1",
		MaxBytes: 256 << 20, SegmentBytes: 16 << 10, MaxRecordBytes: 4 << 10,
		PeekRecords: 256, PeekBytes: 1 << 20,
		BatchInterval: 1 << 62, BatchBytes: 64 << 20,
		Sync: map[fleetagent.DeliveryPriority]SyncPolicy{
			fleetagent.PriorityP0: SyncAlways, fleetagent.PriorityP1: SyncAlways,
			fleetagent.PriorityP2: SyncAlways, fleetagent.PriorityP3: SyncBatch,
		},
		Now: func() time.Time { return testNow },
	}
	return cfg
}

// requireLaneInvariants checks the order Ack relies on and that every segment's
// live count matches the records that point at it.
func requireLaneInvariants(t *testing.T, s *Spool) {
	t.Helper()
	counts := map[*segment]int{}
	for priority := fleetagent.PriorityP0; priority <= fleetagent.PriorityP3; priority++ {
		refs := s.records[priority]
		for i, ref := range refs {
			counts[ref.segment]++
			if i == 0 {
				continue
			}
			prev := refs[i-1].header
			if prev.Epoch > ref.header.Epoch || (prev.Epoch == ref.header.Epoch && prev.Sequence >= ref.header.Sequence) {
				t.Fatalf("%s lane out of order at %d: %d:%d before %d:%d", priority, i, prev.Epoch, prev.Sequence, ref.header.Epoch, ref.header.Sequence)
			}
		}
	}
	for _, seg := range s.segments {
		if counts[seg] != seg.live {
			t.Fatalf("segment %s live=%d, records pointing at it=%d", seg.path, seg.live, counts[seg])
		}
		delete(counts, seg)
	}
	if len(counts) != 0 {
		t.Fatalf("%d records point at a segment that is no longer tracked", len(counts))
	}
}

func TestAckDrainRecordWorkIsLinear(t *testing.T) {
	ctx := context.Background()
	for _, batch := range []int{64, 256, 1024} {
		t.Run(fmt.Sprintf("batch=%d", batch), func(t *testing.T) {
			const total = 4096
			dir := t.TempDir()
			s, err := Open(drainConfig(t, dir))
			if err != nil {
				t.Fatal(err)
			}
			// The fill skips state commits to keep the suite fast; every ACK below
			// commits the whole state, including the assigned tail, before it retires.
			persist := s.persistState
			s.persistState = func(string, *diskState) error { return nil }
			for i := 1; i <= total; i++ {
				mustEnqueue(t, s, testItem(fleetagent.PriorityP3, fmt.Sprintf("evt-%05d", i), 900))
			}
			s.persistState = persist
			if got := len(s.segments); got < 64 {
				t.Fatalf("fixture spans %d segments, want many boundaries", got)
			}
			s.recordWork = 0
			next := 1
			for {
				records, err := s.Peek(ctx, ports.PeekSpoolRequest{MaxRecords: batch, MaxBytes: 64 << 20})
				if err != nil {
					t.Fatal(err)
				}
				if len(records) == 0 {
					break
				}
				for _, record := range records {
					want := fmt.Sprintf("evt-%05d", next)
					if record.EventID.String() != want || record.Position.Sequence != uint64(next) || record.Position.Priority != fleetagent.PriorityP3 {
						t.Fatalf("survivor = %s at %d, want %s at %d", record.EventID, record.Position.Sequence, want, next)
					}
					if string(record.Payload) != string(testItem(fleetagent.PriorityP3, want, 900).Payload) {
						t.Fatalf("payload of %s changed", want)
					}
					next++
				}
				last := records[len(records)-1].Position
				result, err := s.Ack(ctx, ports.SpoolACK{Priority: last.Priority, Epoch: last.Epoch, Through: last.Sequence})
				if err != nil {
					t.Fatal(err)
				}
				if result.RemovedRecords != len(records) {
					t.Fatalf("ACK removed %d records, want %d", result.RemovedRecords, len(records))
				}
				requireLaneInvariants(t, s)
			}
			if next != total+1 {
				t.Fatalf("drained through %d, want %d", next-1, total)
			}
			// Each record is retired once; the shorter-side shift moves nothing for an
			// acknowledged prefix. The old full-lane filter visited about
			// total*(total/batch)/2 records here (131,072 at batch 64).
			if limit := uint64(2 * total); s.recordWork > limit {
				t.Fatalf("drain touched %d record refs, want at most %d", s.recordWork, limit)
			}
			if len(s.segments) > 1 {
				t.Fatalf("%d segments survived a full drain", len(s.segments))
			}
			if err := s.Close(); err != nil {
				t.Fatal(err)
			}
			reopened := mustOpen(t, drainConfig(t, dir))
			if got := mustPeek(t, reopened); len(got) != 0 {
				t.Fatalf("reopened drained spool holds %d records", len(got))
			}
			stats, err := reopened.Stats(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if lane := stats.Priorities[fleetagent.PriorityP3]; lane.HighestACKed != total || lane.NextSequence != total+1 {
				t.Fatalf("reopened P3 lane acked=%d next=%d, want %d and %d", lane.HighestACKed, lane.NextSequence, total, total+1)
			}
		})
	}
}

func TestAckRetiresOnlyItsEpochAcrossIncarnations(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	cfg := drainConfig(t, dir)
	first, err := Open(cfg)
	if err != nil {
		t.Fatal(err)
	}
	for i := 1; i <= 40; i++ {
		mustEnqueue(t, first, testItem(fleetagent.PriorityP3, fmt.Sprintf("old-%02d", i), 900))
		mustEnqueue(t, first, testItem(fleetagent.PriorityP1, fmt.Sprintf("det-%02d", i), 300))
	}
	oldEpoch := first.state.CurrentEpoch
	if err := first.Close(); err != nil {
		t.Fatal(err)
	}
	cfg.Boot = "boot-2"
	s := mustOpen(t, cfg)
	newEpoch := s.state.CurrentEpoch
	if newEpoch == oldEpoch {
		t.Fatal("boot change did not advance the epoch")
	}
	for i := 1; i <= 40; i++ {
		mustEnqueue(t, s, testItem(fleetagent.PriorityP3, fmt.Sprintf("new-%02d", i), 900))
	}
	requireLaneInvariants(t, s)

	steps := []struct {
		epoch, through uint64
		removed        int
	}{
		{newEpoch, 25, 25}, // a prefix of the newer epoch while older records stay queued
		{newEpoch, 10, 0},  // regressive
		{newEpoch, 25, 0},  // duplicate
		{oldEpoch, 7, 7},   // the older epoch, now in the middle of nothing ahead of it
		{oldEpoch, 40, 33},
		{newEpoch, 40, 15},
	}
	for _, step := range steps {
		result, err := s.Ack(ctx, ports.SpoolACK{Priority: fleetagent.PriorityP3, Epoch: step.epoch, Through: step.through})
		if err != nil {
			t.Fatalf("ack %d:%d: %v", step.epoch, step.through, err)
		}
		if result.RemovedRecords != step.removed {
			t.Fatalf("ack %d:%d removed %d, want %d", step.epoch, step.through, result.RemovedRecords, step.removed)
		}
		requireLaneInvariants(t, s)
		if step.epoch == newEpoch && step.through == 25 && step.removed == 25 {
			p3 := fleetagent.PriorityP3
			records, err := s.Peek(ctx, ports.PeekSpoolRequest{OnlyPriority: &p3, MaxRecords: 1000, MaxBytes: 64 << 20})
			if err != nil {
				t.Fatal(err)
			}
			want := make([]string, 0, 55)
			for i := 1; i <= 40; i++ {
				want = append(want, fmt.Sprintf("old-%02d", i))
			}
			for i := 26; i <= 40; i++ {
				want = append(want, fmt.Sprintf("new-%02d", i))
			}
			requireIDs(t, records, want...)
		}
	}
	if _, err := s.Ack(ctx, ports.SpoolACK{Priority: fleetagent.PriorityP3, Epoch: newEpoch, Through: 41}); err == nil {
		t.Fatal("an ACK ahead of the assigned tail was accepted")
	}
	// Detections from the old incarnation were never acknowledged and must remain.
	p1 := fleetagent.PriorityP1
	records, err := s.Peek(ctx, ports.PeekSpoolRequest{OnlyPriority: &p1, MaxRecords: 1000, MaxBytes: 64 << 20})
	if err != nil {
		t.Fatal(err)
	}
	if len(records) != 40 {
		t.Fatalf("P1 lane holds %d records, want 40", len(records))
	}
}

// TestAckMatchesFullLaneFilter replays random ACKs, including duplicate, regressive
// and stale ones across two epochs, against the filter Ack used to run.
func TestAckMatchesFullLaneFilter(t *testing.T) {
	ctx := context.Background()
	rng := rand.New(rand.NewSource(7))
	dir := t.TempDir()
	cfg := drainConfig(t, dir)
	first, err := Open(cfg)
	if err != nil {
		t.Fatal(err)
	}
	type coord struct{ epoch, seq uint64 }
	var model []coord
	for i := 1; i <= 300; i++ {
		p := mustEnqueue(t, first, testItem(fleetagent.PriorityP3, fmt.Sprintf("a-%03d", i), 700))
		model = append(model, coord{p.Epoch, p.Sequence})
	}
	epochs := []uint64{first.state.CurrentEpoch}
	if err := first.Close(); err != nil {
		t.Fatal(err)
	}
	cfg.Boot = "boot-2"
	s := mustOpen(t, cfg)
	epochs = append(epochs, s.state.CurrentEpoch)
	for i := 1; i <= 300; i++ {
		p := mustEnqueue(t, s, testItem(fleetagent.PriorityP3, fmt.Sprintf("b-%03d", i), 700))
		model = append(model, coord{p.Epoch, p.Sequence})
	}
	for round := 0; round < 400 && len(model) > 0; round++ {
		epoch := epochs[rng.Intn(len(epochs))]
		through := uint64(rng.Intn(310))
		result, err := s.Ack(ctx, ports.SpoolACK{Priority: fleetagent.PriorityP3, Epoch: epoch, Through: through})
		if err != nil {
			continue // ahead or stale ACKs change nothing
		}
		kept := model[:0]
		removed := 0
		for _, c := range model {
			if c.epoch == epoch && c.seq <= through {
				removed++
				continue
			}
			kept = append(kept, c)
		}
		model = kept
		if result.RemovedRecords != removed {
			t.Fatalf("round %d ack %d:%d removed %d, filter removes %d", round, epoch, through, result.RemovedRecords, removed)
		}
		refs := s.records[fleetagent.PriorityP3]
		if len(refs) != len(model) {
			t.Fatalf("round %d: lane holds %d records, filter keeps %d", round, len(refs), len(model))
		}
		for i, ref := range refs {
			if ref.header.Epoch != model[i].epoch || ref.header.Sequence != model[i].seq {
				t.Fatalf("round %d: lane[%d]=%d:%d, filter keeps %d:%d", round, i, ref.header.Epoch, ref.header.Sequence, model[i].epoch, model[i].seq)
			}
		}
		requireLaneInvariants(t, s)
	}
}

// BenchmarkSpoolAckDrain measures acknowledging a full single-epoch P3 lane in
// batches, the catch-up path an agent runs after reconnecting.
func BenchmarkSpoolAckDrain(b *testing.B) {
	ctx := context.Background()
	for _, total := range []int{8192, 32768} {
		for _, batch := range []int{64, 256, 1024} {
			b.Run(fmt.Sprintf("records=%d/batch=%d", total, batch), func(b *testing.B) {
				for i := 0; i < b.N; i++ {
					b.StopTimer()
					cfg := drainConfig(b, b.TempDir())
					cfg.SegmentBytes = 1 << 20
					s, err := Open(cfg)
					if err != nil {
						b.Fatal(err)
					}
					s.persistState = func(string, *diskState) error { return nil }
					var epoch uint64
					for j := 1; j <= total; j++ {
						p, err := s.Enqueue(ctx, testItem(fleetagent.PriorityP3, fmt.Sprintf("evt-%06d", j), 1024))
						if err != nil {
							b.Fatal(err)
						}
						epoch = p.Epoch
					}
					b.StartTimer()
					for through := batch; ; through += batch {
						if through > total {
							through = total
						}
						if _, err := s.Ack(ctx, ports.SpoolACK{Priority: fleetagent.PriorityP3, Epoch: epoch, Through: uint64(through)}); err != nil {
							b.Fatal(err)
						}
						if through == total {
							break
						}
					}
					b.StopTimer()
					_ = s.Close()
				}
			})
		}
	}
}

// TestAckStateFailureAndInterruptedReclaimKeepExactMembership injects a state
// commit failure before an ACK is durable, then a sync failure while the ACK's
// segments are being reclaimed, and reopens after each.
func TestAckStateFailureAndInterruptedReclaimKeepExactMembership(t *testing.T) {
	ctx := context.Background()
	cfg := drainConfig(t, t.TempDir())
	s := mustOpen(t, cfg)
	const total = 200
	ids := make([]string, 0, total+1)
	var epoch uint64
	for i := 1; i <= total; i++ {
		id := fmt.Sprintf("evt-%03d", i)
		epoch = mustEnqueue(t, s, testItem(fleetagent.PriorityP3, id, 900)).Epoch
		ids = append(ids, id)
	}
	segments := len(s.segments)
	persist := s.persistState
	s.persistState = func(string, *diskState) error { return errors.New("injected state failure") }
	if _, err := s.Ack(ctx, ports.SpoolACK{Priority: fleetagent.PriorityP3, Epoch: epoch, Through: 120}); err == nil {
		t.Fatal("ACK reported success without a durable state commit")
	}
	if got := len(s.records[fleetagent.PriorityP3]); got != total || len(s.segments) != segments {
		t.Fatalf("failed ACK left %d records in %d segments, want %d in %d", got, len(s.segments), total, segments)
	}
	s.persistState = persist
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}

	s = mustOpen(t, cfg)
	requireIDs(t, mustPeek(t, s), ids...)
	requireLaneInvariants(t, s)
	last := mustEnqueue(t, s, testItem(fleetagent.PriorityP3, "evt-201", 900))
	if last.Epoch != epoch || last.Sequence != total+1 {
		t.Fatalf("reopened spool assigned %d:%d, want %d:%d", last.Epoch, last.Sequence, epoch, total+1)
	}
	if result, err := s.Ack(ctx, ports.SpoolACK{Priority: fleetagent.PriorityP3, Epoch: epoch, Through: 120}); err != nil || result.RemovedRecords != 120 {
		t.Fatalf("partial ACK = %+v, %v; want 120 removed", result, err)
	}
	requireLaneInvariants(t, s)
	writer := s.writers[fleetagent.PriorityP3].path
	sync := s.syncFile
	s.syncFile = func(*os.File) error { return errors.New("injected sync failure") }
	if _, err := s.Ack(ctx, ports.SpoolACK{Priority: fleetagent.PriorityP3, Epoch: epoch, Through: total + 1}); err == nil {
		t.Fatal("ACK reported success although reclaiming its writer segment failed")
	}
	s.syncFile = sync
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(writer); err != nil {
		t.Fatalf("interrupted reclaim fixture did not leave the acknowledged segment behind: %v", err)
	}

	s = mustOpen(t, cfg)
	if got := mustPeek(t, s); len(got) != 0 {
		t.Fatalf("reopen resurrected %d acknowledged records: %v", len(got), recordIDs(got))
	}
	stats, err := s.Stats(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if lane := stats.Priorities[fleetagent.PriorityP3]; lane.HighestACKed != total+1 || lane.NextSequence != total+2 {
		t.Fatalf("reopened P3 lane acked=%d next=%d, want %d and %d", lane.HighestACKed, lane.NextSequence, total+1, total+2)
	}
	if _, err := os.Stat(writer); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("acknowledged segment survived recovery: %v", err)
	}
}

// TestAckInterleavedWithEnqueueAndEvictionMatchesFilter interleaves enqueues, P3
// quota evictions, restarts and random ACKs. After every step each lane must hold
// exactly the records the full-lane filter keeps, minus records covered by durable
// eviction gaps, with exact live counts and byte accounting.
func TestAckInterleavedWithEnqueueAndEvictionMatchesFilter(t *testing.T) {
	ctx := context.Background()
	rng := rand.New(rand.NewSource(11))
	cfg := drainConfig(t, t.TempDir())
	cfg.MaxBytes, cfg.MaxGapBytes, cfg.SegmentBytes, cfg.MaxRecordBytes = 112<<10, 64<<10, 4<<10, 2<<10
	type coord struct{ epoch, seq uint64 }
	lanes := []fleetagent.DeliveryPriority{fleetagent.PriorityP1, fleetagent.PriorityP3}
	model := map[fleetagent.DeliveryPriority][]coord{}
	highest := map[fleetagent.DeliveryPriority]uint64{}
	var epochs []uint64
	totalEvicted := uint64(0)

	check := func(s *Spool, step string, evictedBefore uint64) {
		t.Helper()
		var evicted uint64
		kept := model[fleetagent.PriorityP3][:0]
		for _, c := range model[fleetagent.PriorityP3] {
			covered := false
			for _, gap := range s.gaps {
				if gap.Priority == fleetagent.PriorityP3 && gap.KnownSequence && gap.Reason == ports.SpoolGapQuotaEviction &&
					gap.Epoch == c.epoch && gap.FromSequence <= c.seq && c.seq <= gap.ToSequence {
					covered = true
					break
				}
			}
			if covered {
				evicted++
				continue
			}
			kept = append(kept, c)
		}
		model[fleetagent.PriorityP3] = kept
		totalEvicted += evicted
		if got := s.evictedRecords - evictedBefore; got != evicted {
			t.Fatalf("%s: evicted counter moved by %d, eviction gaps cover %d queued records", step, got, evicted)
		}
		for _, priority := range lanes {
			refs := s.records[priority]
			if len(refs) != len(model[priority]) {
				t.Fatalf("%s: %s lane holds %d records, model keeps %d", step, priority, len(refs), len(model[priority]))
			}
			for i, ref := range refs {
				if want := model[priority][i]; ref.header.Epoch != want.epoch || ref.header.Sequence != want.seq {
					t.Fatalf("%s: %s lane[%d]=%d:%d, model keeps %d:%d", step, priority, i, ref.header.Epoch, ref.header.Sequence, want.epoch, want.seq)
				}
			}
		}
		requireLaneInvariants(t, s)
		var size int64
		for _, seg := range s.segments {
			size += seg.size
		}
		if size != s.totalBytes {
			t.Fatalf("%s: segments hold %d bytes, quota accounts %d", step, size, s.totalBytes)
		}
	}

	acks := 0
	for phase, boot := range []fleetagent.BootID{"boot-1", "boot-2", "boot-3"} {
		cfg.Boot = boot
		s, err := Open(cfg)
		if err != nil {
			t.Fatal(err)
		}
		epochs = append(epochs, s.state.CurrentEpoch)
		check(s, fmt.Sprintf("reopen %d", phase), 0)
		if phase == 2 {
			if err := s.Close(); err != nil {
				t.Fatal(err)
			}
			break
		}
		for round := 0; round < 800; round++ {
			step := fmt.Sprintf("phase %d round %d", phase, round)
			before := s.evictedRecords
			if op := rng.Intn(10); op < 7 {
				priority := fleetagent.PriorityP3
				if op == 6 {
					priority = fleetagent.PriorityP1
				}
				position, err := s.Enqueue(ctx, testItem(priority, fmt.Sprintf("e%d-%04d", phase, round), 200+rng.Intn(1200)))
				if err != nil && !errors.Is(err, ErrSaturated) {
					t.Fatalf("%s: enqueue: %v", step, err)
				}
				if err == nil {
					model[priority] = append(model[priority], coord{position.Epoch, position.Sequence})
					highest[priority] = max(highest[priority], position.Sequence)
				}
			} else {
				priority := lanes[rng.Intn(len(lanes))]
				epoch := epochs[rng.Intn(len(epochs))]
				through := uint64(1 + rng.Intn(int(highest[priority])+2))
				if rng.Intn(4) != 0 {
					// Mostly a short ACK near the oldest queued record of the epoch,
					// which may also be duplicate or regressive.
					for _, c := range model[priority] {
						if c.epoch == epoch {
							through = uint64(max(1, int(c.seq)+rng.Intn(12)-4))
							break
						}
					}
				}
				result, err := s.Ack(ctx, ports.SpoolACK{Priority: priority, Epoch: epoch, Through: through})
				if err != nil {
					if !errors.Is(err, ErrACKAhead) && !errors.Is(err, ErrStaleACK) {
						t.Fatalf("%s: ack: %v", step, err)
					}
				} else {
					removed := 0
					kept := model[priority][:0]
					for _, c := range model[priority] {
						if c.epoch == epoch && c.seq <= through {
							removed++
							continue
						}
						kept = append(kept, c)
					}
					model[priority] = kept
					if result.RemovedRecords != removed {
						t.Fatalf("%s: ack %s %d:%d removed %d, filter removes %d", step, priority, epoch, through, result.RemovedRecords, removed)
					}
					acks++
				}
			}
			check(s, step, before)
		}
		if err := s.Close(); err != nil {
			t.Fatal(err)
		}
	}
	if acks < 100 || totalEvicted == 0 {
		t.Fatalf("fixture exercised %d committed ACKs and %d evictions, want both", acks, totalEvicted)
	}
}

// TestEvictInterleavedSegmentRemovesOnlyItsRecords recovers two segments of one epoch
// whose sequences interleave, so neither segment is a contiguous run of the sorted
// lane. Evicting the first must still retire exactly its own records and gap them.
func TestEvictInterleavedSegmentRemovesOnlyItsRecords(t *testing.T) {
	cfg := quotaConfig(t)
	cfg.MaxBytes = cfg.MaxGapBytes + cfg.SegmentBytes // the two segments overfill the WAL share by less than one segment
	position := func(sequence uint64) fleetagent.StreamPosition {
		return fleetagent.StreamPosition{Priority: fleetagent.PriorityP3, Epoch: 1, Sequence: sequence, Session: cfg.Session, Boot: cfg.Boot}
	}
	writeSegment := func(start uint64, sequences ...uint64) {
		var body []byte
		for _, sequence := range sequences {
			frame, err := encodeFrame(testItem(fleetagent.PriorityP3, fmt.Sprintf("evt-%d", sequence), 60), position(sequence), testNow)
			if err != nil {
				t.Fatal(err)
			}
			body = append(body, frame...)
		}
		if err := os.WriteFile(filepath.Join(cfg.Dir, segmentName(fleetagent.PriorityP3, 1, start)), body, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	writeSegment(1, 1, 3)
	writeSegment(2, 2, 4)

	s := mustOpen(t, cfg)
	requireLaneInvariants(t, s)
	var first *segment
	for _, seg := range s.segments {
		if seg.start == 1 {
			first = seg
		}
	}
	if first == nil || first.live != 2 || len(s.records[fleetagent.PriorityP3]) != 4 {
		t.Fatalf("fixture did not recover two interleaved segments: %d segments, %d records", len(s.segments), len(s.records[fleetagent.PriorityP3]))
	}

	s.mu.Lock()
	required := s.walMaxBytesLocked() - s.totalBytes + 1
	if required <= 0 || required > first.size || required > cfg.SegmentBytes {
		s.mu.Unlock()
		t.Fatalf("eviction request of %d bytes does not target exactly the first %d-byte segment", required, first.size)
	}
	err := s.ensureCapacityLocked(required, fleetagent.PriorityP2)
	s.mu.Unlock()
	if err != nil {
		t.Fatalf("evict the first segment: %v", err)
	}

	requireLaneInvariants(t, s)
	requireIDs(t, mustPeek(t, s), "evt-2", "evt-4")
	if s.evictedRecords != 2 {
		t.Fatalf("evicted %d records, want 2", s.evictedRecords)
	}
	gaps := mustGaps(t, s)
	assertGapCovers(t, gaps, ports.SpoolGapQuotaEviction, 1, 1)
	assertGapCovers(t, gaps, ports.SpoolGapQuotaEviction, 1, 3)
	for _, gap := range gaps {
		for _, queued := range []uint64{2, 4} {
			if gap.Reason == ports.SpoolGapQuotaEviction && gap.FromSequence <= queued && gap.ToSequence >= queued {
				t.Fatalf("eviction gap %d..%d covers queued sequence %d", gap.FromSequence, gap.ToSequence, queued)
			}
		}
	}
}
