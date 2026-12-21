package spool

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/domain/fleetagent"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

type laneSnapshot struct {
	ids      []string
	payloads map[string]string
	bytes    int64
	acked    uint64
	next     uint64
}

func snapshotLane(t *testing.T, s *Spool, priority fleetagent.DeliveryPriority) laneSnapshot {
	t.Helper()
	ctx := context.Background()
	records, err := s.Peek(ctx, ports.PeekSpoolRequest{OnlyPriority: &priority, MaxRecords: 1 << 20, MaxBytes: 1 << 30})
	if err != nil {
		t.Fatal(err)
	}
	snap := laneSnapshot{payloads: map[string]string{}}
	var previous uint64
	for _, record := range records {
		if record.Position.Priority != priority {
			t.Fatalf("%s peek returned a %s record", priority, record.Position.Priority)
		}
		if record.Position.Sequence <= previous && len(snap.ids) > 0 {
			t.Fatalf("%s lane out of order at %s", priority, record.EventID)
		}
		previous = record.Position.Sequence
		id := record.EventID.String()
		snap.ids = append(snap.ids, fmt.Sprintf("%s@%d:%d", id, record.Position.Epoch, record.Position.Sequence))
		snap.payloads[id] = string(record.Payload)
	}
	stats, err := s.Stats(ctx)
	if err != nil {
		t.Fatal(err)
	}
	lane := stats.Priorities[priority]
	snap.bytes, snap.acked, snap.next = lane.Bytes, lane.HighestACKed, lane.NextSequence
	if lane.Records != int64(len(records)) {
		t.Fatalf("%s stats records=%d, peek returned %d", priority, lane.Records, len(records))
	}
	return snap
}

func liveRecords(s *Spool) int {
	total := 0
	for _, seg := range s.segments {
		total += seg.live
	}
	return total
}

// TestAckPartialDrainReopensWithExactMembership drains part of two priorities across
// many segment boundaries, reopens, and checks that every survivor keeps its payload,
// position and order, and that bytes, live segment counts and ACK positions match.
func TestAckPartialDrainReopensWithExactMembership(t *testing.T) {
	ctx := context.Background()
	for _, batch := range []int{64, 256, 1024} {
		t.Run(fmt.Sprintf("batch=%d", batch), func(t *testing.T) {
			dir := t.TempDir()
			// P1 must sync every record, so it gets a small share of the fixture.
			cfg := drainConfig(t, dir)
			s, err := Open(cfg)
			if err != nil {
				t.Fatal(err)
			}
			// The fill skips state commits to keep the suite fast; every ACK below
			// commits the whole state, including the assigned tails, before it retires.
			persist := s.persistState
			s.persistState = func(string, *diskState) error { return nil }
			for i := 1; i <= 3000; i++ {
				mustEnqueue(t, s, testItem(fleetagent.PriorityP3, fmt.Sprintf("tel-%05d", i), 900))
				if i%30 == 0 {
					mustEnqueue(t, s, testItem(fleetagent.PriorityP1, fmt.Sprintf("det-%05d", i), 300))
				}
			}
			s.persistState = persist
			// Retire about half of each lane, one peek batch at a time.
			for _, priority := range []fleetagent.DeliveryPriority{fleetagent.PriorityP3, fleetagent.PriorityP1} {
				lane := priority
				target := map[fleetagent.DeliveryPriority]uint64{fleetagent.PriorityP3: 1500, fleetagent.PriorityP1: 50}[priority]
				for {
					records, err := s.Peek(ctx, ports.PeekSpoolRequest{OnlyPriority: &lane, MaxRecords: batch, MaxBytes: 64 << 20})
					if err != nil {
						t.Fatal(err)
					}
					if len(records) == 0 {
						t.Fatalf("%s lane emptied before %d", priority, target)
					}
					last := records[len(records)-1].Position
					through := min(last.Sequence, target)
					if _, err := s.Ack(ctx, ports.SpoolACK{Priority: priority, Epoch: last.Epoch, Through: through}); err != nil {
						t.Fatal(err)
					}
					requireLaneInvariants(t, s)
					if through == target {
						break
					}
				}
			}
			before := map[fleetagent.DeliveryPriority]laneSnapshot{
				fleetagent.PriorityP3: snapshotLane(t, s, fleetagent.PriorityP3),
				fleetagent.PriorityP1: snapshotLane(t, s, fleetagent.PriorityP1),
			}
			if got := len(before[fleetagent.PriorityP3].ids); got != 1500 {
				t.Fatalf("P3 survivors = %d, want 1500", got)
			}
			if got := len(before[fleetagent.PriorityP1].ids); got != 50 {
				t.Fatalf("P1 survivors = %d, want 50", got)
			}
			if got := liveRecords(s); got != 1550 {
				t.Fatalf("live records across segments = %d, want 1550", got)
			}
			if err := s.Close(); err != nil {
				t.Fatal(err)
			}

			reopened := mustOpen(t, cfg)
			requireLaneInvariants(t, reopened)
			if got := liveRecords(reopened); got != 1550 {
				t.Fatalf("reopened live records = %d, want 1550", got)
			}
			for priority, want := range before {
				got := snapshotLane(t, reopened, priority)
				if strings.Join(got.ids, ",") != strings.Join(want.ids, ",") {
					t.Fatalf("%s survivors changed across reopen", priority)
				}
				for id, payload := range want.payloads {
					if got.payloads[id] != payload {
						t.Fatalf("%s payload of %s changed across reopen", priority, id)
					}
				}
				if got.bytes != want.bytes || got.acked != want.acked || got.next != want.next {
					t.Fatalf("%s reopened bytes=%d acked=%d next=%d, want %d %d %d",
						priority, got.bytes, got.acked, got.next, want.bytes, want.acked, want.next)
				}
			}
		})
	}
}

// TestInterruptedReclaimDoesNotResurrectAckedRecords commits an ACK, then puts back the
// segment files its reclamation deleted, as a crash between the state commit and the
// file removal would leave them. Reopening must not deliver any acknowledged record.
func TestInterruptedReclaimDoesNotResurrectAckedRecords(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	s, err := Open(drainConfig(t, dir))
	if err != nil {
		t.Fatal(err)
	}
	for i := 1; i <= 600; i++ {
		mustEnqueue(t, s, testItem(fleetagent.PriorityP3, fmt.Sprintf("tel-%04d", i), 900))
	}
	if err := s.Flush(ctx); err != nil {
		t.Fatal(err)
	}
	segments := map[string][]byte{}
	for _, seg := range s.segments {
		body, err := os.ReadFile(seg.path)
		if err != nil {
			t.Fatal(err)
		}
		segments[filepath.Base(seg.path)] = body
	}
	if len(segments) < 10 {
		t.Fatalf("fixture spans %d segments, want several", len(segments))
	}
	epoch := s.state.CurrentEpoch
	result, err := s.Ack(ctx, ports.SpoolACK{Priority: fleetagent.PriorityP3, Epoch: epoch, Through: 400})
	if err != nil {
		t.Fatal(err)
	}
	if result.RemovedRecords != 400 || result.ReclaimedBytes == 0 {
		t.Fatalf("ack removed %d records and reclaimed %d bytes, want 400 and some bytes", result.RemovedRecords, result.ReclaimedBytes)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	restored := 0
	for name, body := range segments {
		path := filepath.Join(dir, name)
		if _, err := os.Stat(path); err == nil {
			continue
		}
		if err := os.WriteFile(path, body, 0o600); err != nil {
			t.Fatal(err)
		}
		restored++
	}
	if restored == 0 {
		t.Fatal("the ACK reclaimed no segment file, so the interruption was not exercised")
	}

	reopened := mustOpen(t, drainConfig(t, dir))
	requireLaneInvariants(t, reopened)
	got := snapshotLane(t, reopened, fleetagent.PriorityP3)
	if len(got.ids) != 200 {
		t.Fatalf("reopened lane holds %d records, want the 200 unacknowledged ones", len(got.ids))
	}
	if !strings.HasPrefix(got.ids[0], "tel-0401@") {
		t.Fatalf("first survivor = %s, want tel-0401", got.ids[0])
	}
	if got.acked != 400 {
		t.Fatalf("reopened ACK = %d, want 400", got.acked)
	}
	if got := liveRecords(reopened); got != 200 {
		t.Fatalf("reopened live records = %d, want 200", got)
	}
}
