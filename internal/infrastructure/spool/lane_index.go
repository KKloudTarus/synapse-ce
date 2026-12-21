package spool

import (
	"sort"

	"github.com/KKloudTarus/synapse-ce/internal/domain/fleetagent"
)

// A priority lane in Spool.records is kept sorted by (epoch, sequence) with unique
// coordinates: recovery sorts it and refuses duplicate coordinates, and Enqueue only
// appends a sequence above every one already assigned in the current epoch, which is
// never older than a recovered epoch. The helpers below rely on that order so an
// acknowledgement or a segment deletion touches only the records it removes, plus a
// logarithmic search, instead of the whole lane.

// laneEpochStart is the index of the first record whose epoch is at least epoch.
func laneEpochStart(refs []*recordRef, epoch uint64) int {
	return sort.Search(len(refs), func(i int) bool { return refs[i].header.Epoch >= epoch })
}

// laneAfter is the index of the first record ordered after (epoch, sequence).
func laneAfter(refs []*recordRef, epoch, sequence uint64) int {
	return sort.Search(len(refs), func(i int) bool {
		h := refs[i].header
		return h.Epoch > epoch || (h.Epoch == epoch && h.Sequence > sequence)
	})
}

// laneHighestSequence returns the largest sequence queued in epoch, or zero.
func laneHighestSequence(refs []*recordRef, epoch uint64) uint64 {
	end := sort.Search(len(refs), func(i int) bool { return refs[i].header.Epoch > epoch })
	if end > 0 && refs[end-1].header.Epoch == epoch {
		return refs[end-1].header.Sequence
	}
	return 0
}

// removeLaneRangeLocked drops records[priority][lo:hi]. It moves the shorter side
// of the lane, so retiring an acknowledged prefix costs the removed records only.
// Vacated slots are cleared so the removed refs and their segments can be collected.
func (s *Spool) removeLaneRangeLocked(priority fleetagent.DeliveryPriority, lo, hi int) {
	refs := s.records[priority]
	if lo >= hi {
		return
	}
	removed := hi - lo
	switch {
	case lo <= len(refs)-hi:
		// Shift the records before the range right, then drop the vacated front.
		copy(refs[removed:hi], refs[:lo])
		clear(refs[:removed])
		s.records[priority] = refs[removed:]
		s.recordWork += uint64(removed + lo)
	default:
		copy(refs[lo:], refs[hi:])
		tail := len(refs) - removed
		clear(refs[tail:])
		s.records[priority] = refs[:tail]
		s.recordWork += uint64(removed + len(refs) - hi)
	}
}

// segmentRangeLocked returns the contiguous index range of target's records in its
// lane. A segment holds consecutive sequences of one epoch starting at target.start,
// so its records sit together in the sorted lane. ok is false when the range does
// not account for every live record, and the caller must fall back to a full scan.
func (s *Spool) segmentRangeLocked(target *segment) (lo, hi int, ok bool) {
	refs := s.records[target.priority]
	lo = sort.Search(len(refs), func(i int) bool {
		h := refs[i].header
		return h.Epoch > target.epoch || (h.Epoch == target.epoch && h.Sequence >= target.start)
	})
	hi = lo
	for hi < len(refs) && refs[hi].segment == target {
		hi++
	}
	s.recordWork += uint64(hi - lo)
	return lo, hi, hi-lo == target.live
}
