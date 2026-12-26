package main

import (
	"context"

	"github.com/KKloudTarus/synapse-ce/internal/domain/advisory"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

// advisoryOutcomes records which deliveries a bulk ingest persisted and which the writer skipped as
// conflicting. The materializing writer skips a conflicting record and still returns success, so the
// feed's delivery counts alone cannot say which revision of an id is current: when revision A was
// persisted and a later revision B was skipped, B was delivered but A stays current.
//
// Only a CSAF import reports per-id outcomes, so only it keeps the per-id maps. Every other feed streams
// with scalar totals: its maps stay nil and its state does not grow with the number of distinct ids.
type advisoryOutcomes struct {
	persisted        int
	skipped          int
	accepted         map[string]bool // ids with a persisted delivery still current in this run; nil unless tracking ids
	lastSkipped      map[string]bool // ids whose latest delivery in this run was skipped; nil unless tracking ids
	pendingSkip      bool
	pendingDisplaced *advisory.DisplacedObservation
	displaced        int
	sourceID         string
}

// newAdvisoryOutcomes returns a recorder. trackIDs keeps the per-id state that finalSkipped reads; pass it
// only for a feed whose summary reports per-id outcomes.
func newAdvisoryOutcomes(trackIDs bool) *advisoryOutcomes {
	if !trackIDs {
		return &advisoryOutcomes{}
	}
	return &advisoryOutcomes{accepted: map[string]bool{}, lastSkipped: map[string]bool{}}
}

func (o *advisoryOutcomes) tracksIDs() bool { return o.lastSkipped != nil }

// markSkipped is called from the writer's skip callback while an Upsert is in progress.
func (o *advisoryOutcomes) markSkipped() {
	o.pendingSkip = true
	o.pendingDisplaced = nil
}

// markDisplaced identifies a previously stored record displaced by the current delivery.
func (o *advisoryOutcomes) markDisplaced(d *advisory.DisplacedObservation) {
	o.pendingDisplaced = d
}

func (o *advisoryOutcomes) recordDisplacement(d *advisory.DisplacedObservation) {
	o.displaced++
	if o.tracksIDs() && d.SourceID == o.sourceID && o.accepted[d.RecordID] {
		delete(o.accepted, d.RecordID)
	}
}

func (o *advisoryOutcomes) record(id string, skipped bool) {
	if skipped {
		o.skipped++
	} else {
		o.persisted++
	}
	if !o.tracksIDs() {
		return
	}
	if skipped {
		o.lastSkipped[id] = true
		return
	}
	o.accepted[id] = true
	o.lastSkipped[id] = false
}

// finalSkipped counts the ids whose last delivered revision was skipped, split by whether an earlier
// revision of the same id was persisted in this run and remains current or none remains current. It reports zero for a
// recorder that does not track ids.
func (o *advisoryOutcomes) finalSkipped() (keptEarlier, noneAccepted int) {
	for id, skipped := range o.lastSkipped {
		if !skipped {
			continue
		}
		if o.accepted[id] {
			keptEarlier++
		} else {
			noneAccepted++
		}
	}
	return keptEarlier, noneAccepted
}

// outcomeRecordingWriter wraps the bulk writer and records each delivery's outcome. Ingest calls Upsert
// sequentially, so the skip flag set by the inner writer's callback belongs to the current delivery.
type outcomeRecordingWriter struct {
	inner    ports.AdvisoryWriter
	outcomes *advisoryOutcomes
}

var _ ports.AdvisoryWriter = outcomeRecordingWriter{}

func (w outcomeRecordingWriter) Upsert(ctx context.Context, a advisory.Advisory) error {
	w.outcomes.pendingSkip = false
	w.outcomes.pendingDisplaced = nil
	if err := w.inner.Upsert(ctx, a); err != nil {
		return err
	}
	if w.outcomes.pendingDisplaced != nil {
		w.outcomes.recordDisplacement(w.outcomes.pendingDisplaced)
	}
	w.outcomes.record(a.ID, w.outcomes.pendingSkip)
	w.outcomes.pendingSkip = false
	w.outcomes.pendingDisplaced = nil
	return nil
}
