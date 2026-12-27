package main

import (
	"context"

	"github.com/KKloudTarus/synapse-ce/internal/domain/advisory"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

// advisoryOutcomes records which deliveries a bulk ingest persisted and which the writer skipped as
// conflicting. The materializing writer skips a conflicting record and still returns success, so the
// feed's delivery counts alone cannot say which revision of an advisory is current: when revision A was
// persisted and a later revision B was skipped, B was delivered but A stays current. Revisions are those of
// one source document, because several documents can describe one advisory id.
//
// Only a CSAF import reports these outcomes, so only it keeps the maps. Every other feed streams
// with scalar totals: its maps stay nil and its state does not grow with the number of distinct ids.
type advisoryOutcomes struct {
	persisted        int
	skipped          int
	accepted         map[documentAdvisory]bool // persisted deliveries still current in this run; nil unless tracking ids
	lastSkipped      map[documentAdvisory]bool // whether the latest delivery in this run was skipped; nil unless tracking ids
	pendingSkip      bool
	pendingDisplaced *advisory.DisplacedObservation
	displaced        int
	sourceID         string
}

// documentAdvisory names what one document says about an advisory id.
type documentAdvisory struct{ id, document string }

// newAdvisoryOutcomes returns a recorder. trackIDs keeps the per-id state that finalSkipped reads; pass it
// only for a feed whose summary reports per-id outcomes.
func newAdvisoryOutcomes(trackIDs bool) *advisoryOutcomes {
	if !trackIDs {
		return &advisoryOutcomes{}
	}
	return &advisoryOutcomes{accepted: map[documentAdvisory]bool{}, lastSkipped: map[documentAdvisory]bool{}}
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
	if !o.tracksIDs() || d.SourceID != o.sourceID {
		return
	}
	delete(o.accepted, documentAdvisory{id: d.RecordID})
	for _, part := range d.Advisory.Documents {
		delete(o.accepted, documentAdvisory{id: d.RecordID, document: part.Document})
	}
}

func (o *advisoryOutcomes) record(a advisory.Advisory, skipped bool) {
	if skipped {
		o.skipped++
	} else {
		o.persisted++
	}
	if !o.tracksIDs() {
		return
	}
	key := documentAdvisory{id: a.ID, document: a.Document}
	o.lastSkipped[key] = skipped
	if !skipped {
		o.accepted[key] = true
	}
}

// A successful retraction ends the current contribution and its conflict, but
// is not a delivery. Keep the totals for the revisions already delivered.
func (o *advisoryOutcomes) recordRetraction(id, document string) {
	if o.pendingDisplaced != nil {
		o.recordDisplacement(o.pendingDisplaced)
		o.pendingDisplaced = nil
	}
	if o.pendingSkip {
		o.pendingSkip = false
		return
	}
	key := documentAdvisory{id: id, document: document}
	delete(o.accepted, key)
	delete(o.lastSkipped, key)
}

// finalSkipped counts the advisories of a document whose last delivered revision was skipped, split by whether an
// earlier revision of the same one was persisted in this run and remains current or none remains current. It reports zero for a
// recorder that does not track ids.
func (o *advisoryOutcomes) finalSkipped() (keptEarlier, noneAccepted int) {
	for key, skipped := range o.lastSkipped {
		if !skipped {
			continue
		}
		if o.accepted[key] {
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
	w.outcomes.record(a, w.outcomes.pendingSkip)
	w.outcomes.pendingSkip = false
	w.outcomes.pendingDisplaced = nil
	return nil
}
