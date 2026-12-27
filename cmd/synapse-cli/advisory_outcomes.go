package main

import (
	"cmp"
	"context"
	"maps"
	"slices"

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
	accepted         map[documentAdvisory]bool            // persisted deliveries still current in this run; nil unless tracking ids
	lastSkipped      map[documentAdvisory]bool            // whether the latest delivery in this run was skipped; nil unless tracking ids
	refused          map[documentAdvisory]refusedAdvisory // the latest deliveries that were skipped or displaced; nil unless tracking ids
	retrying         bool
	pendingSkip      bool
	pendingDisplaced *advisory.DisplacedObservation
	displaced        int
	sourceID         string
}

// documentAdvisory names what one document says about an advisory id.
type documentAdvisory struct{ id, document string }

// refusedAdvisory is the latest delivery that has no effect at the moment, with how often the ones of its key were skipped.
// A displaced one was accepted before.
type refusedAdvisory struct {
	advisory  advisory.Advisory
	skipped   int
	displaced bool
}

// newAdvisoryOutcomes returns a recorder. trackIDs keeps the per-id state that finalSkipped reads; pass it
// only for a feed whose summary reports per-id outcomes.
func newAdvisoryOutcomes(trackIDs bool) *advisoryOutcomes {
	if !trackIDs {
		return &advisoryOutcomes{}
	}
	return &advisoryOutcomes{accepted: map[documentAdvisory]bool{}, lastSkipped: map[documentAdvisory]bool{}, refused: map[documentAdvisory]refusedAdvisory{}}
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
	for _, part := range d.Contributions() {
		key := documentAdvisory{id: d.RecordID, document: part.Document}
		delete(o.accepted, key)
		refused, newer := o.refused[key]
		if !newer {
			refused.advisory = *part.Advisory
		}
		refused.displaced = true
		o.refused[key] = refused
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
	if skipped {
		earlier := o.refused[key]
		o.refused[key] = refusedAdvisory{advisory: a, skipped: earlier.skipped + 1, displaced: earlier.displaced}
		return
	}
	o.accepted[key] = true
	delete(o.refused, key)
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
	delete(o.refused, key)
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

// retryRefused delivers the records again that the writer refused last or that were displaced. A later document can have removed what they were
// in conflict with, for example when a revision replaces one CVE with another that has the same aliases. The outcome of
// the second delivery replaces the one of the first.
func (w outcomeRecordingWriter) retryRefused(ctx context.Context) error {
	keys := slices.SortedFunc(maps.Keys(w.outcomes.refused), func(a, b documentAdvisory) int {
		return cmp.Or(cmp.Compare(a.id, b.id), cmp.Compare(a.document, b.document))
	})
	w.outcomes.retrying = true
	defer func() { w.outcomes.retrying = false }()
	restored := map[string]bool{}
	for _, key := range keys {
		refused := w.outcomes.refused[key]
		persisted := w.outcomes.persisted
		if err := w.Upsert(ctx, refused.advisory); err != nil {
			return err
		}
		if w.outcomes.persisted == persisted { // skipped again, which is counted
			w.outcomes.skipped--
			if refused.skipped == 0 {
				delete(w.outcomes.lastSkipped, key)
			}
			continue
		}
		w.outcomes.skipped -= refused.skipped
		if refused.skipped == 0 {
			w.outcomes.persisted--
		}
		if refused.displaced && !restored[key.id] {
			w.outcomes.displaced--
			restored[key.id] = true
		}
	}
	return nil
}
