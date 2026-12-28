package main

import (
	"cmp"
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
	invalid          int                                  // malformed deliveries are never retried
	accepted         map[documentAdvisory]bool            // persisted deliveries still current in this run; nil unless tracking ids
	lastSkipped      map[documentAdvisory]bool            // whether the latest delivery in this run was skipped; nil unless tracking ids
	refused          map[documentAdvisory]refusedAdvisory // the latest deliveries that were skipped or displaced; nil unless tracking ids
	displacedParts   map[string]int                       // unresolved documents of each displaced record in this source
	retrying         bool
	pendingSkip      bool
	pendingDisplaced *advisory.DisplacedObservation
	displaced        int
	sourceID         string
}

// documentAdvisory names what one document says about an advisory id.
type documentAdvisory struct{ id, document string }

// refusedAdvisory keeps the latest delivery to retry for a document and ID.
// A displaced one was accepted before.
type refusedAdvisory struct {
	advisory  advisory.Advisory
	displaced bool
	stale     bool // retain unresolved displacement accounting without replaying an obsolete listing
}

// newAdvisoryOutcomes returns a recorder. trackIDs keeps the per-id state that finalSkipped reads; pass it
// only for a feed whose summary reports per-id outcomes.
func newAdvisoryOutcomes(trackIDs bool) *advisoryOutcomes {
	if !trackIDs {
		return &advisoryOutcomes{}
	}
	return &advisoryOutcomes{accepted: map[documentAdvisory]bool{}, lastSkipped: map[documentAdvisory]bool{}, refused: map[documentAdvisory]refusedAdvisory{}, displacedParts: map[string]int{}}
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
	if !o.tracksIDs() || d.SourceID != o.sourceID {
		o.displaced++
		return
	}
	if o.displacedParts[d.RecordID] == 0 {
		o.displaced++
	}
	delete(o.accepted, documentAdvisory{id: d.RecordID})
	for _, part := range d.Contributions() {
		key := documentAdvisory{id: d.RecordID, document: part.Document}
		delete(o.accepted, key)
		refused, newer := o.refused[key]
		if !newer || refused.stale {
			refused.stale = false
			refused.advisory = *part.Advisory
		}
		if !refused.displaced {
			o.displacedParts[d.RecordID]++
		}
		refused.displaced = true
		o.refused[key] = refused
	}
}

// A displaced record is resolved only after every contribution has been
// restored or withdrawn. Some documents can still conflict after a retry.
func (o *advisoryOutcomes) resolve(key documentAdvisory) {
	if o.refused[key].displaced {
		o.displacedParts[key.id]--
		if o.displacedParts[key.id] == 0 {
			delete(o.displacedParts, key.id)
			o.displaced--
		}
	}
	delete(o.refused, key)
}

func (o *advisoryOutcomes) record(a advisory.Advisory, skipped bool) {
	key := documentAdvisory{id: a.ID, document: a.Document}
	if o.retrying {
		// Only the latest delivery is retried. A displaced delivery was
		// counted as persisted when it was first accepted.
		if skipped {
			return
		}
		if o.lastSkipped[key] {
			o.skipped--
			o.persisted++
		}
	} else if skipped {
		o.skipped++
	} else {
		o.persisted++
	}
	if !o.tracksIDs() {
		return
	}
	o.lastSkipped[key] = skipped
	if skipped {
		o.refused[key] = refusedAdvisory{advisory: a, displaced: o.refused[key].displaced}
		return
	}
	o.accepted[key] = true
	o.resolve(key)
}

// A successful retraction ends the current contribution and its conflict, but
// is not a delivery. Keep the totals for the revisions already delivered.
func (o *advisoryOutcomes) recordRetraction(id, document string, applied bool) {
	if !applied {
		// The store has already advanced. Do not retry an earlier refusal
		// over the newer revision or count this no-op as a resolution.
		key := documentAdvisory{id: id, document: document}
		if o.refused[key].displaced {
			o.refused[key] = refusedAdvisory{displaced: true, stale: true}
		} else {
			delete(o.refused, key)
		}
		return
	}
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
	o.resolve(key)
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
	invalidBefore := w.outcomes.invalid
	if err := w.inner.Upsert(ctx, a); err != nil {
		return err
	}
	// A malformed delivery cannot replace a valid retry for the same key.
	if w.outcomes.invalid != invalidBefore {
		return nil
	}
	if w.outcomes.pendingDisplaced != nil {
		w.outcomes.recordDisplacement(w.outcomes.pendingDisplaced)
	}
	w.outcomes.record(a, w.outcomes.pendingSkip)
	w.outcomes.pendingSkip = false
	w.outcomes.pendingDisplaced = nil
	return nil
}

// Retry only the latest refused revision. A successful retry replaces its original outcome.
func (w outcomeRecordingWriter) retryRefused(ctx context.Context) error {
	w.outcomes.retrying = true
	defer func() { w.outcomes.retrying = false }()
	return advisory.RetryRefused(w.outcomes.refused, func(a, b documentAdvisory) int {
		return cmp.Or(cmp.Compare(a.id, b.id), cmp.Compare(a.document, b.document))
	}, func(_ documentAdvisory, r refusedAdvisory) error {
		// Retrying an incomplete revision against its own quarantine
		// would count the same refusal again as an invalid record.
		if r.stale || r.advisory.DocumentIncomplete != nil {
			return nil
		}
		return w.Upsert(ctx, r.advisory)
	})
}
