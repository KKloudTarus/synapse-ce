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
type advisoryOutcomes struct {
	persisted   int
	skipped     int
	accepted    map[string]bool // ids with at least one persisted delivery in this run
	lastSkipped map[string]bool // ids whose latest delivery in this run was skipped
	pendingSkip bool
}

func newAdvisoryOutcomes() *advisoryOutcomes {
	return &advisoryOutcomes{accepted: map[string]bool{}, lastSkipped: map[string]bool{}}
}

// markSkipped is called from the writer's skip callback while an Upsert is in progress.
func (o *advisoryOutcomes) markSkipped() { o.pendingSkip = true }

func (o *advisoryOutcomes) record(id string, skipped bool) {
	if skipped {
		o.skipped++
		o.lastSkipped[id] = true
		return
	}
	o.persisted++
	o.accepted[id] = true
	o.lastSkipped[id] = false
}

// finalSkipped counts the ids whose last delivered revision was skipped, split by whether an earlier
// revision of the same id was persisted in this run (and stays current) or none was.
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
	if err := w.inner.Upsert(ctx, a); err != nil {
		return err
	}
	w.outcomes.record(a.ID, w.outcomes.pendingSkip)
	w.outcomes.pendingSkip = false
	return nil
}
