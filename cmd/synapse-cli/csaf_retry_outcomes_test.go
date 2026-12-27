package main

import (
	"context"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/domain/advisory"
)

func TestCSAFDisplacementNeedsEveryDocumentResolved(t *testing.T) {
	const id = "CVE-2099-0002"
	o := newAdvisoryOutcomes(true)
	o.sourceID = "feed"
	var parts []advisory.DocumentAdvisory
	for _, doc := range []string{"A", "B"} {
		item := advisory.Advisory{ID: id, Document: doc, Summary: doc}
		o.record(item, false)
		parts = append(parts, advisory.DocumentAdvisory{Document: doc, Advisory: &item})
	}
	o.recordDisplacement(&advisory.DisplacedObservation{SourceID: "feed", RecordID: id, Advisory: advisory.Advisory{Documents: parts}})
	w := outcomeRecordingWriter{inner: displacingWriter{reject: map[string]bool{"A": true}, outcomes: o}, outcomes: o}
	if err := w.retryRefused(context.Background()); err != nil {
		t.Fatal(err)
	}
	if o.displaced != 1 || o.persisted != 2 || o.skipped != 0 || !o.accepted[documentAdvisory{id: id, document: "B"}] {
		t.Errorf("partial restoration: displaced=%d persisted=%d skipped=%d accepted=%v", o.displaced, o.persisted, o.skipped, o.accepted)
	}
	o.recordRetraction(id, "A")
	if o.displaced != 0 {
		t.Errorf("displaced after the remaining document withdrew its contribution: %d", o.displaced)
	}
}

func TestCSAFAcceptedRetryReplacesOnlyLatestSkip(t *testing.T) {
	o := newAdvisoryOutcomes(true)
	for _, version := range []string{"first", "second"} {
		o.record(advisory.Advisory{ID: "CVE-2099-0002", Document: "A", Summary: version}, true)
	}
	w := outcomeRecordingWriter{inner: displacingWriter{outcomes: o}, outcomes: o}
	if err := w.retryRefused(context.Background()); err != nil {
		t.Fatal(err)
	}
	if kept, none := o.finalSkipped(); kept != 0 || none != 0 || o.persisted != 1 || o.skipped != 1 {
		t.Fatalf("persisted=%d skipped=%d final skipped=%d", o.persisted, o.skipped, kept+none)
	}
}
