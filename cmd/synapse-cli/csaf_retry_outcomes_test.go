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
	o.recordRetraction(id, "A", false)
	if err := (outcomeRecordingWriter{inner: displacingWriter{outcomes: o}, outcomes: o}).retryRefused(t.Context()); err != nil || o.displaced != 1 {
		t.Fatalf("stale retraction replayed a displaced document: displaced=%d err=%v", o.displaced, err)
	}
	o.recordRetraction(id, "A", true)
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

type aliasReleaseWriter struct {
	outcomes *advisoryOutcomes
	released bool
	attempts int
}

func (w *aliasReleaseWriter) Upsert(_ context.Context, a advisory.Advisory) error {
	w.attempts++
	if a.Document == "B" {
		w.released = true
	} else if !w.released {
		w.outcomes.markSkipped()
	}
	return nil
}

func TestRetryAfterLaterDocumentReleasesAlias(t *testing.T) {
	o := newAdvisoryOutcomes(true)
	for _, id := range []string{"A", "B"} {
		o.record(advisory.Advisory{ID: id, Document: id}, true)
	}
	inner := &aliasReleaseWriter{outcomes: o}
	w := outcomeRecordingWriter{inner: inner, outcomes: o}
	if err := w.retryRefused(t.Context()); err != nil {
		t.Fatal(err)
	}
	if kept, none := o.finalSkipped(); kept+none != 0 || o.skipped != 0 || o.persisted != 2 || inner.attempts != 3 {
		t.Fatalf("persisted=%d skipped=%d unresolved=%d attempts=%d", o.persisted, o.skipped, kept+none, inner.attempts)
	}
}

func TestCSAFStaleOmissionCancelsObsoleteRetry(t *testing.T) {
	const id = "CVE-2099-0002"
	o := newAdvisoryOutcomes(true)
	for _, doc := range []string{"A", "B"} {
		o.record(advisory.Advisory{ID: id, Document: doc}, true)
	}
	// A concurrent revision of A made its omission stale. The alias is now
	// free, but only B can be retried without overwriting a newer listing.
	o.recordRetraction(id, "A", false)
	inner := &aliasReleaseWriter{outcomes: o, released: true}
	w := outcomeRecordingWriter{inner: inner, outcomes: o}
	if err := w.retryRefused(t.Context()); err != nil {
		t.Fatal(err)
	}
	if inner.attempts != 1 || !o.accepted[documentAdvisory{id: id, document: "B"}] || o.skipped != 1 || o.persisted != 1 {
		t.Fatalf("attempts=%d accepted=%v skipped=%d persisted=%d", inner.attempts, o.accepted, o.skipped, o.persisted)
	}
}

func TestCSAFIncompleteConflictStaysQuarantined(t *testing.T) {
	o := newAdvisoryOutcomes(true)
	o.record(advisory.Advisory{ID: "CVE-2099-0001", Document: "A", DocumentIncomplete: &advisory.IncompleteDocument{}}, true)
	o.record(advisory.Advisory{ID: "CVE-2099-0002", Document: "B"}, true)
	inner := &aliasReleaseWriter{outcomes: o}
	w := outcomeRecordingWriter{inner: inner, outcomes: o}
	if err := w.retryRefused(t.Context()); err != nil {
		t.Fatal(err)
	}
	if kept, none := o.finalSkipped(); kept != 0 || none != 1 || o.skipped != 1 || o.persisted != 1 || inner.attempts != 1 {
		t.Fatalf("persisted=%d skipped=%d unresolved=%d attempts=%d", o.persisted, o.skipped, kept+none, inner.attempts)
	}
}
