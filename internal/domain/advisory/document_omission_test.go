package advisory

import (
	"testing"
	"time"
)

func TestUnsignedOmissionDoesNotDateLaterListings(t *testing.T) {
	first := time.Date(2019, 1, 1, 0, 0, 0, 0, time.UTC)
	later := first.Add(time.Hour)
	listing := Observation{Advisory: Advisory{ID: "CVE-2019-0001", Document: "A", DocumentReleased: first, Summary: "listed"}}
	removal := Observation{Advisory: Advisory{ID: listing.Advisory.ID, Document: "A", DocumentReleased: later, DocumentOmission: true}}
	empty := JoinObservation(JoinObservation(Observation{}, listing), removal)
	if got := empty.Advisory.Documents[0].Released; !got.IsZero() {
		t.Errorf("unsigned omission persisted %v", got)
	}
	// Older writers left the date on an empty, unsigned placeholder.
	empty.Advisory.Documents[0].Released = later
	if got := JoinObservation(empty, listing).Advisory.Documents[0].Released; !got.Equal(first) {
		t.Errorf("restored listing inherited %v", got)
	}
	removal.SignatureVerified = true
	signed := JoinObservation(Observation{}, removal)
	if part := signed.Advisory.Documents[0]; !part.Released.Equal(later) || !part.SignatureVerified {
		t.Errorf("lost signed omission: %+v", part)
	}
}

func TestVerifiedDocumentDoesNotInheritUnsignedRelease(t *testing.T) {
	d9 := time.Date(2019, 1, 9, 0, 0, 0, 0, time.UTC)
	listing := Advisory{ID: "CVE-2019-0001", Document: "A", DocumentReleased: d9.Add(24 * time.Hour), Summary: "unsigned"}
	previous := stored(t, JoinDocuments(Advisory{}, listing))
	signed := Advisory{ID: listing.ID, Document: "A", Summary: "verified", Documents: []DocumentAdvisory{{Document: "A", Released: d9, SignatureVerified: true}}}
	got := JoinDocuments(previous, signed)
	if part := got.Documents[0]; !part.SignatureVerified || !part.Released.Equal(d9) {
		t.Fatalf("verified part = %+v", part)
	}
}
