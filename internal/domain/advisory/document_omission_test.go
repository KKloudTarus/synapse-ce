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
