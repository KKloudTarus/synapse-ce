package advisory

import (
	"testing"
	"time"
)

func TestJoinUndatedSignedDocument(t *testing.T) {
	first := fromDocument("D")
	first.DocumentReleased = time.Date(2019, 1, 25, 0, 0, 0, 0, time.UTC)
	previous := JoinObservation(Observation{}, Observation{Advisory: first, SignatureVerified: true})
	next := JoinObservation(previous, Observation{Advisory: fromDocument("D"), SignatureVerified: true})
	part := stored(t, next.Advisory).Documents[0]
	if !next.SignatureVerified || !part.SignatureVerified || !part.Released.IsZero() || !part.SignedBefore.Equal(first.DocumentReleased) {
		t.Fatalf("undated signed part after storage: %+v", part)
	}
}

func TestUndatedBareListingIsNotAnOmission(t *testing.T) {
	day := time.Date(2019, 1, 25, 0, 0, 0, 0, time.UTC)
	a := Advisory{ID: "CVE-2099-0001", Documents: []DocumentAdvisory{{Document: "D", SignedBefore: day, SignatureVerified: true}}}
	records := DocumentRecords{}
	records.Add(a.ID, a, false)
	if len(records["D"]) != 1 || records["D"][0].Retracted || !records["D"][0].SignedRelease().Equal(day) {
		t.Fatalf("bare listing: %+v", records)
	}
}

// The stored row can change after the stream planned its omission. Recheck
// both dates, including a signed contribution subsequently folded into this row.
func TestBlocksOmissionWithPriorSignedRelease(t *testing.T) {
	day := func(n int) time.Time { return time.Date(2019, 1, n, 0, 0, 0, 0, time.UTC) }
	stored := Advisory{ID: "CVE-2099-0001", Summary: "listed", Documents: []DocumentAdvisory{{Document: "D", Released: day(10), SignedBefore: day(25)}}}
	for _, held := range []bool{true, false} {
		for _, n := range []int{15, 25, 26} {
			incoming := Advisory{ID: stored.ID, Document: "D", DocumentOmission: true, DocumentReleased: day(n)}
			if got := stored.BlocksOmission(incoming, held); got != (n <= 25) {
				t.Errorf("day %d withheld=%v blocked=%v", n, held, got)
			}
		}
	}
}
