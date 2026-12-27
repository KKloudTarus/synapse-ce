package ownadvisory

import (
	"context"
	"fmt"
	"github.com/KKloudTarus/synapse-ce/internal/domain/advisory"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestCSAFCarriesFractionalReleaseThroughDeduplication(t *testing.T) {
	dir := t.TempDir()
	for i, n := range []int{1, 2, 2} {
		data := strings.Replace(revisionDocument("n", "r", 1, "CVE-2099-0001"), "00:00:00Z", fmt.Sprintf("00:00:00.%09dZ", n), 1)
		writeFile(t, dir, fmt.Sprintf("%d.json", i), data)
	}
	var got []int
	_, err := NewCSAFDirFeed(dir).Each(context.Background(), func(a advisory.Advisory) error {
		got = append(got, a.DocumentReleased.Nanosecond())
		return nil
	})
	if err != nil || !slices.Equal(got, []int{1, 2}) {
		t.Fatalf("nanoseconds=%v err=%v", got, err)
	}
}
func TestCSAFRejectsFutureRelease(t *testing.T) {
	var doc csafDocument
	now := time.Date(2019, 1, 1, 0, 0, 0, 0, time.UTC)
	doc.Tracking.CurrentReleaseDate = now.Add(time.Second).Format(time.RFC3339)
	if !doc.released(now).IsZero() {
		t.Fatal("future revision accepted")
	}
}

// A source got a signature key after an unsigned document was stored. Its later date does not count against signed
// revisions, so the next one can omit the CVE.
func TestSignedRevisionIgnoresAnUnsignedDate(t *testing.T) {
	const cve = "CVE-2099-0001"
	for _, verified := range []bool{true, false} {
		revisions := NewCSAFRevisions(recordsOf(`"n" "r"`, 20, cve))
		data := []byte(revisionDocument("n", "r", 10, cve))
		items, err := ParseCSAF(data)
		if err != nil {
			t.Fatal(err)
		}
		if listed, _, _ := revisions.PrepareRevision(data, items, verified); len(listed) != 1 {
			t.Errorf("verified=%v: listed %+v", verified, listed)
		}
		if _, _, omitted := revisions.PrepareRevision([]byte(revisionDocument("n", "r", 15)), nil, verified); (len(omitted) == 1) != verified {
			t.Errorf("verified=%v: omitted %v", verified, omitted)
		}
	}
}

// A signed revision is left out if a newer signed one contributed, also if a later one without a signature is withheld.
func TestSignedRevisionBehindAWithheldOne(t *testing.T) {
	const cve = "CVE-2099-0001"
	for day, want := range map[int]int{15: 0, 26: 1} {
		records := recordsOf(`"n" "r"`, 25, cve)
		records[`"n" "r"`][0].Verified = true
		records[`"n" "r"`] = append(records[`"n" "r"`], recordsOf(`"n" "r"`, 28, cve)[`"n" "r"`]...)
		data := []byte(revisionDocument("n", "r", day, cve))
		items, err := ParseCSAF(data)
		if err != nil {
			t.Fatal(err)
		}
		if listed, _, _ := NewCSAFRevisions(records.Sorted()).PrepareRevision(data, items, true); len(listed) != want {
			t.Errorf("day %d: listed %+v, want %d", day, listed, want)
		}
	}
}
