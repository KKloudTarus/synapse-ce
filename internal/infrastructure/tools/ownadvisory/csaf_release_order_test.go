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

func TestSignedRevisionChecksAllStoredSpellings(t *testing.T) {
	const doc, cve, legacy = `"n" "r"`, "CVE-2099-0001", "cve-2099-0001"
	for _, day := range []int{15, 26} {
		for _, other := range []int{1, 28} {
			records := recordsOf(doc, 25, cve)
			records[doc][0].Verified = true
			records[doc] = append(records[doc], recordsOf(doc, other, legacy)[doc]...)
			data := []byte(revisionDocument("n", "r", day, cve))
			items, err := ParseCSAF(data)
			if err != nil {
				t.Fatal(err)
			}
			listed, _, _ := NewCSAFRevisions(advisory.DocumentRecords{doc: slices.Clone(records[doc])}).PrepareRevision(data, items, true)
			want := 0
			if day > 25 {
				want = 2
			}
			if len(listed) != want {
				t.Errorf("day %d, legacy day %d: listed %d, want %d", day, other, len(listed), want)
			}
			_, _, omitted := NewCSAFRevisions(records).PrepareRevision([]byte(revisionDocument("n", "r", day)), nil, true)
			if day < 25 && len(omitted) > 0 {
				t.Errorf("day %d, legacy day %d: omitted %v", day, other, omitted)
			}
		}
	}
}

func TestUnsignedListingReplacesSignedWithholding(t *testing.T) {
	const doc, cve = `"n" "r"`, "CVE-2099-0001"
	records := recordsOf(doc, 25, cve)
	records[doc][0].Verified = true
	data := []byte(strings.Replace(revisionDocument("n", "r", 28, cve), `"cve":`, `"Documents":[{"Document":"D","SignatureVerified":true,"SignedBefore":"2099-01-01T00:00:00Z"}],"cve":`, 1))
	items, err := ParseCSAF(data)
	if err != nil || len(items) != 1 || len(items[0].Documents) != 0 {
		t.Fatalf("unexpected provider metadata: %+v, %v", items, err)
	}
	listed, _, _ := NewCSAFRevisions(records).PrepareRevision(data, items, false)
	if len(listed) != 1 {
		t.Fatal("missing unsigned listing")
	}
	// The only signed contribution was withheld. Acceptance clears that row.
	accepted := advisory.JoinObservation(advisory.Observation{}, advisory.Observation{Advisory: listed[0]})
	current := advisory.DocumentRecords{}
	current.Add(cve, accepted.Advisory, false)
	if len(current[doc]) != 1 || current[doc][0].Verified || !current[doc][0].SignedBefore.Equal(time.Date(2019, 1, 25, 0, 0, 0, 0, time.UTC)) {
		t.Fatalf("accepted: %+v", current)
	}
}

// A verified document with no usable date may supply content but cannot reset
// a previously verified release or make the undated content removable by omission.
func TestSignedUndatedListingKeepsPriorRelease(t *testing.T) {
	const doc, cve = `"n" "r"`, "CVE-2099-0001"
	records := recordsOf(doc, 25, cve)
	records[doc][0].Verified = true
	signed := records[doc][0].Released
	tracker := NewCSAFRevisions(records)
	data := []byte(strings.Replace(revisionDocument("n", "r", 1, cve), `"current_release_date":"2019-01-01T00:00:00Z",`, "", 1))
	items, err := ParseCSAF(data)
	if err != nil || len(items) != 1 || !items[0].DocumentReleased.IsZero() {
		t.Fatalf("undated items=%+v err=%v", items, err)
	}
	listed, _, _ := tracker.PrepareRevision(data, items, true)
	if len(listed) != 1 {
		t.Fatal("missing undated listing")
	}
	accepted := advisory.JoinObservation(advisory.Observation{}, advisory.Observation{Advisory: listed[0], SignatureVerified: true})
	stored := func(a advisory.Advisory, withheld bool) advisory.DocumentRecords {
		out := advisory.DocumentRecords{}
		out.Add(cve, a, withheld)
		return out
	}
	for name, previous := range map[string]advisory.DocumentRecords{
		"tracking": tracker.Records(),
		"accepted": stored(accepted.Advisory, false),
		"withheld": stored(listed[0], true),
	} {
		t.Run(name, func(t *testing.T) {
			if len(previous[doc]) != 1 {
				t.Fatalf("missing record: %+v", previous)
			}
			record := previous[doc][0]
			if !record.Verified || !record.Released.IsZero() || !record.SignedRelease().Equal(signed) {
				t.Errorf("undated revision lost prior signature: %+v", record)
			}
			restarted := NewCSAFRevisions(previous)
			replay := []byte(revisionDocument("n", "r", 15, cve))
			items, err := ParseCSAF(replay)
			if err != nil {
				t.Fatal(err)
			}
			if got, _, _ := restarted.PrepareRevision(replay, items, true); len(got) != 0 {
				t.Error("accepted older signed replay")
			}
			if _, _, omitted := restarted.PrepareRevision([]byte(revisionDocument("n", "r", 26)), nil, true); len(omitted) > 0 {
				t.Error("removed undated contribution")
			}
		})
	}
}

func TestOmissionMustFollowPriorSignedDate(t *testing.T) {
	const doc, cve = `"n" "r"`, "CVE-2099-0001"
	for _, day := range []int{15, 25, 26} {
		records := recordsOf(doc, 10, cve)
		records[doc][0].SignedBefore = time.Date(2019, 1, 25, 0, 0, 0, 0, time.UTC)
		_, _, omitted := NewCSAFRevisions(records).PrepareRevision([]byte(revisionDocument("n", "r", day)), nil, true)
		if (len(omitted) > 0) != (day > 25) {
			t.Errorf("day %d: omitted %v", day, omitted)
		}
	}
}
