package advisory

import (
	"encoding/json"
	"reflect"
	"testing"
	"time"
)

func fromDocument(document string, affected ...AffectedPackage) Advisory {
	return Advisory{ID: "CVE-2099-0001", Document: document, Summary: document, Affected: affected}
}

func rhelPackage(release, name string, end ...Event) AffectedPackage {
	return AffectedPackage{Ecosystem: "Red Hat:" + release, Package: name,
		Ranges: []Range{{Type: "ECOSYSTEM", Events: append([]Event{{Introduced: "0"}}, end...)}}}
}

// stored returns an advisory as a store returns it, without the fields that are not kept.
func stored(t *testing.T, a Advisory) Advisory {
	t.Helper()
	data, err := json.Marshal(a)
	if err != nil {
		t.Fatal(err)
	}
	var out Advisory
	if err := json.Unmarshal(data, &out); err != nil {
		t.Fatal(err)
	}
	return out
}

func packageNames(a Advisory) []string {
	out := []string{}
	for _, affected := range a.Affected {
		out = append(out, affected.Ecosystem+"/"+affected.Package)
	}
	return out
}

func TestJoinDocumentsKeepsEveryDocumentInAnyOrder(t *testing.T) {
	documents := []Advisory{
		fromDocument("RHSA-1", rhelPackage("9.9", "kernel", Event{Fixed: "5.14.0-1.el9"})),
		fromDocument("RHSA-2", rhelPackage("10.3", "kernel", Event{Fixed: "6.12.0-1.el10"})),
		fromDocument("RHSA-3", rhelPackage("9.4", "kernel", Event{Fixed: "5.14.0-0.el9"})),
	}
	var first Advisory
	for i, order := range [][]int{{0, 1, 2}, {2, 1, 0}, {1, 2, 0, 1}} {
		var record Advisory
		for _, index := range order {
			record = stored(t, JoinDocuments(record, documents[index]))
		}
		if i == 0 {
			first = record
			if want := []string{"Red Hat:10.3/kernel", "Red Hat:9.4/kernel", "Red Hat:9.9/kernel"}; !reflect.DeepEqual(packageNames(record), want) {
				t.Fatalf("packages = %v, want %v", packageNames(record), want)
			}
		} else if !reflect.DeepEqual(record, first) {
			t.Errorf("order %v gives %+v, want %+v", order, record, first)
		}
	}
}

func TestJoinDocumentsReplacesARevision(t *testing.T) {
	record := JoinDocuments(Advisory{}, fromDocument("RHSA-1", rhelPackage("9.9", "kernel"), rhelPackage("9.9", "perf")))
	record = JoinDocuments(stored(t, record), fromDocument("RHSA-2", rhelPackage("10.3", "kernel")))
	record = JoinDocuments(stored(t, record), fromDocument("RHSA-1", rhelPackage("9.9", "kernel")))
	if want := []string{"Red Hat:10.3/kernel", "Red Hat:9.9/kernel"}; !reflect.DeepEqual(packageNames(record), want) {
		t.Fatalf("packages = %v, want %v", packageNames(record), want)
	}
}

func TestJoinDocumentsReplacesARecordWithoutDocuments(t *testing.T) {
	legacy := Advisory{ID: "CVE-2099-0001", Affected: []AffectedPackage{rhelPackage("8.8", "kernel")}}
	incoming := fromDocument("RHSA-1", rhelPackage("9.9", "kernel"))
	if got := packageNames(JoinDocuments(legacy, incoming)); !reflect.DeepEqual(got, []string{"Red Hat:9.9/kernel"}) {
		t.Errorf("packages = %v", got)
	}
	// A feed without documents replaces its record, as before.
	plain := Advisory{ID: "CVE-2099-0001", Affected: []AffectedPackage{rhelPackage("9.4", "kernel")}}
	if got := JoinDocuments(JoinDocuments(Advisory{}, incoming), plain); !reflect.DeepEqual(got, plain) {
		t.Errorf("record = %+v, want %+v", got, plain)
	}
}

func TestSingleDocumentIsNotStoredTwice(t *testing.T) {
	record := JoinDocuments(Advisory{}, fromDocument("RHSA-1", rhelPackage("9.9", "kernel")))
	if len(record.Documents) != 1 || record.Documents[0].Advisory != nil {
		t.Fatalf("documents = %+v, want only the name", record.Documents)
	}
}

func TestWithoutDocument(t *testing.T) {
	record := JoinDocuments(Advisory{}, fromDocument("RHSA-1", rhelPackage("9.9", "kernel")))
	if _, left := record.WithoutDocument("RHSA-1"); left {
		t.Error("the only document was removed and something is left")
	}
	record = stored(t, JoinDocuments(record, fromDocument("RHSA-2", rhelPackage("10.3", "kernel"))))
	rest, left := record.WithoutDocument("RHSA-1")
	if !left || !reflect.DeepEqual(packageNames(rest), []string{"Red Hat:10.3/kernel"}) || rest.Summary != "RHSA-2" {
		t.Errorf("rest = %+v, left = %v", rest, left)
	}
	if _, left := (Advisory{ID: "CVE-2099-0001"}).WithoutDocument("RHSA-1"); left {
		t.Error("a record without documents has something left")
	}
}

// A wrong or outdated document must not hide what another one reports, in either order.
func TestJoinDocumentsKeepsEveryRange(t *testing.T) {
	low := fromDocument("RHSA-1", rhelPackage("9.4", "kernel", Event{Fixed: "5.14.0-400.el9_4"}))
	high := fromDocument("RHSA-2", rhelPackage("9.4", "kernel", Event{Fixed: "5.14.0-427.el9_4"}))
	for _, order := range [][2]Advisory{{low, high}, {high, low}} {
		record := JoinDocuments(JoinDocuments(Advisory{}, order[0]), order[1])
		for version, want := range map[string]bool{"5.14.0-399.el9_4": true, "5.14.0-410.el9_4": true, "5.14.0-427.el9_4": false} {
			if got, _ := record.Match("Red Hat:9.4", "kernel", version, ""); got != want {
				t.Errorf("%s first: %s affected = %v, want %v", order[0].Document, version, got, want)
			}
		}
	}
}

func TestJoinObservationIsVerifiedOnlyWithEveryDocument(t *testing.T) {
	read := func(document string, verified bool) Observation {
		return Observation{Advisory: fromDocument(document, rhelPackage("9.4", document)), SignatureVerified: verified}
	}
	var record Observation
	for i, step := range []struct {
		incoming Observation
		want     bool
	}{
		{read("RHSA-1", false), false},
		{read("RHSA-2", true), false},
		{read("RHSA-1", true), true},
		{read("RHSA-2", false), false},
	} {
		record.Advisory = stored(t, record.Advisory)
		if record = JoinObservation(record, step.incoming); record.SignatureVerified != step.want {
			t.Errorf("step %d: verified = %v, want %v", i, record.SignatureVerified, step.want)
		}
	}
}

func TestContributionKeepsItsRelease(t *testing.T) {
	first, second := fromDocument("RHSA-1"), fromDocument("RHSA-2")
	first.DocumentReleased = time.Date(2099, 1, 1, 0, 0, 0, 0, time.UTC)
	joined := stored(t, JoinDocuments(stored(t, JoinDocuments(Advisory{}, first)), second))
	if len(joined.Documents) != 2 || !joined.Documents[0].Released.Equal(first.DocumentReleased) || !joined.Documents[1].Released.IsZero() {
		t.Errorf("documents = %+v", joined.Documents)
	}
}

func TestOlderRevisionDoesNotLowerTheRelease(t *testing.T) {
	day := func(n int) time.Time { return time.Date(2019, 1, n, 0, 0, 0, 0, time.UTC) }
	revision := func(released time.Time) Advisory {
		a := fromDocument("RHSA-1")
		a.DocumentReleased = released
		return a
	}
	for _, tc := range []struct{ stored, incoming, want time.Time }{
		{day(3), day(1), day(3)},
		{day(1), day(3), day(3)},
		{day(3), time.Time{}, time.Time{}}, // unknown age, so it is never retracted
		{time.Time{}, day(1), day(1)},
	} {
		joined := JoinDocuments(stored(t, JoinDocuments(Advisory{}, revision(tc.stored))), revision(tc.incoming))
		if got := joined.Documents[0].Released; len(joined.Documents) != 1 || !got.Equal(tc.want) {
			t.Errorf("%s then %s: released %s, want %s", tc.stored, tc.incoming, got, tc.want)
		}
	}
}

// The accepted and the withheld contribution to one record become one entry. The later release decides, with its signature.
func TestDocumentRecordsSorted(t *testing.T) {
	day := func(n int, verified bool) DocumentRecord {
		record := DocumentRecord{ID: "CVE-2099-0001", Verified: verified}
		if n > 0 {
			record.Released = time.Date(2099, 1, n, 0, 0, 0, 0, time.UTC)
		}
		return record
	}
	signed := func(n int, record DocumentRecord) DocumentRecord { // the signed revision of day n is older than record
		record.SignedBefore = day(n, true).Released
		return record
	}
	for _, tc := range []struct{ accepted, withheld, want DocumentRecord }{
		{day(1, true), day(2, true), day(2, true)},
		{day(1, false), day(2, true), day(2, true)},
		{day(1, true), day(2, false), signed(1, day(2, false))},
		{day(2, true), day(2, false), signed(2, day(2, false))},
		{day(2, true), day(2, true), day(2, true)},
		{day(0, false), day(2, true), signed(2, day(0, false))},
	} {
		for _, entries := range [][]DocumentRecord{{tc.accepted, tc.withheld}, {tc.withheld, tc.accepted}} {
			got := DocumentRecords{"D": append([]DocumentRecord{{ID: "CVE-2099-0002"}}, entries...)}.Sorted()["D"]
			if len(got) != 2 || got[0] != tc.want {
				t.Errorf("%+v: %+v, want %+v", entries, got, tc.want)
			}
		}
	}
}

// The date of an omission without a signature does not move to an older revision that lists the advisory. Otherwise the
// next revision that omits it, still older than that date, would be refused.
func TestOlderListingAfterAnOmission(t *testing.T) {
	day := func(n int) time.Time { return time.Date(2019, 1, n, 0, 0, 0, 0, time.UTC) }
	for _, tc := range []struct {
		name             string
		listed, verified bool // the stored revision of day 7
		incoming         bool // the signature of the one of day 3
		released         int
		joined           bool
	}{
		{name: "omission", released: 3},
		{name: "omission, then a signed listing", incoming: true, released: 3, joined: true},
		{name: "signed omission", verified: true, released: 7},
		{name: "listing", listed: true, released: 7},
		{name: "listing, then a signed one", listed: true, incoming: true, released: 3, joined: true},
		{name: "signed listing, then a signed one", listed: true, verified: true, incoming: true, released: 7, joined: true},
	} {
		content := Advisory{ID: "CVE-2099-0001", Document: "RHSA-1", DocumentOmission: true}
		if tc.listed {
			content = fromDocument("RHSA-1")
		}
		content.DocumentReleased = day(7)
		record := JoinObservation(Observation{}, Observation{Advisory: content, SignatureVerified: tc.verified})
		record.Advisory = stored(t, record.Advisory)
		older := fromDocument("RHSA-1")
		older.DocumentReleased = day(3)
		got := JoinObservation(record, Observation{Advisory: older, SignatureVerified: tc.incoming}).Advisory.Documents
		if len(got) != 1 || !got[0].Released.Equal(day(tc.released)) || got[0].SignatureVerified != tc.joined {
			t.Errorf("%s: %+v, want day %d, verified %v", tc.name, got, tc.released, tc.joined)
		}
	}
}

// The date of a signed revision still counts if a later one without a signature is withheld.
func TestDocumentRecordOutdates(t *testing.T) {
	day := func(n int) time.Time { return time.Date(2099, 1, n, 0, 0, 0, 0, time.UTC) }
	record := DocumentRecords{"D": {{ID: "CVE", Released: day(25), Verified: true}, {ID: "CVE", Released: day(28)}}}.Sorted()["D"][0]
	for n, want := range map[int]bool{15: true, 25: false, 26: false, 28: false} {
		if got := record.Outdates(day(n)); got != want {
			t.Errorf("day %d: %v, want %v", n, got, want)
		}
	}
	if (DocumentRecord{ID: "CVE", Released: day(28)}).Outdates(day(1)) {
		t.Error("an unsigned date counts")
	}
}
