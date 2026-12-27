package ownadvisory

import (
	"context"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/advisory"
)

// releaseDocument fixes one CVE for the kernel of one RHEL release.
func releaseDocument(namespace, trackingID, major, minor, fixed string) string {
	platform := fmt.Sprintf("BaseOS-%s.%s.0.Z.EUS", major, minor)
	return fmt.Sprintf(`{"document":{"title":"kernel","publisher":{"namespace":%q},"tracking":{"id":%q}},
"product_tree":{"branches":[
{"category":"product_name","name":"RHEL","product":{"name":"RHEL","product_id":%[3]q,"product_identification_helper":{"cpe":"cpe:/o:redhat:rhel_eus:%[4]s.%[5]s::baseos"}}},
{"category":"product_version","name":"k","product":{"name":"k","product_id":"kernel-0:%[6]s.x86_64","product_identification_helper":{"purl":"pkg:rpm/redhat/kernel@%[6]s?arch=x86_64"}}}],
"relationships":[{"category":"default_component_of","product_reference":"kernel-0:%[6]s.x86_64","relates_to_product_reference":%[3]q,
"full_product_name":{"name":"k","product_id":"%[3]s:kernel-0:%[6]s.x86_64"}}]},
"vulnerabilities":[{"cve":"CVE-2099-0001","product_status":{"fixed":["%[3]s:kernel-0:%[6]s.x86_64"]}}]}`,
		namespace, trackingID, platform, major, minor, fixed)
}

func ecosystems(a advisory.Advisory) string {
	out := []string{}
	for _, affected := range a.Affected {
		out = append(out, affected.Ecosystem)
	}
	return strings.Join(out, " ")
}

func TestCSAFSnapshotJoinsDocumentsOfOneCVE(t *testing.T) {
	const redHat = "https://www.redhat.com"
	older := releaseDocument(redHat, "RHSA-1", "9", "2", "5.14.0-1.el9_2")
	newer := releaseDocument(redHat, "RHSA-2", "9", "4", "5.14.0-2.el9_4")
	for _, documents := range [][][]byte{{[]byte(older), []byte(newer)}, {[]byte(newer), []byte(older), []byte(newer)}} {
		got, err := ParseCSAFSnapshot(documents)
		if err != nil {
			t.Fatal(err)
		}
		if len(got) != 1 || ecosystems(got[0]) != "Red Hat:9.2 Red Hat:9.4" {
			t.Errorf("snapshot = %+v", got)
		}
	}
	revision := releaseDocument(redHat, "RHSA-1", "9", "4", "5.14.0-2.el9_4")
	if _, err := ParseCSAFSnapshot([][]byte{[]byte(older), []byte(revision)}); err == nil {
		t.Error("two different copies of one document were accepted")
	}
}

func TestCSAFDirFeedDeliversEachDocument(t *testing.T) {
	first := releaseDocument("https://a.example", "2099:1", "9", "2", "5.14.0-1.el9_2")
	second := releaseDocument("https://a.example", "2099:2", "9", "4", "5.14.0-2.el9_4")
	otherPublisher := releaseDocument("https://b.example", "2099:1", "9", "6", "5.14.0-3.el9_6")
	dir := t.TempDir()
	for i, data := range []string{first, second, first, otherPublisher, second} {
		writeFile(t, dir, fmt.Sprintf("%d.json", i), data)
	}
	feed := NewCSAFDirFeed(dir)
	var record advisory.Advisory
	if _, err := feed.Each(context.Background(), func(a advisory.Advisory) error {
		record = advisory.JoinDocuments(record, a)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if got := feed.Delivery(); got != (CSAFDelivery{Delivered: 3, DistinctIDs: 1}) {
		t.Errorf("delivery = %+v, want 3 records for 1 id", got)
	}
	if got := ecosystems(record); got != "Red Hat:9.2 Red Hat:9.4 Red Hat:9.6" {
		t.Errorf("record has %s", got)
	}
}

func TestCSAFDocumentIdentity(t *testing.T) {
	identity := func(namespace, id string) (string, error) {
		var d csafDocument
		d.Publisher.Namespace, d.Tracking.ID = namespace, id
		return d.identity()
	}
	a, _ := identity("https://a.example x", "1")
	b, _ := identity("https://a.example", "x 1")
	if a == b {
		t.Errorf("two documents share the identity %s", a)
	}
	if got, err := identity("n", "a\x00b"); err != nil || strings.ContainsRune(got, 0) {
		t.Errorf("identity = %q, err = %v", got, err)
	}
	if _, err := identity("n", strings.Repeat("a", maxCSAFIdentity)); err == nil {
		t.Error("an oversized identity was accepted")
	}
}

func TestCSAFDirFeedReportsInertRevisions(t *testing.T) {
	document := releaseDocument("https://a.example", "2099:1", "9", "2", "5.14.0-1.el9_2")
	inert := strings.Replace(document, `"fixed":`, `"known_not_affected":`, 1)
	dir := t.TempDir()
	for i, data := range []string{document, inert, document} {
		writeFile(t, dir, fmt.Sprintf("%d.json", i), data)
	}
	var events []string
	feed := NewCSAFDirFeed(dir)
	feed.OnInert(func(_ context.Context, id, document string) error {
		events = append(events, "retract "+id+" "+document)
		return nil
	})
	skipped, err := feed.Each(context.Background(), func(a advisory.Advisory) error {
		events = append(events, "deliver "+a.ID+" "+a.Document)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	const contribution = ` CVE-2099-0001 "https://a.example" "2099:1"`
	if want := []string{"deliver" + contribution, "retract" + contribution, "deliver" + contribution}; skipped != 1 || strings.Join(events, "|") != strings.Join(want, "|") {
		t.Errorf("skipped = %d, events = %q, want %q", skipped, events, want)
	}
}

// revisionDocument is a document with a release date. day is the day of January 2019.
func revisionDocument(namespace, id string, day int, cves ...string) string {
	out := releaseDocument(namespace, id, "9", "2", "5.14.0-1.el9_2")
	out = strings.Replace(out, `"tracking":{`, fmt.Sprintf(`"tracking":{"current_release_date":"2019-01-%02dT00:00:00Z",`, day), 1)
	start := strings.Index(out, `"vulnerabilities":[`) + len(`"vulnerabilities":[`)
	member := out[start:strings.LastIndex(out, "]")]
	var members []string
	for _, cve := range cves {
		members = append(members, strings.ReplaceAll(member, "CVE-2099-0001", cve))
	}
	return out[:start] + strings.Join(members, ",") + "]}"
}

func recordsOf(document string, day int, ids ...string) advisory.DocumentRecords {
	out := advisory.DocumentRecords{}
	for _, id := range ids {
		out[document] = append(out[document], advisory.DocumentRecord{ID: id, Released: time.Date(2019, 1, day, 0, 0, 0, 0, time.UTC)})
	}
	return out
}

func TestCSAFDirFeedReplaysOmissionsInOrder(t *testing.T) {
	const a, b = "CVE-2099-0001", "CVE-2099-0002"
	revision := func(day int, cves ...string) string {
		return revisionDocument("https://a.example", "RHSA-1", day, cves...)
	}
	dir := t.TempDir()
	for i, data := range []string{revision(1, a), revision(2, b), revision(3, a), revision(3, a)} {
		writeFile(t, dir, fmt.Sprintf("%d.json", i), data)
	}
	feed := NewCSAFDirFeed(dir)
	var events []string
	feed.OnInert(func(_ context.Context, id, doc string) error {
		if doc != `"https://a.example" "RHSA-1"` {
			t.Fatalf("unexpected document %q", doc)
		}
		events = append(events, "-"+id)
		return nil
	})
	skipped, err := feed.Each(context.Background(), func(a advisory.Advisory) error {
		events = append(events, "+"+a.ID)
		return nil
	})
	if err != nil || skipped != 0 || strings.Join(events, " ") != "+"+a+" +"+b+" -"+a+" +"+a+" -"+b {
		t.Fatalf("events %v, skipped %d, error %v", events, skipped, err)
	}
}

func TestCSAFOmissionsRequireCompleteRevision(t *testing.T) {
	const (
		doc    = `"n" "r"`
		date   = `,"current_release_date":"2019-01-02T00:00:00Z"`
		header = `{"document":{"publisher":{"namespace":"n"},"tracking":{"id":"r"` + date + `}}`
		empty  = header + `,"vulnerabilities":[]}`
	)
	previous := recordsOf(doc, 1, "cve-2099-0001", "CVE-2099-0001")
	for _, other := range []string{`"n" ""`, `"" "r"`} {
		previous[other] = recordsOf(other, 1, "CVE-2099-0003")[other]
	}
	previous[doc] = append(previous[doc], advisory.DocumentRecord{ID: "CVE-2099-0009"}) // of unknown age
	revisions := NewCSAFRevisions(previous)
	for _, data := range []string{
		header + "}", header + `,"vulnerabilities":null}`,
		strings.Replace(empty, `"r"`, `" "`, 1),
		strings.Replace(empty, `"n"`, `" "`, 1),
		strings.Replace(empty, date, "", 1),
		strings.Replace(empty, "2019-01-02T00", "yesterday", 1),
		strings.Replace(empty, "2019-01-02", "2019-01-01", 1),
		strings.Replace(empty, "2019-01-02T00:00:00Z", time.Now().AddDate(0, 0, 2).Format(time.RFC3339), 1),
		header + `,"vulnerabilities":[{"cve":"invalid"}]}`,
		header + `,"vulnerabilities":[{},{"cve":"cve-2099-0002"}]}`,
		header + `,"vulnerabilities":[{"cve":"CVE-2099-0002"},null]}`,
	} {
		items, err := ParseCSAF([]byte(data))
		if err != nil {
			t.Fatal(err)
		}
		if _, _, got := revisions.Prepare([]byte(data), items); len(got) != 0 {
			t.Fatalf("removed %v for %s", got, data)
		}
	}
	if _, id, got := revisions.Prepare([]byte(empty), nil); id != doc || strings.Join(got, ",") != "CVE-2099-0001,cve-2099-0001" {
		t.Fatalf("empty revision of %q removed %v", id, got)
	}
	if _, _, got := revisions.Prepare([]byte(empty), nil); len(got) != 0 {
		t.Fatalf("repeated removal %v", got)
	}
	// The revisions of the same day contributed what the last one does not list.
	if _, _, got := revisions.Prepare([]byte(strings.Replace(empty, "2019-01-02", "2019-01-03", 1)), nil); strings.Join(got, ",") != "CVE-2099-0002" {
		t.Fatalf("the next revision removed %v", got)
	}
}

func TestCSAFDirFeedEmptyRevisionAfterRestart(t *testing.T) {
	const doc = `"n" "r"`
	dir := t.TempDir()
	writeFile(t, dir, "empty.json", revisionDocument("n", "r", 2))
	feed := NewCSAFDirFeed(dir)
	previous := recordsOf(doc, 1, "CVE-2099-0001")
	previous[`"other" "r"`] = recordsOf("", 1, "CVE-2099-0002")[""]
	feed.SetDocumentRecords(previous)
	var removed []string
	feed.OnInert(func(_ context.Context, id, document string) error {
		removed = append(removed, id+" "+document)
		return nil
	})
	skipped, err := feed.Each(context.Background(), func(advisory.Advisory) error { return fmt.Errorf("unexpected delivery") })
	if err != nil || skipped != 0 || strings.Join(removed, ",") != "CVE-2099-0001 "+doc {
		t.Fatalf("removed %v, skipped %d, error %v", removed, skipped, err)
	}
}

func TestCSAFDirFeedRetriesFailedRetraction(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "empty.json", revisionDocument("n", "r", 2))
	feed := NewCSAFDirFeed(dir)
	feed.SetDocumentRecords(recordsOf(`"n" "r"`, 1, "CVE-2099-0001"))
	calls := 0
	feed.OnInert(func(context.Context, string, string) error {
		calls++
		if calls == 1 {
			return fmt.Errorf("temporary writer failure")
		}
		return nil
	})
	for i := range 3 {
		_, err := feed.Each(context.Background(), func(advisory.Advisory) error { return fmt.Errorf("unexpected delivery") })
		if (i == 0) != (err != nil) {
			t.Fatalf("import %d: %v", i, err)
		}
	}
	if calls != 2 {
		t.Fatalf("retraction attempts %d, want 2", calls)
	}
}

func TestCSAFDirFeedKeepsLegacyRecordKeys(t *testing.T) {
	const doc = `"n" "r"`
	const legacy = "cve-2099-0001"
	const canonical = "CVE-2099-0001"
	for _, tc := range []struct {
		name string
		keys []string
		want string
	}{
		{"legacy", []string{legacy}, "+" + legacy},
		{"mixed", []string{canonical, legacy}, "+" + canonical + " +" + legacy},
		{"new", nil, "+" + canonical},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			data := releaseDocument("n", "r", "9", "2", "5.14.0-1.el9_2")
			writeFile(t, dir, "a.json", data)
			writeFile(t, dir, "b.json", strings.Replace(data, canonical, legacy, 1))
			feed := NewCSAFDirFeed(dir)
			feed.SetDocumentRecords(recordsOf(doc, 1, tc.keys...))
			var events []string
			feed.OnInert(func(_ context.Context, id, document string) error {
				events = append(events, "-"+id)
				return nil
			})
			_, err := feed.Each(context.Background(), func(a advisory.Advisory) error {
				// A quarantined delivery also returns nil. No retraction may
				// follow just because the vendor changed the spelling.
				events = append(events, "+"+a.ID)
				return nil
			})
			if err != nil || strings.Join(events, " ") != tc.want {
				t.Fatalf("events %v, error %v", events, err)
			}
		})
	}
}

func TestCSAFDirFeedFailedWalkPreservesSeed(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "a.json", `{"document":{"tracking":{"id":"r"}},"vulnerabilities":[{},{"cve":"CVE-2099-0002"},{"cve":"CVE-2099-0001"}]}`)
	const doc = `"" "r"`
	seed := recordsOf(doc, 1, "cve-2099-0001")
	feed := NewCSAFDirFeed(dir)
	feed.SetDocumentRecords(seed)
	feed.OnInert(func(context.Context, string, string) error { return fmt.Errorf("temporary writer failure") })
	_, err := feed.Each(context.Background(), func(advisory.Advisory) error { return nil })
	if want := recordsOf(doc, 1, "cve-2099-0001"); err == nil || !reflect.DeepEqual(seed, want) || !reflect.DeepEqual(feed.previous, want) {
		t.Fatalf("seed %v, previous %v after a failed walk, error %v", seed, feed.previous, err)
	}
}

// The files are read in path order, so an older revision can be read last. It neither removes what the newer one lists
// nor brings back what the newer one omits.
func TestCSAFDirFeedReadsAnOlderRevisionLast(t *testing.T) {
	const a, b, c, d = "CVE-2099-0001", "CVE-2099-0002", "CVE-2099-0003", "CVE-2099-0004"
	const doc = `"n" "r"`
	for name, files := range map[string]map[string]string{
		"in one import": {"adv-v10.json": revisionDocument("n", "r", 10, a, b), "adv-v9.json": revisionDocument("n", "r", 9, a, c)},
		"alone":         {"adv-v9.json": revisionDocument("n", "r", 9, a)},
	} {
		dir := t.TempDir()
		for file, data := range files {
			writeFile(t, dir, file, data)
		}
		feed := NewCSAFDirFeed(dir)
		if name == "alone" { // an earlier import read the newer revision
			feed.SetDocumentRecords(recordsOf(doc, 10, a, b))
		} else {
			feed.SetDocumentRecords(recordsOf(doc, 8, a, d))
		}
		var removed []string
		feed.OnInert(func(_ context.Context, id, _ string) error { removed = append(removed, id); return nil })
		delivered := map[string]bool{}
		if _, err := feed.Each(context.Background(), func(a advisory.Advisory) error { delivered[a.ID] = true; return nil }); err != nil {
			t.Fatal(err)
		}
		want := map[string][]string{"in one import": {d}, "alone": nil}[name]
		if !slices.Equal(removed, want) || delivered[c] || feed.Delivery().Omitted != len(want) {
			t.Errorf("%s: removed %v, want %v. Delivered %v", name, removed, want, delivered)
		}
	}
}

// A revision can repeat what it says about a CVE. The later release is still delivered, because it is the newer evidence.
func TestCSAFDirFeedDeliversANewRelease(t *testing.T) {
	dir := t.TempDir()
	for i, day := range []int{1, 2, 2} {
		writeFile(t, dir, fmt.Sprintf("%d.json", i), revisionDocument("n", "r", day, "CVE-2099-0001"))
	}
	var days []int
	if _, err := NewCSAFDirFeed(dir).Each(context.Background(), func(a advisory.Advisory) error {
		days = append(days, a.DocumentReleased.Day())
		return nil
	}); err != nil || !slices.Equal(days, []int{1, 2}) {
		t.Errorf("delivered days %v (err=%v), want 1 and 2", days, err)
	}
}

// An older revision does not replace what a newer one of the same import says, or what a verified one said in an earlier
// import. Without a date, the order is unknown and the revision that is read last counts.
func TestCSAFRevisionsLeaveOutOlderContent(t *testing.T) {
	const cve, doc = "CVE-2099-0001", `"n" "r"`
	for name, tc := range map[string]struct {
		stored   int
		verified bool
		days     []int // of the revisions in reading order, 0 without a date
		want     []int
	}{
		"older one last":             {days: []int{10, 9}, want: []int{10}},
		"newer one last":             {days: []int{9, 10}, want: []int{9, 10}},
		"same date":                  {days: []int{9, 9}, want: []int{9, 9}},
		"no date after a date":       {days: []int{10, 0, 9}, want: []int{10, 0}},
		"stored without a signature": {stored: 10, days: []int{9}, want: []int{9}},
		"stored with a signature":    {stored: 10, verified: true, days: []int{9, 11, 10}, want: []int{11}},
	} {
		var stored advisory.DocumentRecords
		if tc.stored > 0 {
			stored = recordsOf(doc, tc.stored, cve)
			stored[doc][0].Verified = tc.verified
		}
		revisions := NewCSAFRevisions(stored)
		var got []int
		for _, day := range tc.days {
			data := []byte(revisionDocument("n", "r", max(day, 1), cve))
			if day == 0 {
				data = []byte(strings.Replace(string(data), "current_release_date", "other_date", 1))
			}
			items, err := ParseCSAF(data)
			if err != nil {
				t.Fatal(err)
			}
			listed, _, omitted := revisions.Prepare(data, items)
			if len(listed) > 0 {
				got = append(got, day)
			}
			if len(omitted) > 0 {
				t.Errorf("%s: omitted %v", name, omitted)
			}
		}
		if !slices.Equal(got, tc.want) {
			t.Errorf("%s: delivered the revisions %v, want %v", name, got, tc.want)
		}
	}
}

func TestCSAFRejectedOmissionRetainsMembership(t *testing.T) {
	const cve, doc = "cve-2099-0001", `"n" "r"`
	dir := t.TempDir()
	for _, day := range []int{2, 4, 5} {
		writeFile(t, dir, fmt.Sprintf("%d.json", day), revisionDocument("n", "r", day))
	}
	feed := NewCSAFDirFeed(dir)
	feed.SetDocumentRecords(recordsOf(doc, 1, cve))
	var attempts []int
	feed.OnInertWithRelease(func(_ context.Context, id, document string, at time.Time) (bool, error) {
		if id != cve || document != doc {
			t.Fatalf("unexpected key %s %s", id, document)
		}
		attempts = append(attempts, at.Day())
		// A concurrent listing on January 3 prevents the January 2 removal.
		return at.Day() > 3, nil
	})
	_, err := feed.Each(context.Background(), func(advisory.Advisory) error { t.Fatal("unexpected listing"); return nil })
	if err != nil || !slices.Equal(attempts, []int{2, 4}) || feed.Delivery().Omitted != 1 {
		t.Fatalf("attempts=%v delivery=%+v err=%v", attempts, feed.Delivery(), err)
	}
}

func TestCSAFSignedRevisionDoesNotInheritUnsignedDate(t *testing.T) {
	const cve, doc = "CVE-2099-0001", `"n" "r"`
	read := func(day int, verified bool) advisory.Observation {
		data := []byte(revisionDocument("n", "r", day, cve))
		items, err := ParseCSAF(data)
		if err != nil || len(items) != 1 {
			t.Fatalf("items=%v err=%v", items, err)
		}
		return advisory.Observation{Advisory: items[0], SignatureVerified: verified}
	}
	older := read(9, true)
	record := advisory.JoinObservation(advisory.Observation{}, read(10, false))
	record = advisory.JoinObservation(record, older)
	records := advisory.DocumentRecords{}
	records.Add(cve, record.Advisory, false)
	// The same release must also win inside a single import, before a reload.
	revisions := NewCSAFRevisions(recordsOf(doc, 10, cve))
	revisions.PrepareRevision([]byte(revisionDocument("n", "r", 9, cve)), []advisory.Advisory{older.Advisory}, true)
	if got := revisions.Records()[doc]; len(got) != 1 || !got[0].Verified || !got[0].Released.Equal(older.Advisory.DocumentReleased) {
		t.Fatalf("unexpected in-memory release %v", got)
	}
	data := []byte(strings.Replace(revisionDocument("n", "r", 9, cve), "00:00:00Z", "12:00:00Z", 1))
	items, err := ParseCSAF(data)
	if err != nil {
		t.Fatal(err)
	}
	if len(records[doc]) != 1 || !records[doc][0].Verified || !records[doc][0].Released.Equal(older.Advisory.DocumentReleased) {
		t.Fatalf("unexpected verified release %v", records)
	}
	listed, _, _ := NewCSAFRevisions(records).PrepareRevision(data, items, true)
	if len(listed) != 1 {
		t.Fatalf("signed revision skipped after stored releases %v", records)
	}
}
