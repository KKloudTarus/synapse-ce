package ownadvisory

import (
	"context"
	"fmt"
	"strings"
	"testing"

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

func TestCSAFDirFeedReplaysOmissionsInOrder(t *testing.T) {
	const a, b = "CVE-2099-0001", "CVE-2099-0002"
	first := releaseDocument("https://a.example", "RHSA-1", "9", "2", "5.14.0-1.el9_2")
	second := strings.Replace(first, a, b, 1)
	dir := t.TempDir()
	for i, data := range []string{first, second, first, first} {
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
		header = `{"document":{"publisher":{"namespace":"n"},"tracking":{"id":"r"}}`
		empty  = header + `,"vulnerabilities":[]}`
	)
	previous := map[string][]string{doc: {"cve-2099-0001", "CVE-2099-0001"}, `"n" ""`: {"CVE-2099-0003"}}
	revisions := NewCSAFRevisions(previous)
	for _, data := range []string{
		header + "}", header + `,"vulnerabilities":null}`,
		strings.Replace(empty, `"r"`, `" "`, 1),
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
	if _, id, got := revisions.Prepare([]byte(empty), nil); id != doc || strings.Join(got, ",") != "CVE-2099-0001,CVE-2099-0002,cve-2099-0001" {
		t.Fatalf("empty revision of %q removed %v", id, got)
	}
	if _, _, got := revisions.Prepare([]byte(empty), nil); len(got) != 0 {
		t.Fatalf("repeated removal %v", got)
	}
}

func TestCSAFDirFeedEmptyRevisionAfterRestart(t *testing.T) {
	const doc = `"n" "r"`
	dir := t.TempDir()
	writeFile(t, dir, "empty.json", `{"document":{"publisher":{"namespace":"n"},"tracking":{"id":"r"}},"vulnerabilities":[]}`)
	feed := NewCSAFDirFeed(dir)
	feed.SetDocumentRecords(map[string][]string{doc: {"CVE-2099-0001"}, `"other" "r"`: {"CVE-2099-0002"}})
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
	writeFile(t, dir, "empty.json", `{"document":{"tracking":{"id":"r"}},"vulnerabilities":[]}`)
	feed := NewCSAFDirFeed(dir)
	feed.SetDocumentRecords(map[string][]string{`"" "r"`: {"CVE-2099-0001"}})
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
		{"mixed", []string{legacy, canonical, legacy}, "+" + canonical + " +" + legacy},
		{"new", nil, "+" + canonical},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			data := releaseDocument("n", "r", "9", "2", "5.14.0-1.el9_2")
			writeFile(t, dir, "a.json", data)
			writeFile(t, dir, "b.json", strings.Replace(data, canonical, legacy, 1))
			feed := NewCSAFDirFeed(dir)
			feed.SetDocumentRecords(map[string][]string{doc: tc.keys})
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
	writeFile(t, dir, "a.json", `{"document":{"tracking":{"id":"r"}},"vulnerabilities":[{},{"cve":"CVE-2099-0002"}]}`)
	seed := []string{"cve-2099-0001", "spare"}
	feed := NewCSAFDirFeed(dir)
	feed.SetDocumentRecords(map[string][]string{`"" "r"`: seed[:1]})
	feed.OnInert(func(context.Context, string, string) error { return fmt.Errorf("temporary writer failure") })
	_, err := feed.Each(context.Background(), func(advisory.Advisory) error { return nil })
	if err == nil || seed[1] != "spare" || strings.Join(feed.previous[`"" "r"`], ",") != "cve-2099-0001" {
		t.Fatalf("seed %v after failed walk, error %v", seed, err)
	}
}
