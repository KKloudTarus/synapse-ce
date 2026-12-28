package ownadvisory

import (
	"bytes"
	"context"
	"os"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/KKloudTarus/synapse-ce/internal/domain/advisory"
	"github.com/KKloudTarus/synapse-ce/internal/domain/sbom"
)

const (
	eusBaseOSFixture    = "testdata/csaf-redhat-rhel94-eus-baseos.json"
	eusAppStreamFixture = "testdata/csaf-redhat-rhel94-eus-appstream.json"
)

// eusAssociation is one labeled (advisory, ecosystem, package) association with the bound it must carry.
type eusAssociation struct {
	cve, ecosystem, pkg, fixed, lastAffected string
}

// The six package associations the two sanitized RHEL 9.4 EUS documents label. Every one is keyed to the
// exact 9.4 release, never to the major-wide "Red Hat:9" key.
var eusLabeledAssociations = []eusAssociation{
	{cve: "CVE-2099-10001", ecosystem: "Red Hat:9.4", pkg: "openssl", fixed: "1:3.0.7-28.el9_4"},
	{cve: "CVE-2099-10001", ecosystem: "Red Hat:9.4", pkg: "openssl-libs", fixed: "1:3.0.7-28.el9_4"},
	{cve: "CVE-2099-10002", ecosystem: "Red Hat:9.4", pkg: "kernel", fixed: "0:5.14.0-427.50.1.el9_4"},
	{cve: "CVE-2099-10003", ecosystem: "Red Hat:9.4", pkg: "python3.11", fixed: "0:3.11.7-1.el9_4"},
	{cve: "CVE-2099-10003", ecosystem: "Red Hat:9.4", pkg: "python3.11-libs", fixed: "0:3.11.7-1.el9_4"},
	{cve: "CVE-2099-10004", ecosystem: "Red Hat:9.4", pkg: "git", lastAffected: "0:2.43.5-1.el9_4"},
}

// The neighbouring 9.2 EUS stream in the same document keeps its own association and its own fix.
var eusNeighbourAssociation = eusAssociation{cve: "CVE-2099-10001", ecosystem: "Red Hat:9.2", pkg: "openssl", fixed: "1:3.0.7-20.el9_2"}

// The bindings the fixtures name but cannot be associated, each with its reason.
var eusExpectedUnresolved = []CSAFUnresolvedPlatform{
	{PlatformID: "AppStream-9.4.0.Z.EUS", PlatformCPE: "cpe:/a:redhat:rhel_eus:9.4::appstream", Reason: CSAFReasonModularPackage, Bindings: 1},
	{PlatformID: "BaseOS-EUS", PlatformCPE: "cpe:/o:redhat:rhel_eus:9::baseos", Reason: CSAFReasonStreamMinor, Bindings: 1},
	{PlatformID: "7Server-ELS", PlatformCPE: "cpe:/o:redhat:rhel_els:7", Reason: CSAFReasonUnsupportedPlatform, Bindings: 1},
}

func readFixture(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read fixture %s: %v", path, err)
	}
	return data
}

// associationsOf flattens advisories into sorted association rows.
func associationsOf(advs []advisory.Advisory) []eusAssociation {
	var out []eusAssociation
	for _, adv := range advs {
		for _, ap := range adv.Affected {
			row := eusAssociation{cve: adv.ID, ecosystem: ap.Ecosystem, pkg: ap.Package, fixed: ap.FixedVersion}
			for _, r := range ap.Ranges {
				for _, ev := range r.Events {
					if ev.LastAffected != "" {
						row.lastAffected = ev.LastAffected
					}
				}
			}
			out = append(out, row)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.cve != b.cve {
			return a.cve < b.cve
		}
		if a.ecosystem != b.ecosystem {
			return a.ecosystem < b.ecosystem
		}
		return a.pkg < b.pkg
	})
	return out
}

func parseEUSFixtures(t *testing.T) ([]advisory.Advisory, CSAFCoverage) {
	t.Helper()
	var all []advisory.Advisory
	var coverage CSAFCoverage
	for _, path := range []string{eusBaseOSFixture, eusAppStreamFixture} {
		advs, docCoverage, err := ParseCSAFWithCoverage(readFixture(t, path))
		if err != nil {
			t.Fatalf("parse %s: %v", path, err)
		}
		all = append(all, advs...)
		coverage.Merge(docCoverage)
	}
	return all, coverage
}

// TestCSAFRedHatEUSReconcilesLabeledAssociations parses the two EUS documents and reconciles every labeled
// association, the neighbouring stream's own association, and every binding that cannot be associated.
func TestCSAFRedHatEUSReconcilesLabeledAssociations(t *testing.T) {
	advs, coverage := parseEUSFixtures(t)

	want := append(append([]eusAssociation{}, eusLabeledAssociations...), eusNeighbourAssociation)
	want = associationsOfRows(want)
	got := associationsOf(advs)
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("associations:\n got %+v\nwant %+v", got, want)
	}

	labeled := 0
	for _, row := range got {
		if row.ecosystem == "Red Hat:9.4" {
			labeled++
		}
		if row.ecosystem == "Red Hat:9" {
			t.Errorf("a release-stream binding must never widen to the major-wide key: %+v", row)
		}
	}
	if labeled != len(eusLabeledAssociations) {
		t.Errorf("want %d labeled 9.4 associations, got %d", len(eusLabeledAssociations), labeled)
	}

	if !reflect.DeepEqual(coverage.Unresolved, eusExpectedUnresolved) {
		t.Fatalf("unresolved bindings:\n got %+v\nwant %+v", coverage.Unresolved, eusExpectedUnresolved)
	}
	if coverage.BindingCount() != 3 || coverage.Truncated() {
		t.Errorf("coverage totals: bindings=%d truncated=%v", coverage.BindingCount(), coverage.Truncated())
	}
}

// associationsOfRows sorts expected rows with the same order associationsOf uses.
func associationsOfRows(rows []eusAssociation) []eusAssociation {
	out := append([]eusAssociation{}, rows...)
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.cve != b.cve {
			return a.cve < b.cve
		}
		if a.ecosystem != b.ecosystem {
			return a.ecosystem < b.ecosystem
		}
		return a.pkg < b.pkg
	})
	return out
}

// TestScanRedHatEUSNeighbourStreamNeverInherits runs the parsed EUS advisories through the owned matcher. A
// 9.4 component is judged by the 9.4 fix, a 9.2 component by its own 9.2 fix, and a component on the main 9.6
// line inherits nothing from either stream.
func TestScanRedHatEUSNeighbourStreamNeverInherits(t *testing.T) {
	advs, _ := parseEUSFixtures(t)
	store := memStore{byKey: map[string][]advisory.Advisory{}}
	for _, adv := range advs {
		for _, ap := range adv.Affected {
			key := ap.Ecosystem + "|" + ap.Package
			store.byKey[key] = append(store.byKey[key], adv)
		}
	}

	for _, tc := range []struct {
		name      string
		component sbom.Component
		wantCVE   string
		wantFixed string
	}{
		{
			name:      "9.4 build below the EUS fix",
			component: sbom.Component{Name: "openssl", Version: "3.0.7-27.el9_4", PURL: "pkg:rpm/rhel/openssl@3.0.7-27.el9_4?arch=x86_64&distro=rhel-9.4&epoch=1"},
			wantCVE:   "CVE-2099-10001", wantFixed: "1:3.0.7-28.el9_4",
		},
		{
			name:      "9.4 build at the EUS fix",
			component: sbom.Component{Name: "openssl", Version: "3.0.7-28.el9_4", PURL: "pkg:rpm/rhel/openssl@3.0.7-28.el9_4?arch=x86_64&distro=rhel-9.4&epoch=1"},
		},
		{
			name:      "9.2 build is judged by its own stream",
			component: sbom.Component{Name: "openssl", Version: "3.0.7-19.el9_2", PURL: "pkg:rpm/rhel/openssl@3.0.7-19.el9_2?arch=x86_64&distro=rhel-9.2&epoch=1"},
			wantCVE:   "CVE-2099-10001", wantFixed: "1:3.0.7-20.el9_2",
		},
		{
			name:      "9.2 build at its own fix is not affected by the higher 9.4 fix",
			component: sbom.Component{Name: "openssl", Version: "3.0.7-20.el9_2", PURL: "pkg:rpm/rhel/openssl@3.0.7-20.el9_2?arch=x86_64&distro=rhel-9.2&epoch=1"},
		},
		{
			name:      "main 9.6 line inherits no stream association",
			component: sbom.Component{Name: "openssl", Version: "3.0.7-27.el9_4", PURL: "pkg:rpm/rhel/openssl@3.0.7-27.el9_4?arch=x86_64&distro=rhel-9.6&epoch=1"},
		},
		{
			// Only the 9.4 stream fixes this kernel, so a widened major key would flag the main line here.
			name:      "main 9.6 line inherits no stream-only fix",
			component: sbom.Component{Name: "kernel", Version: "5.14.0-427.40.1.el9_4", PURL: "pkg:rpm/rhel/kernel@5.14.0-427.40.1.el9_4?arch=x86_64&distro=rhel-9.6"},
		},
		{
			name:      "9.4 git at the last affected build",
			component: sbom.Component{Name: "git", Version: "2.43.5-1.el9_4", PURL: "pkg:rpm/rhel/git@2.43.5-1.el9_4?arch=x86_64&distro=rhel-9.4"},
			wantCVE:   "CVE-2099-10004",
		},
		{
			name:      "9.4 kernel below the fix",
			component: sbom.Component{Name: "kernel", Version: "5.14.0-427.40.1.el9_4", PURL: "pkg:rpm/rhel/kernel@5.14.0-427.40.1.el9_4?arch=x86_64&distro=rhel-9.4"},
			wantCVE:   "CVE-2099-10002", wantFixed: "0:5.14.0-427.50.1.el9_4",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raws, err := New(store).Scan(context.Background(), &sbom.SBOM{Components: []sbom.Component{tc.component}})
			if err != nil {
				t.Fatalf("scan: %v", err)
			}
			if tc.wantCVE == "" {
				if len(raws) != 0 {
					t.Fatalf("want no finding, got %+v", raws)
				}
				return
			}
			if len(raws) != 1 || raws[0].AdvisoryID != tc.wantCVE {
				t.Fatalf("want one %s finding, got %+v", tc.wantCVE, raws)
			}
			if tc.wantFixed != "" && raws[0].FixedVersion != tc.wantFixed {
				t.Errorf("fixed version = %q, want %q", raws[0].FixedVersion, tc.wantFixed)
			}
		})
	}
}

// The platforms carry the ids, names and CPEs that Red Hat publishes for RHEL 10. The EUS platform ids end in E2S.
func TestScanRHEL10UpdateStreams(t *testing.T) {
	advs, coverage, err := ParseCSAFWithCoverage([]byte(`{"product_tree":{"full_product_names":[
		{"product_id":"AppStream-10.0.Z.E2S","name":"Red Hat Enterprise Linux AppStream EUS (v. 10.0)","product_identification_helper":{"cpe":"cpe:/o:redhat:enterprise_linux_eus:10.0"}},
		{"product_id":"AppStream-10.2.Z.E2S","name":"Red Hat Enterprise Linux AppStream EUS (v.10.2)","product_identification_helper":{"cpe":"cpe:/o:redhat:enterprise_linux_eus:10.2"}},
		{"product_id":"firefox-10.0","product_identification_helper":{"purl":"pkg:rpm/redhat/firefox@153.8.0-1.el10_0?arch=x86_64"}},
		{"product_id":"firefox-10.2","product_identification_helper":{"purl":"pkg:rpm/redhat/firefox@153.7.0-1.el10_2?arch=x86_64"}}],
		"relationships":[
		{"category":"default_component_of","product_reference":"firefox-10.0","relates_to_product_reference":"AppStream-10.0.Z.E2S","full_product_name":{"product_id":"a"}},
		{"category":"default_component_of","product_reference":"firefox-10.2","relates_to_product_reference":"AppStream-10.2.Z.E2S","full_product_name":{"product_id":"b"}}]},
		"vulnerabilities":[{"cve":"CVE-2099-10010","product_status":{"fixed":["a","b"]}}]}`))
	if err != nil || !coverage.Empty() {
		t.Fatalf("coverage %+v, error %v", coverage.Unresolved, err)
	}
	if got, want := associationsOf(advs), []eusAssociation{
		{cve: "CVE-2099-10010", ecosystem: "Red Hat:10.0", pkg: "firefox", fixed: "0:153.8.0-1.el10_0"},
		{cve: "CVE-2099-10010", ecosystem: "Red Hat:10.2", pkg: "firefox", fixed: "0:153.7.0-1.el10_2"},
	}; !reflect.DeepEqual(got, want) {
		t.Fatalf("associations:\n got %+v\nwant %+v", got, want)
	}
	store := memStore{byKey: map[string][]advisory.Advisory{}}
	for _, affected := range advs[0].Affected {
		store.byKey[affected.Ecosystem+"|"+affected.Package] = advs
	}
	for _, tc := range []struct{ release, version, fixed string }{
		{release: "10.0", version: "153.7.0-1.el10_0", fixed: "0:153.8.0-1.el10_0"},
		{release: "10.0", version: "153.8.0-1.el10_0"},
		{release: "10.2", version: "153.6.0-1.el10_2", fixed: "0:153.7.0-1.el10_2"},
		{release: "10.2", version: "153.7.0-1.el10_2"},
		{release: "10.1", version: "153.6.0-1.el10_1"},
		{release: "10.3", version: "153.6.0-1.el10_3"},
	} {
		component := sbom.Component{Name: "firefox", Version: tc.version, PURL: "pkg:rpm/rhel/firefox@" + tc.version + "?arch=x86_64&distro=rhel-" + tc.release}
		raws, err := New(store).Scan(context.Background(), &sbom.SBOM{Components: []sbom.Component{component}})
		if err != nil {
			t.Fatal(err)
		}
		if tc.fixed == "" {
			if len(raws) != 0 {
				t.Errorf("RHEL %s, %s: findings %+v, want none", tc.release, tc.version, raws)
			}
		} else if len(raws) != 1 || raws[0].FixedVersion != tc.fixed {
			t.Errorf("RHEL %s, %s: findings %+v, want the fix %q", tc.release, tc.version, raws, tc.fixed)
		}
	}
}

// TestCSAFRedHatEUSReplayIsOrderAndDuplicateStable replays the EUS documents shuffled and duplicated, both as
// a complete snapshot and through the directory feed, and checks identical associations, counts and coverage.
// The feed run compares what it actually delivered, without deduplicating in the test. For identical copies
// the delivered count equals the distinct records a store keeps; revisions are covered by
// TestCSAFDirFeedStoresTheLastRevisionInPathOrder.
func TestCSAFRedHatEUSReplayIsOrderAndDuplicateStable(t *testing.T) {
	baseOS := readFixture(t, eusBaseOSFixture)
	appStream := readFixture(t, eusAppStreamFixture)

	t.Run("snapshot", func(t *testing.T) {
		var reference []advisory.Advisory
		for i, documents := range [][][]byte{
			{baseOS, appStream},
			{appStream, baseOS},
			{baseOS, appStream, baseOS, appStream},
			{appStream, appStream, baseOS},
		} {
			got, err := ParseCSAFSnapshot(documents)
			if err != nil {
				t.Fatalf("order %d: %v", i, err)
			}
			if i == 0 {
				reference = got
				if len(reference) != 4 {
					t.Fatalf("want 4 CVE records, got %d", len(reference))
				}
				continue
			}
			if !reflect.DeepEqual(got, reference) {
				t.Fatalf("order %d changed the snapshot:\n got %+v\nwant %+v", i, got, reference)
			}
		}
	})

	t.Run("directory feed", func(t *testing.T) {
		type run struct {
			associations []eusAssociation
			ingested     int // advisories delivered to the writer, as the ingest service counts them
			stored       int // distinct records a store keyed by advisory id keeps
			skipped      int
			coverage     []CSAFUnresolvedPlatform
		}
		readDir := func(files map[string][]byte) run {
			dir := t.TempDir()
			for name, data := range files {
				writeFile(t, dir, name, string(data))
			}
			feed := NewCSAFDirFeed(dir)
			var advs []advisory.Advisory
			store := map[string]bool{}
			skipped, err := feed.Each(context.Background(), func(a advisory.Advisory) error {
				advs = append(advs, a)
				store[a.ID] = true
				return nil
			})
			if err != nil {
				t.Fatalf("Each: %v", err)
			}
			got := run{associations: associationsOf(advs), ingested: len(advs), stored: len(store), skipped: skipped, coverage: feed.Coverage().Unresolved}
			if got.ingested != got.stored {
				t.Fatalf("identical copies delivered %d advisories for %d distinct stored records", got.ingested, got.stored)
			}
			if d := feed.Delivery(); d.Delivered != got.ingested || d.DistinctIDs != got.stored {
				t.Fatalf("Delivery() = %+v, want %d delivered for %d distinct ids", d, got.ingested, got.stored)
			}
			return got
		}
		reference := readDir(map[string][]byte{"a.json": baseOS, "b.json": appStream})
		if len(reference.associations) != len(eusLabeledAssociations)+1 || reference.ingested != 4 || reference.skipped != 0 {
			t.Fatalf("reference run: %d associations, %d ingested, skipped %d", len(reference.associations), reference.ingested, reference.skipped)
		}
		if !reflect.DeepEqual(reference.coverage, eusExpectedUnresolved) {
			t.Fatalf("reference coverage:\n got %+v\nwant %+v", reference.coverage, eusExpectedUnresolved)
		}
		for name, files := range map[string]map[string][]byte{
			"shuffled":   {"a.json": appStream, "b.json": baseOS},
			"duplicated": {"a.json": baseOS, "b.json": appStream, "c.json": baseOS, "d.json": appStream},
		} {
			if got := readDir(files); !reflect.DeepEqual(got, reference) {
				t.Errorf("%s replay differs:\n got %+v\nwant %+v", name, got, reference)
			}
		}
	})
}

// TestCSAFDirFeedStoresTheLastRevisionInPathOrder pins the replay rule for two revisions of one advisory id.
// B is the BaseOS fixture with only the first vulnerability title changed. A store keyed by advisory id,
// where a later write replaces an earlier one, must end on the revision last in path order, and the feed
// must report deliveries and distinct ids separately.
func TestCSAFDirFeedStoresTheLastRevisionInPathOrder(t *testing.T) {
	const firstID = "CVE-2099-10001"
	original, revised := "openssl: sanitized fixture flaw", "openssl: sanitized fixture flaw, revised"
	a := readFixture(t, eusBaseOSFixture)
	b := bytes.Replace(a, []byte(`"title": "`+original+`"`), []byte(`"title": "`+revised+`"`), 1)
	if bytes.Equal(a, b) {
		t.Fatal("fixture no longer carries the first vulnerability title")
	}
	for _, tc := range []struct {
		name        string
		files       [][]byte // written as a.json, b.json, c.json in path order
		delivered   int
		wantSummary string
	}{
		{name: "A/A", files: [][]byte{a, a}, delivered: 2, wantSummary: original},
		{name: "A/B", files: [][]byte{a, b}, delivered: 3, wantSummary: revised},
		{name: "A/B/A", files: [][]byte{a, b, a}, delivered: 4, wantSummary: original},
		{name: "A/B/B", files: [][]byte{a, b, b}, delivered: 3, wantSummary: revised},
		{name: "B/A", files: [][]byte{b, a}, delivered: 3, wantSummary: original},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			for i, data := range tc.files {
				writeFile(t, dir, []string{"a.json", "b.json", "c.json"}[i], string(data))
			}
			feed := NewCSAFDirFeed(dir)
			delivered := 0
			store := map[string]advisory.Advisory{}
			if _, err := feed.Each(context.Background(), func(adv advisory.Advisory) error {
				delivered++
				store[adv.ID] = adv
				return nil
			}); err != nil {
				t.Fatalf("Each: %v", err)
			}
			if delivered != tc.delivered || len(store) != 2 {
				t.Fatalf("delivered %d for %d ids, want %d for 2", delivered, len(store), tc.delivered)
			}
			if got := feed.Delivery(); got.Delivered != delivered || got.DistinctIDs != len(store) {
				t.Fatalf("Delivery() = %+v, want %d delivered for %d distinct ids", got, delivered, len(store))
			}
			if got := store[firstID].Summary; got != tc.wantSummary {
				t.Fatalf("stored %s summary = %q, want %q", firstID, got, tc.wantSummary)
			}
		})
	}
}

// TestCSAFDirFeedCoverageResetsBetweenRuns checks a second Each on the same feed reports only that run.
func TestCSAFDirFeedCoverageResetsBetweenRuns(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "a.json", string(readFixture(t, eusBaseOSFixture)))
	feed := NewCSAFDirFeed(dir)
	for run := 0; run < 2; run++ {
		if _, err := feed.Each(context.Background(), func(advisory.Advisory) error { return nil }); err != nil {
			t.Fatalf("Each: %v", err)
		}
		if got := feed.Coverage().BindingCount(); got != 1 {
			t.Fatalf("run %d: want 1 unresolved binding, got %d", run, got)
		}
	}
}

func TestRHELStreamRejectsHardware(t *testing.T) {
	doc := releaseDocument("https://vendor.example", "RHSA-1", "10", "2", "1-1.el10_2")
	for _, cpe := range []string{
		"cpe:/h:redhat:enterprise_linux_eus:10.2",
		"cpe:2.3:h:redhat:enterprise_linux_eus:10.2:*:*:*:*:*:*:*",
	} {
		data := strings.Replace(doc, "cpe:/o:redhat:rhel_eus:10.2::baseos", cpe, 1)
		advs, coverage, err := ParseCSAFWithCoverage([]byte(data))
		if err != nil {
			t.Fatal(err)
		}
		if len(advs) != 1 || len(advs[0].Affected) != 0 || coverage.BindingCount() != 1 ||
			len(coverage.Unresolved) != 1 || coverage.Unresolved[0].Reason != CSAFReasonUnsupportedPlatform {
			t.Errorf("%s: associations %v, unresolved %v", cpe, associationsOf(advs), coverage.Unresolved)
		}
	}
}

func TestRHELStreamFromCPE(t *testing.T) {
	for _, tc := range []struct {
		cpe, major, minor, stream string
		ok                        bool
	}{
		{cpe: "cpe:/o:redhat:rhel_eus:9.4::baseos", major: "9", minor: "4", stream: "EUS", ok: true},
		{cpe: "cpe:/a:redhat:rhel_eus:9.4::appstream", major: "9", minor: "4", stream: "EUS", ok: true},
		{cpe: "cpe:2.3:o:redhat:rhel_aus:8.6:*:baseos:*:*:*:*:*", major: "8", minor: "6", stream: "AUS", ok: true},
		{cpe: "cpe:/a:redhat:rhel_e4s:9.2::appstream", major: "9", minor: "2", stream: "E4S", ok: true},
		{cpe: "cpe:/o:redhat:rhel_tus:8.8::baseos", major: "8", minor: "8", stream: "TUS", ok: true},
		{cpe: "cpe:/o:redhat:rhel_eus_long_life:8.4::baseos", major: "8", minor: "4", stream: "EUS Long-Life", ok: true},
		{cpe: "cpe:/o:redhat:rhel_eus:9::baseos", major: "9", stream: "EUS", ok: true},
		{cpe: "cpe:/o:redhat:rhel_e6s:9.10::baseos", major: "9", minor: "10", stream: "E6S", ok: true},
		{cpe: "cpe:/o:redhat:enterprise_linux_eus:10.0", major: "10", minor: "0", stream: "EUS", ok: true},
		{cpe: "cpe:2.3:a:redhat:enterprise_linux_eus:10.2:*:appstream:*:*:*:*:*", major: "10", minor: "2", stream: "EUS", ok: true},
		{cpe: "cpe:2.3:*:redhat:enterprise_linux_eus:10.2:*:*:*:*:*:*:*"},
		{cpe: "cpe:/o:redhat:enterprise_linux_aus:10.2", major: "10", minor: "2", stream: "AUS", ok: true},
		{cpe: "cpe:/o:redhat:enterprise_linux_e2s:10.4", major: "10", minor: "4", stream: "E2S", ok: true},
		{cpe: "cpe:/o:redhat:enterprise_linux_e4s:10.2", major: "10", minor: "2", stream: "E4S", ok: true},
		{cpe: "cpe:/o:redhat:enterprise_linux_e6s:10.4", major: "10", minor: "4", stream: "E6S", ok: true},
		{cpe: "cpe:/a:redhat:enterprise_linux_ai:3.5::el9"},
		{cpe: "cpe:/a:redhat:enterprise_linux_nvidia:10.2::el10"},
		{cpe: "cpe:/o:redhat:enterprise_linux:9::baseos"},
		{cpe: "cpe:/o:redhat:rhel_els:7"},
		{cpe: "cpe:/o:redhat:rhel_eus:*::baseos"},
		{cpe: "cpe:/o:redhat:rhel_eus:9.x::baseos"},
		{cpe: "cpe:/o:other:rhel_eus:9.4::baseos"},
		{cpe: "not-a-cpe"},
	} {
		major, minor, stream, ok := rhelStreamFromCPE(tc.cpe)
		if major != tc.major || minor != tc.minor || stream != tc.stream || ok != tc.ok {
			t.Errorf("rhelStreamFromCPE(%q) = (%q,%q,%q,%v), want (%q,%q,%q,%v)", tc.cpe, major, minor, stream, ok, tc.major, tc.minor, tc.stream, tc.ok)
		}
	}
}

func TestRHELStreamEcosystem(t *testing.T) {
	for _, tc := range []struct {
		name, major, cpeMinor, productID, productName, want string
		ok                                                  bool
	}{
		{name: "cpe and labels agree", major: "9", cpeMinor: "4", productID: "BaseOS-9.4.0.Z.EUS", productName: "Red Hat Enterprise Linux BaseOS EUS (v.9.4)", want: "Red Hat:9.4", ok: true},
		{name: "labels supply the minor", major: "9", productID: "BaseOS-9.4.0.Z.EUS", productName: "Red Hat Enterprise Linux BaseOS EUS", want: "Red Hat:9.4", ok: true},
		{name: "cpe alone", major: "8", cpeMinor: "6", productID: "BaseOS-AUS", productName: "RHEL AUS", want: "Red Hat:8.6", ok: true},
		{name: "no minor anywhere", major: "9", productID: "BaseOS-EUS", productName: "Red Hat Enterprise Linux BaseOS EUS"},
		{name: "cpe and id disagree", major: "9", cpeMinor: "4", productID: "BaseOS-9.2.0.Z.EUS", productName: "x"},
		{name: "ambiguous name", major: "9", cpeMinor: "4", productID: "BaseOS-9.4.0.Z.EUS", productName: "EUS 9.4 and 9.2"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := rhelStreamEcosystem(tc.major, tc.cpeMinor, tc.productID, tc.productName)
			if got != tc.want || ok != tc.ok {
				t.Fatalf("rhelStreamEcosystem = (%q,%v), want (%q,%v)", got, ok, tc.want, tc.ok)
			}
		})
	}
}

// TestCSAFCoverageBounds checks the per-entry and entry caps are honoured and flagged.
func TestCSAFCoverageBounds(t *testing.T) {
	var coverage CSAFCoverage
	for i := 0; i < maxCSAFCoverageBindingsPerKey+5; i++ {
		coverage.record("P", "cpe:/o:redhat:rhel_eus:9::baseos", CSAFReasonStreamMinor, "binding-"+strconv.Itoa(i))
	}
	for i := 0; i < maxCSAFCoverageEntries+3; i++ {
		coverage.record("Q"+strconv.Itoa(i), "", CSAFReasonUnsupportedPlatform, "b")
	}
	coverage.publish()
	if len(coverage.Unresolved) != maxCSAFCoverageEntries {
		t.Fatalf("want %d entries, got %d", maxCSAFCoverageEntries, len(coverage.Unresolved))
	}
	if !coverage.EntriesTruncated || !coverage.Truncated() {
		t.Errorf("dropped entries must set the truncation flag: %+v", coverage.EntriesTruncated)
	}
	for _, entry := range coverage.Unresolved {
		if entry.PlatformID == "P" && (!entry.AtBound || entry.Bindings != maxCSAFCoverageBindingsPerKey) {
			t.Errorf("capped entry: %+v", entry)
		}
	}
}

// TestCSAFCoverageReplayIsStableAcrossBothLimits merges one report that hit both caps into an
// accumulator twice. The retained entries, the truncation flag and the lower-bound total must not change
// on the replay, and the dropped platform's two bindings must not inflate any count.
func TestCSAFCoverageReplayIsStableAcrossBothLimits(t *testing.T) {
	var report CSAFCoverage
	for i := 0; i < maxCSAFCoverageBindingsPerKey+5; i++ {
		report.record("P", "cpe:/o:redhat:rhel_eus:9::baseos", CSAFReasonStreamMinor, "binding-"+strconv.Itoa(i))
	}
	for i := 0; len(report.index) < maxCSAFCoverageEntries; i++ {
		report.record("Q"+strconv.Itoa(i), "", CSAFReasonUnsupportedPlatform, "b")
	}
	// One more platform with two distinct bindings, past the entry cap. It sorts after every retained
	// platform, so the bound drops it.
	report.record("ZZ-OVER", "", CSAFReasonUnsupportedPlatform, "over-1")
	report.record("ZZ-OVER", "", CSAFReasonUnsupportedPlatform, "over-2")
	report.publish()
	if !report.EntriesTruncated || !report.Truncated() {
		t.Fatalf("report must flag truncation: %+v", report.EntriesTruncated)
	}

	var merged CSAFCoverage
	merged.Merge(report)
	firstRows := append([]CSAFUnresolvedPlatform(nil), merged.Unresolved...)
	firstTotal, firstTruncated := merged.BindingCount(), merged.EntriesTruncated
	merged.Merge(report)
	if !reflect.DeepEqual(merged.Unresolved, firstRows) {
		t.Fatalf("replay changed the retained entries")
	}
	if merged.BindingCount() != firstTotal || merged.EntriesTruncated != firstTruncated || !merged.Truncated() {
		t.Fatalf("replay changed the totals: bindings %d -> %d, truncated %v -> %v",
			firstTotal, merged.BindingCount(), firstTruncated, merged.EntriesTruncated)
	}
	if len(merged.Unresolved) != maxCSAFCoverageEntries {
		t.Fatalf("want %d retained entries, got %d", maxCSAFCoverageEntries, len(merged.Unresolved))
	}
	for _, entry := range merged.Unresolved {
		if entry.PlatformID == "ZZ-OVER" {
			t.Fatalf("the dropped platform must not be itemised: %+v", entry)
		}
		if entry.PlatformID == "P" && (!entry.AtBound || entry.Bindings != maxCSAFCoverageBindingsPerKey) {
			t.Fatalf("capped entry changed on replay: %+v", entry)
		}
	}
}

// TestCSAFCoverageCappedMergeIsOrderIndependent fills the entry bound to one short of the cap, then merges
// two new platforms with seven and one bindings. Only one of them fits. The retained platform must be the
// one that sorts first, whatever the merge order, document order or map traversal, so the reported total
// is 255+7 every time and never 255+1.
func TestCSAFCoverageCappedMergeIsOrderIndependent(t *testing.T) {
	const reason = CSAFReasonUnsupportedPlatform
	prefill := func() CSAFCoverage {
		var report CSAFCoverage
		for i := 0; i < maxCSAFCoverageEntries-1; i++ {
			report.record("P"+strconv.Itoa(1000+i), "", reason, "b")
		}
		report.publish()
		return report
	}
	seven := func() CSAFCoverage {
		var report CSAFCoverage
		for i := 0; i < 7; i++ {
			report.record("Q-seven", "", reason, "seven-"+strconv.Itoa(i))
		}
		report.publish()
		return report
	}
	one := func() CSAFCoverage {
		var report CSAFCoverage
		report.record("R-one", "", reason, "one-0")
		report.publish()
		return report
	}
	both := func() CSAFCoverage {
		var report CSAFCoverage
		report.record("R-one", "", reason, "one-0")
		for i := 0; i < 7; i++ {
			report.record("Q-seven", "", reason, "seven-"+strconv.Itoa(i))
		}
		report.publish()
		return report
	}
	wantTotal := maxCSAFCoverageEntries - 1 + 7
	check := func(t *testing.T, name string, got CSAFCoverage, reference []CSAFUnresolvedPlatform) {
		t.Helper()
		if got.BindingCount() != wantTotal || !got.EntriesTruncated || !got.Truncated() || len(got.Unresolved) != maxCSAFCoverageEntries {
			t.Fatalf("%s: total %d truncated %v entries %d, want total %d truncated true entries %d",
				name, got.BindingCount(), got.EntriesTruncated, len(got.Unresolved), wantTotal, maxCSAFCoverageEntries)
		}
		for _, entry := range got.Unresolved {
			if entry.PlatformID == "R-one" {
				t.Fatalf("%s: the platform that sorts last must be the one dropped: %+v", name, entry)
			}
		}
		if reference != nil && !reflect.DeepEqual(got.Unresolved, reference) {
			t.Fatalf("%s: retained rows differ from the reference", name)
		}
	}

	// The reported case: one report carrying both new platforms, merged into the prefilled accumulator.
	// Map traversal of that report used to pick which platform fit, so repeat it.
	var reference []CSAFUnresolvedPlatform
	for run := 0; run < 64; run++ {
		merged := prefill()
		merged.Merge(both())
		check(t, "prefill then both, run "+strconv.Itoa(run), merged, reference)
		if reference == nil {
			reference = append([]CSAFUnresolvedPlatform(nil), merged.Unresolved...)
		}
	}

	// Every merge order of the three documents, and a replay of each.
	reports := map[string]func() CSAFCoverage{"prefill": prefill, "seven": seven, "one": one}
	for _, order := range [][]string{
		{"prefill", "seven", "one"}, {"prefill", "one", "seven"},
		{"seven", "prefill", "one"}, {"one", "prefill", "seven"},
		{"seven", "one", "prefill"}, {"one", "seven", "prefill"},
		{"one", "prefill", "seven", "one", "seven", "prefill"},
	} {
		var merged CSAFCoverage
		for _, name := range order {
			merged.Merge(reports[name]())
		}
		check(t, "merge order "+strings.Join(order, ","), merged, reference)
	}

	// Recording every binding directly, in forward and reverse document order, must agree with the merges.
	var forward, reverse CSAFCoverage
	for _, report := range []CSAFCoverage{prefill(), seven(), one()} {
		for _, row := range report.Unresolved {
			for id := range report.index[csafCoverageKey{platformID: row.PlatformID, platformCPE: row.PlatformCPE, reason: row.Reason}].bindings {
				forward.record(row.PlatformID, row.PlatformCPE, row.Reason, id)
			}
		}
	}
	for _, report := range []CSAFCoverage{one(), seven(), prefill()} {
		for i := len(report.Unresolved) - 1; i >= 0; i-- {
			row := report.Unresolved[i]
			for id := range report.index[csafCoverageKey{platformID: row.PlatformID, platformCPE: row.PlatformCPE, reason: row.Reason}].bindings {
				reverse.record(row.PlatformID, row.PlatformCPE, row.Reason, id)
			}
		}
	}
	forward.publish()
	reverse.publish()
	check(t, "forward records", forward, reference)
	check(t, "reverse records", reverse, reference)
}

// TestCSAFCoverageBindingCapKeepsTheFirstIDs records more bindings than the per-entry cap in ascending,
// descending and split order. Each run must retain the same smallest ids, report the same lower-bound
// total and flag the bound.
func TestCSAFCoverageBindingCapKeepsTheFirstIDs(t *testing.T) {
	total := maxCSAFCoverageBindingsPerKey + 9
	id := func(i int) string { return "binding-" + strconv.Itoa(100000+i) }
	want := map[string]bool{}
	for i := 0; i < maxCSAFCoverageBindingsPerKey; i++ {
		want[id(i)] = true
	}
	key := csafCoverageKey{platformID: "P", platformCPE: "cpe:/o:redhat:rhel_eus:9::baseos", reason: CSAFReasonStreamMinor}
	run := func(order []int) CSAFCoverage {
		var coverage CSAFCoverage
		for _, i := range order {
			coverage.record(key.platformID, key.platformCPE, key.reason, id(i))
		}
		coverage.publish()
		return coverage
	}
	ascending := make([]int, total)
	descending := make([]int, total)
	for i := range ascending {
		ascending[i] = i
		descending[i] = total - 1 - i
	}
	split := append(append([]int{}, ascending[total/2:]...), ascending[:total/2]...)
	var halves CSAFCoverage
	halves.Merge(run(ascending[total/2:]))
	halves.Merge(run(ascending[:total/2]))
	for name, coverage := range map[string]CSAFCoverage{
		"ascending": run(ascending), "descending": run(descending), "split": run(split), "merged halves": halves,
	} {
		if coverage.BindingCount() != maxCSAFCoverageBindingsPerKey || !coverage.Truncated() || len(coverage.Unresolved) != 1 || !coverage.Unresolved[0].AtBound {
			t.Fatalf("%s: total %d truncated %v rows %+v", name, coverage.BindingCount(), coverage.Truncated(), coverage.Unresolved)
		}
		if got := coverage.index[key].bindings; !reflect.DeepEqual(got, want) {
			t.Fatalf("%s: retained %d ids, want the %d smallest", name, len(got), len(want))
		}
		if len(coverage.index[key].retained) != maxCSAFCoverageBindingsPerKey {
			t.Fatalf("%s: eviction heap holds %d ids, want %d", name, len(coverage.index[key].retained), maxCSAFCoverageBindingsPerKey)
		}
	}
}

// A hardware platform names no RHEL release for a package. The warning lists it, and the platform beside it stays.
func TestCSAFHardwarePlatformIsNoRHELRelease(t *testing.T) {
	for _, hardware := range []string{"cpe:/h:redhat:enterprise_linux:10", "cpe:2.3:h:redhat:enterprise_linux:10:*:*:*:*:*:*:*"} {
		advs, coverage, err := ParseCSAFWithCoverage([]byte(`{"product_tree":{"full_product_names":[
			{"product_id":"software","product_identification_helper":{"cpe":"cpe:/o:redhat:rhel_eus:10.0"}},
			{"product_id":"hardware","product_identification_helper":{"cpe":"` + hardware + `"}},
			{"product_id":"firefox","product_identification_helper":{"purl":"pkg:rpm/redhat/firefox@153.8.0-1.el10_0?arch=x86_64"}}],
			"relationships":[
			{"category":"default_component_of","product_reference":"firefox","relates_to_product_reference":"software","full_product_name":{"product_id":"a"}},
			{"category":"default_component_of","product_reference":"firefox","relates_to_product_reference":"hardware","full_product_name":{"product_id":"b"}}]},
			"vulnerabilities":[{"cve":"CVE-2099-10010","product_status":{"fixed":["a","b"]}}]}`))
		if err != nil {
			t.Fatal(err)
		}
		if got, want := associationsOf(advs), []eusAssociation{
			{cve: "CVE-2099-10010", ecosystem: "Red Hat:10.0", pkg: "firefox", fixed: "0:153.8.0-1.el10_0"},
		}; !reflect.DeepEqual(got, want) {
			t.Errorf("%s: associations %+v, want %+v", hardware, got, want)
		}
		if len(coverage.Unresolved) != 1 || coverage.Unresolved[0].PlatformID != "hardware" || coverage.Unresolved[0].Reason != CSAFReasonUnsupportedPlatform {
			t.Errorf("%s: coverage %+v", hardware, coverage.Unresolved)
		}
	}
}

func TestRHELMajorFromCPEPart(t *testing.T) {
	for cpe, want := range map[string]bool{
		"cpe:/o:redhat:enterprise_linux:9": true, "cpe:/a:redhat:enterprise_linux:9::appstream": true, "cpe:/O:redhat:enterprise_linux:9": true,
		"cpe:/:redhat:enterprise_linux:9": true, "cpe:2.3:*:redhat:enterprise_linux:9:*:*:*:*:*:*:*": true, "cpe:2.3:-:redhat:enterprise_linux:9:*:*:*:*:*:*:*": true,
		"cpe:/h:redhat:enterprise_linux:9": false, "cpe:/H:redhat:enterprise_linux:9": false, "cpe:2.3:h:redhat:enterprise_linux:9:*:*:*:*:*:*:*": false,
	} {
		if major, ok := rhelMajorFromCPE(cpe); ok != want || ok && major != "9" {
			t.Errorf("rhelMajorFromCPE(%q) = %q, %v", cpe, major, ok)
		}
	}
}

// A report lives as long as the run that merges it, so a hostile id must not stay in it as a whole.
func TestCSAFCoverageBoundsItsText(t *testing.T) {
	long := strings.Repeat("é", maxCSAFCoverageText)
	var report CSAFCoverage
	for _, end := range []string{"a", "b"} {
		report.record(long, long+"cpe", CSAFReasonNoPURL, long+end)
		report.record(long, long+"cpe", CSAFReasonNoPURL, long+end)
	}
	report.record(long+"other", "", CSAFReasonNoPURL, "short")
	report.publish()
	var merged CSAFCoverage
	merged.Merge(report)
	merged.Merge(report)
	if !reflect.DeepEqual(merged.Unresolved, report.Unresolved) || len(merged.Unresolved) != 2 || merged.BindingCount() != 3 {
		t.Fatalf("merged %+v, report %+v", merged.Unresolved, report.Unresolved)
	}
	for key, entry := range merged.index {
		for _, text := range append([]string{key.platformID, key.platformCPE}, entry.retained...) {
			if len(text) > maxCSAFCoverageText || !utf8.ValidString(text) {
				t.Errorf("%d bytes: %q", len(text), text)
			}
		}
	}
	if exact := strings.Repeat("a", maxCSAFCoverageText); boundedCoverageText(exact) != exact {
		t.Error("a text at the bound changed")
	}
}

// Merge stops at the first platform that does not fit. That must give what recording the union gives.
func TestCSAFCoverageMergeAtTheEntryBound(t *testing.T) {
	record := func(report *CSAFCoverage, prefix string, count int) {
		for i := range count {
			report.record(prefix+strconv.Itoa(1000+i), "", CSAFReasonNoPURL, "b1")
			report.record(prefix+strconv.Itoa(1000+i), "", CSAFReasonNoPURL, "b2")
		}
	}
	for _, prefixes := range [][]string{{"late", "retained"}, {"early", "retained"}, {"early", "late", "retained"}, {"retained"}, {"zz"}} {
		var merged, other, union CSAFCoverage
		record(&merged, "retained", maxCSAFCoverageEntries)
		record(&union, "retained", maxCSAFCoverageEntries)
		for _, prefix := range prefixes {
			record(&other, prefix, 3)
			record(&union, prefix, 3)
		}
		other.publish()
		union.publish()
		merged.Merge(other)
		if !reflect.DeepEqual(merged.Unresolved, union.Unresolved) || merged.EntriesTruncated != union.EntriesTruncated {
			t.Errorf("%v: merged %d entries, truncated=%v, union %d entries, truncated=%v", prefixes, len(merged.Unresolved), merged.EntriesTruncated, len(union.Unresolved), union.EntriesTruncated)
		}
	}
}
