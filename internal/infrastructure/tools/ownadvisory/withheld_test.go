package ownadvisory

import (
	"context"
	"errors"
	"reflect"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/domain/advisory"
	"github.com/KKloudTarus/synapse-ce/internal/domain/sbom"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

// withheldStore serves an empty catalog plus a fixed set of withheld records, and records the keys it was
// asked for.
type withheldStore struct {
	memStore
	withheld []ports.WithheldAdvisory
	asked    [][]ports.AdvisoryPackageKey
	err      error
}

func (w *withheldStore) WithheldAdvisories(_ context.Context, keys []ports.AdvisoryPackageKey) ([]ports.WithheldAdvisory, error) {
	w.asked = append(w.asked, keys)
	if w.err != nil {
		return nil, w.err
	}
	want := map[ports.AdvisoryPackageKey]bool{}
	for _, key := range keys {
		want[key] = true
	}
	var out []ports.WithheldAdvisory
	for _, record := range w.withheld {
		for _, affected := range record.Advisory.Affected {
			if want[ports.AdvisoryPackageKey{Ecosystem: affected.Ecosystem, Package: affected.Package}] {
				out = append(out, record)
				break
			}
		}
	}
	return out, nil
}

func withheldNPM(record, pkg string, ranges []advisory.Range) ports.WithheldAdvisory {
	return ports.WithheldAdvisory{
		SourceID: "cli-osv-bulk", RecordID: record, Reason: "multiple_cve_identities",
		Identities: []string{"CVE-2099-0001", "CVE-2099-0002", record},
		Advisory:   advisory.Advisory{ID: record, Affected: []advisory.AffectedPackage{{Ecosystem: "npm", Package: pkg, Ranges: ranges}}},
	}
}

func semverBelow(fixed string) []advisory.Range {
	return []advisory.Range{{Type: "SEMVER", Events: []advisory.Event{{Introduced: "0"}, {Fixed: fixed}}}}
}

func npmComponent(name, version string) sbom.Component {
	return sbom.Component{Name: name, Version: version, PURL: "pkg:npm/" + name + "@" + version}
}

func TestWithheldAdvisoryNoticesRelateEachVersion(t *testing.T) {
	store := &withheldStore{memStore: memStore{byKey: map[string][]advisory.Advisory{}}, withheld: []ports.WithheldAdvisory{
		withheldNPM("GHSA-M5MM-P8H7-M29V", "serialize-javascript", semverBelow("6.0.3")),
		withheldNPM("GHSA-37CH-88JC-XWX2", "path-to-regexp", semverBelow("0.1.10")),
		withheldNPM("GHSA-9WV6-86V2-598J", "path-to-regexp", []advisory.Range{{Type: "UNKNOWN-SCHEME", Events: []advisory.Event{{Introduced: "0"}, {Fixed: "0.1.12"}}}}),
		withheldNPM("GHSA-GONE-GONE-GONE", "path-to-regexp", semverBelow("9.9.9")),
	}}
	store.withheld[3].Advisory.Withdrawn = true
	doc := &sbom.SBOM{Components: []sbom.Component{
		npmComponent("serialize-javascript", "6.0.2"),
		npmComponent("path-to-regexp", "0.1.7"),
		npmComponent("serialize-javascript", "6.0.3"),
		npmComponent("minimist", "1.2.6"),
		npmComponent("serialize-javascript", "6.0.2"), // the same version twice yields one notice
	}}
	got, err := New(store).WithheldAdvisoryNotices(context.Background(), doc)
	if err != nil {
		t.Fatal(err)
	}
	type row struct {
		record, pkg, version string
		relationship         ports.WithheldRelationship
	}
	var rows []row
	for _, notice := range got {
		if notice.SourceID != "cli-osv-bulk" || notice.Reason != "multiple_cve_identities" || len(notice.Identities) != 3 || notice.Ecosystem != "npm" {
			t.Fatalf("notice lost its source identity: %+v", notice)
		}
		rows = append(rows, row{notice.RecordID, notice.Package, notice.Version, notice.Relationship})
	}
	want := []row{
		{"GHSA-37CH-88JC-XWX2", "path-to-regexp", "0.1.7", ports.WithheldAffects},
		{"GHSA-9WV6-86V2-598J", "path-to-regexp", "0.1.7", ports.WithheldUndetermined},
		{"GHSA-M5MM-P8H7-M29V", "serialize-javascript", "6.0.2", ports.WithheldAffects},
		{"GHSA-M5MM-P8H7-M29V", "serialize-javascript", "6.0.3", ports.WithheldExcludes},
	}
	if !reflect.DeepEqual(rows, want) {
		t.Fatalf("notices = %+v\nwant      %+v", rows, want)
	}
	wantKeys := []ports.AdvisoryPackageKey{{Ecosystem: "npm", Package: "minimist"}, {Ecosystem: "npm", Package: "path-to-regexp"}, {Ecosystem: "npm", Package: "serialize-javascript"}}
	if len(store.asked) != 1 || !reflect.DeepEqual(store.asked[0], wantKeys) {
		t.Fatalf("store asked %v, want one sorted query %v", store.asked, wantKeys)
	}
	if got[2].HidesFinding() != true || got[3].HidesFinding() != false || got[1].HidesFinding() != true {
		t.Fatalf("HidesFinding disagrees with the relationship: %+v", got)
	}
}

// The notices do not depend on the order the store returns records or the SBOM lists components.
func TestWithheldAdvisoryNoticesIgnoreOrder(t *testing.T) {
	a := withheldNPM("GHSA-AAAA-AAAA-AAAA", "path-to-regexp", semverBelow("0.1.10"))
	b := withheldNPM("GHSA-BBBB-BBBB-BBBB", "path-to-regexp", semverBelow("0.1.10"))
	c := withheldNPM("GHSA-CCCC-CCCC-CCCC", "serialize-javascript", semverBelow("6.0.3"))
	components := []sbom.Component{npmComponent("serialize-javascript", "6.0.0"), npmComponent("path-to-regexp", "0.1.7")}
	first, err := New(&withheldStore{withheld: []ports.WithheldAdvisory{a, b, c}}).WithheldAdvisoryNotices(context.Background(), &sbom.SBOM{Components: components})
	if err != nil {
		t.Fatal(err)
	}
	reversed := []sbom.Component{components[1], components[0]}
	second, err := New(&withheldStore{withheld: []ports.WithheldAdvisory{c, b, a}}).WithheldAdvisoryNotices(context.Background(), &sbom.SBOM{Components: reversed})
	if err != nil {
		t.Fatal(err)
	}
	if len(first) != 3 || !reflect.DeepEqual(first, second) {
		t.Fatalf("notices depend on order:\n%+v\n%+v", first, second)
	}
}

func TestWithheldAdvisoryNoticesWithoutCapabilityOrMatch(t *testing.T) {
	doc := &sbom.SBOM{Components: []sbom.Component{npmComponent("minimist", "1.2.6")}}
	if got, err := New(memStore{}).WithheldAdvisoryNotices(context.Background(), doc); err != nil || got != nil {
		t.Fatalf("a store without withheld records reported %+v, err=%v", got, err)
	}
	store := &withheldStore{withheld: []ports.WithheldAdvisory{withheldNPM("GHSA-AAAA-AAAA-AAAA", "path-to-regexp", semverBelow("0.1.10"))}}
	if got, err := New(store).WithheldAdvisoryNotices(context.Background(), doc); err != nil || got != nil {
		t.Fatalf("a package no withheld record names reported %+v, err=%v", got, err)
	}
	unresolved := &withheldStore{}
	if got, err := New(unresolved).WithheldAdvisoryNotices(context.Background(), &sbom.SBOM{Components: []sbom.Component{npmComponent("minimist", "")}}); err != nil || got != nil || len(unresolved.asked) != 0 {
		t.Fatalf("a component that cannot be matched must not query the store: %+v asked=%v err=%v", got, unresolved.asked, err)
	}
	failing := &withheldStore{err: errors.New("connection reset")}
	if _, err := New(failing).WithheldAdvisoryNotices(context.Background(), doc); err == nil {
		t.Fatal("a store error was swallowed")
	}
}

// packageLookups keeps the keys Scan used before it was factored out: the Debian source package, the
// Red Hat minor stream ahead of the major one, and nothing for an unresolved version or a modular rpm.
func TestPackageLookups(t *testing.T) {
	for _, tc := range []struct {
		name string
		c    sbom.Component
		want []packageLookup
	}{
		{"npm", npmComponent("path-to-regexp", "0.1.7"), []packageLookup{{"npm", "path-to-regexp", "0.1.7", ""}}},
		{"unresolved", npmComponent("path-to-regexp", ""), nil},
		{"deb source", sbom.Component{Name: "libssl1.1", Version: "1.1.1n-0+deb11u5", PURL: "pkg:deb/debian/libssl1.1@1.1.1n-0+deb11u5?arch=amd64&distro=debian-11&upstream=openssl"},
			[]packageLookup{{"Debian:11", "libssl1.1", "1.1.1n-0+deb11u5", "amd64"}, {"Debian:11", "openssl", "1.1.1n-0+deb11u5", "amd64"}}},
		{"modular rpm", sbom.Component{Name: "nodejs", Version: "18.19.0-1.module+el8.9.0+20869+3d20bd5d", PURL: "pkg:rpm/redhat/nodejs@18.19.0-1.module+el8.9.0+20869+3d20bd5d?arch=x86_64&distro=rhel-8.9"}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := packageLookups(tc.c); !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("packageLookups = %+v, want %+v", got, tc.want)
			}
		})
	}
}

// A commit range beside a version range does not leave the relationship open, and a notice disappears only when
// the catalog covers every identity and block of the withheld record for the scanned version.
func TestWithheldAdvisoryNoticesAgainstRangesAndCatalog(t *testing.T) {
	git := advisory.Range{Type: "GIT", Events: []advisory.Event{{Introduced: "0"}, {Fixed: "0123456789abcdef"}}}
	below := func(fixed string) advisory.Range {
		return advisory.Range{Type: "ECOSYSTEM", Events: []advisory.Event{{Introduced: "0"}, {Fixed: fixed}}}
	}
	events := func(events ...advisory.Event) advisory.Range {
		return advisory.Range{Type: "ECOSYSTEM", Events: events}
	}
	record := func(id string, aliases []string, ranges ...advisory.Range) advisory.Advisory {
		return advisory.Advisory{ID: id, Aliases: aliases, Affected: []advisory.AffectedPackage{{Ecosystem: "PyPI", Package: "demo", Ranges: ranges}}}
	}
	twoCVEs := []string{"CVE-2099-1001", "CVE-2099-1002"}
	joined := record("GHSA-AAAA-AAAA-AAAA", twoCVEs, below("36.0.0"))
	single := record("GHSA-AAAA-AAAA-AAAA", []string{"CVE-2099-1002", "SHARED-1"}, below("36.0.0"))
	first := record("CVE-2099-1001", []string{"GHSA-AAAA-AAAA-AAAA"}, below("36.0.0"))
	second := record("CVE-2099-1002", nil, below("36.0.0"))
	merged := record("CVE-2099-1002", []string{"GHSA-AAAA-AAAA-AAAA"}, below("36.0.0"))
	severe := single
	severe.Severity = shared.SeverityCritical
	scored := func(a advisory.Advisory, score float64) advisory.Advisory {
		a.CVSSScore = score
		return a
	}
	withdrawn := merged
	withdrawn.Withdrawn = true
	doc := &sbom.SBOM{Components: []sbom.Component{{Name: "demo", Version: "35.0.0", PURL: "pkg:pypi/demo@35.0.0"}}}
	for _, tc := range []struct {
		name     string
		withheld advisory.Advisory
		catalog  []advisory.Advisory
		want     ports.WithheldRelationship // empty: no notice
	}{
		{"commit range first, version past the fix", record("GHSA-A", twoCVEs, git, below("0.30.0")), nil, ports.WithheldExcludes},
		{"commit range last, version past the fix", record("GHSA-A", twoCVEs, below("0.30.0"), git), nil, ports.WithheldExcludes},
		{"commit range, version below the fix", record("GHSA-A", twoCVEs, git, below("36.0.0")), nil, ports.WithheldAffects},
		{"only a commit range", record("GHSA-A", twoCVEs, git), nil, ports.WithheldUndetermined},
		{"commit range and an unknown type", record("GHSA-A", twoCVEs, git, advisory.Range{Type: "UNKNOWN-SCHEME"}), nil, ports.WithheldUndetermined},
		{"commit range and a start that cannot be read", record("GHSA-A", twoCVEs, git, events(advisory.Event{Introduced: "release-1"}, advisory.Event{Fixed: "2.0"})), nil, ports.WithheldUndetermined},
		{"commit range and a fix that cannot be read", record("GHSA-A", twoCVEs, git, events(advisory.Event{Introduced: "99.0"}, advisory.Event{Fixed: "release-1"})), nil, ports.WithheldUndetermined},
		{"commit range and a range without a start", record("GHSA-A", twoCVEs, git, events(advisory.Event{Fixed: "2.0"})), nil, ports.WithheldUndetermined},
		{"commit range and an empty range", record("GHSA-A", twoCVEs, events(), git), nil, ports.WithheldUndetermined},
		{"commit range, one readable range and one that is not", record("GHSA-A", twoCVEs, git, events(), below("0.30.0")), nil, ports.WithheldUndetermined},
		{"one CVE is not reported", joined, []advisory.Advisory{first}, ports.WithheldAffects},
		{"every identity is reported", joined, []advisory.Advisory{first, second}, ""},
		{"a catalog range excludes the version", joined, []advisory.Advisory{record("CVE-2099-1001", first.Aliases, below("3.0")), second}, ports.WithheldAffects},
		{"the catalog holds a narrower range", joined, []advisory.Advisory{record("CVE-2099-1001", first.Aliases, below("35.1.0")), second}, ports.WithheldAffects},
		{"the catalog rates the record lower", severe, []advisory.Advisory{merged}, ports.WithheldAffects},
		{"the catalog scores the record lower in the same band", scored(single, 8.8), []advisory.Advisory{scored(merged, 7.0)}, ports.WithheldAffects},
		{"the catalog scores the record the same", scored(single, 8.8), []advisory.Advisory{scored(merged, 8.8)}, ""},
		{"the record merged through another source", single, []advisory.Advisory{merged}, ""},
		{"the merged advisory is withdrawn", single, []advisory.Advisory{withdrawn}, ports.WithheldAffects},
		{"only the owner of the shared alias is reported", single, []advisory.Advisory{record("CVE-2099-1001", []string{"SHARED-1"}, below("36.0.0"))}, ports.WithheldAffects},
	} {
		t.Run(tc.name, func(t *testing.T) {
			store := &withheldStore{
				memStore: memStore{byKey: map[string][]advisory.Advisory{"PyPI|demo": tc.catalog}},
				withheld: []ports.WithheldAdvisory{{SourceID: "cli-osv-bulk", RecordID: tc.withheld.ID, Advisory: tc.withheld}},
			}
			got, err := New(store).WithheldAdvisoryNotices(context.Background(), doc)
			if err != nil {
				t.Fatal(err)
			}
			if tc.want == "" {
				if len(got) != 0 {
					t.Fatalf("notices = %+v, want none", got)
				}
				return
			}
			if len(got) != 1 || got[0].Relationship != tc.want {
				t.Fatalf("notices = %+v, want one %s", got, tc.want)
			}
		})
	}
}

// One package version installed for two architectures gives one notice with the strongest relationship, whatever
// the order of the components.
func TestWithheldAdvisoryNoticesCombineArchitectures(t *testing.T) {
	component := func(arch string) sbom.Component {
		return sbom.Component{Name: "glibc", Version: "2.28-1.el8", PURL: "pkg:rpm/rocky/glibc@2.28-1.el8?arch=" + arch + "&distro=rocky-8.9"}
	}
	lookups := packageLookups(component("x86_64"))
	if len(lookups) != 1 {
		t.Fatalf("lookups = %+v, want one", lookups)
	}
	ecosystem := lookups[0].ecosystem
	block := func(rangeType string, architectures ...string) advisory.AffectedPackage {
		return advisory.AffectedPackage{Ecosystem: ecosystem, Package: "glibc", Architectures: architectures, FixedVersion: "0:2.28-5.el8",
			Ranges: []advisory.Range{{Type: rangeType, Events: []advisory.Event{{Introduced: "0"}, {Fixed: "0:2.28-5.el8"}}}}}
	}
	record := func(id, alias string, blocks ...advisory.AffectedPackage) advisory.Advisory {
		return advisory.Advisory{ID: id, Aliases: []string{alias}, Affected: blocks}
	}
	catalog := []advisory.Advisory{record("CVE-2099-1001", "RLSA-2099:1", block("ECOSYSTEM", "x86_64"))}
	both := []advisory.Advisory{record("CVE-2099-1001", "RLSA-2099:1", block("ECOSYSTEM", "x86_64"), block("ECOSYSTEM", "i686"))}
	for _, tc := range []struct {
		name    string
		blocks  []advisory.AffectedPackage
		catalog []advisory.Advisory
		want    ports.WithheldRelationship // empty: no notice
	}{
		{"unlimited record, catalog covers one architecture", []advisory.AffectedPackage{block("ECOSYSTEM")}, catalog, ports.WithheldAffects},
		{"one block each, catalog covers one architecture", []advisory.AffectedPackage{block("ECOSYSTEM", "x86_64"), block("ECOSYSTEM", "i686")}, catalog, ports.WithheldAffects},
		{"one block each, catalog covers both", []advisory.AffectedPackage{block("ECOSYSTEM", "x86_64"), block("ECOSYSTEM", "i686")}, both, ""},
		{"record limited to one architecture", []advisory.AffectedPackage{block("ECOSYSTEM", "i686")}, nil, ports.WithheldAffects},
		{"undetermined outranks excluded", []advisory.AffectedPackage{block("UNKNOWN-SCHEME", "i686")}, nil, ports.WithheldUndetermined},
		{"excluded outranks covered", []advisory.AffectedPackage{block("ECOSYSTEM", "x86_64")}, catalog, ports.WithheldExcludes},
	} {
		for _, order := range [][]string{{"x86_64", "i686"}, {"i686", "x86_64"}} {
			withheld := record("RLSA-2099:1", "CVE-2099-1001", tc.blocks...)
			store := &withheldStore{
				memStore: memStore{byKey: map[string][]advisory.Advisory{ecosystem + "|glibc": tc.catalog}},
				withheld: []ports.WithheldAdvisory{{SourceID: "s", RecordID: withheld.ID, Advisory: withheld}},
			}
			got, err := New(store).WithheldAdvisoryNotices(context.Background(), &sbom.SBOM{Components: []sbom.Component{component(order[0]), component(order[1])}})
			if err != nil {
				t.Fatal(err)
			}
			if tc.want == "" && len(got) == 0 {
				continue
			}
			if len(got) != 1 || got[0].Relationship != tc.want {
				t.Errorf("%s, %v: notices = %+v, want %q", tc.name, order, got, tc.want)
			}
		}
	}
}

// countingStore counts the catalog reads per package.
type countingStore struct {
	withheldStore
	reads map[string]int
}

func (c *countingStore) ByPackage(ctx context.Context, ecosystem, name string) ([]advisory.Advisory, error) {
	c.reads[ecosystem+"|"+name]++
	return c.withheldStore.ByPackage(ctx, ecosystem, name)
}

// The catalog is read once per package, however many withheld records and versions name it, also when it holds
// nothing for the package.
func TestWithheldAdvisoryNoticesReadEachPackageOnce(t *testing.T) {
	store := &countingStore{reads: map[string]int{}}
	store.withheld = []ports.WithheldAdvisory{
		withheldNPM("GHSA-AAAA-AAAA-AAAA", "path-to-regexp", semverBelow("0.1.10")),
		withheldNPM("GHSA-BBBB-BBBB-BBBB", "path-to-regexp", semverBelow("0.1.12")),
		withheldNPM("GHSA-CCCC-CCCC-CCCC", "minimist", semverBelow("1.2.6")),
	}
	store.byKey = map[string][]advisory.Advisory{"npm|minimist": {store.withheld[2].Advisory}}
	doc := &sbom.SBOM{Components: []sbom.Component{
		npmComponent("path-to-regexp", "0.1.7"), npmComponent("minimist", "1.2.0"), npmComponent("path-to-regexp", "0.1.8"),
		npmComponent("path-to-regexp", "0.1.9"), npmComponent("minimist", "1.2.5"),
	}}
	got, err := New(store).WithheldAdvisoryNotices(context.Background(), doc)
	if err != nil {
		t.Fatal(err)
	}
	if want := map[string]int{"npm|path-to-regexp": 1, "npm|minimist": 1}; len(got) != 6 || !reflect.DeepEqual(store.reads, want) {
		t.Fatalf("%d notices, reads = %v, want 6 and %v", len(got), store.reads, want)
	}
}
