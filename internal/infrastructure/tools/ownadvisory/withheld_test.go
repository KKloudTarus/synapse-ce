package ownadvisory

import (
	"context"
	"errors"
	"reflect"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/domain/advisory"
	"github.com/KKloudTarus/synapse-ce/internal/domain/sbom"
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
