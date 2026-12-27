package ownadvisory

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
	"unsafe"

	"github.com/KKloudTarus/synapse-ce/internal/domain/advisory"
)

// Entries that repeat a package add their versions to one block. Blocks that end elsewhere stay apart.
func TestJoinRepeatedCVEsKeepsAPackageOnce(t *testing.T) {
	block := func(fixed string, versions ...string) advisory.AffectedPackage {
		affected := advisory.AffectedPackage{Ecosystem: "PyPI", Package: "flask", FixedVersion: fixed, Versions: versions}
		if len(versions) == 0 {
			affected.Ranges = []advisory.Range{{Type: "ECOSYSTEM", Events: []advisory.Event{{Introduced: "0"}, {Fixed: fixed}}}}
		}
		return affected
	}
	entry := func(aliases []string, affected ...advisory.AffectedPackage) advisory.Advisory {
		return advisory.Advisory{ID: "CVE-2099-0001", Aliases: aliases, Affected: affected}
	}
	got := joinRepeatedCVEs([]advisory.Advisory{
		entry([]string{"B", "A"}, block("", "2.0")), entry([]string{"A"}, block("", "1.0"), block("3.0")), entry(nil, block("", "2.0", "1.5")),
		entry(nil, block("4.0")), entry(nil, block("3.0")), entry(nil, block("3.0", "1.0")),
	})
	var blocks []string
	for _, affected := range got[0].Affected {
		blocks = append(blocks, fmt.Sprintf("%s %v %d", affected.FixedVersion, affected.Versions, len(affected.Ranges)))
	}
	if want := []string{" [1.0 1.5 2.0] 0", "3.0 [] 1", "4.0 [] 1", "3.0 [1.0] 0"}; len(got) != 1 || !slices.Equal(blocks, want) {
		t.Errorf("blocks %q, want %q", blocks, want)
	}
	if !slices.Equal(got[0].Aliases, []string{"A", "B"}) {
		t.Errorf("aliases %v", got[0].Aliases)
	}
}

// A small document can repeat a CVE many times with one long package name. The joined advisory stays small.
func TestRepeatedCVEsDoNotMultiplyTheirPackages(t *testing.T) {
	entries := strings.TrimSuffix(strings.Repeat(`{"cve":"CVE-2099-0001","product_status":{"known_affected":["P"]}},`, 200), ",")
	document := `{"product_tree":{"full_product_names":[{"product_id":"P","product_identification_helper":{"cpe":"cpe:2.3:a:x:` +
		strings.Repeat("a", 20_000) + `:1.0:*:*:*:*:python:*:*"}}]},"vulnerabilities":[` + entries + `]}`
	advisories, err := ParseCSAF([]byte(document))
	if err != nil || len(advisories) != 1 || len(advisories[0].Affected) != 1 {
		t.Fatalf("%d advisories, err = %v", len(advisories), err)
	}
	// Entries of different CVEs share the name.
	for i := range 200 {
		document = strings.Replace(document, `"CVE-2099-0001"`, fmt.Sprintf(`"CVE-2098-%04d"`, i), 1)
	}
	separate, err := ParseCSAF([]byte(document))
	if err != nil || len(separate) != 200 {
		t.Fatalf("%d advisories, err = %v", len(separate), err)
	}
	if unsafe.StringData(separate[0].Affected[0].Package) != unsafe.StringData(separate[199].Affected[0].Package) {
		t.Error("each entry keeps its own copy of the package name")
	}
	encoded, err := json.Marshal(advisories[0])
	if err != nil || len(encoded) > len(document) {
		t.Errorf("%d bytes from a document of %d, err = %v", len(encoded), len(document), err)
	}
}

// Many CVEs can name one affected RPM package with a long version.
func TestAffectedVersionsAreShared(t *testing.T) {
	data := strings.ReplaceAll(revisionDocument("n", "r", 1, "CVE-2099-0001", "CVE-2099-0002"), `"fixed"`, `"known_affected"`)
	items, err := ParseCSAF([]byte(data))
	if err != nil || len(items) != 2 {
		t.Fatalf("%d advisories, err = %v", len(items), err)
	}
	var versions []string
	for _, item := range items {
		for _, block := range item.Affected {
			for _, event := range block.Ranges[0].Events {
				if event.LastAffected != "" {
					versions = append(versions, event.LastAffected)
				}
			}
		}
	}
	if len(versions) < 2 || unsafe.StringData(versions[0]) != unsafe.StringData(versions[len(versions)-1]) {
		t.Errorf("versions %q do not share their text", versions)
	}
}

// A revision that lists a CVE twice is still complete, so it retracts what it no longer lists.
func TestRevisionWithARepeatedCVERetractsOmissions(t *testing.T) {
	const kept, omitted, document = "CVE-2099-0001", "CVE-2099-0002", `"n" "r"`
	revisions := NewCSAFRevisions(recordsOf(document, 1, kept, omitted))
	data := []byte(revisionDocument("n", "r", 2, kept, kept))
	items, err := ParseCSAF(data)
	if err != nil {
		t.Fatal(err)
	}
	listed, _, removed := revisions.Prepare(data, items)
	if len(listed) != 1 || listed[0].ID != kept || !slices.Equal(removed, []string{omitted}) {
		t.Errorf("listed %+v, removed %v", listed, removed)
	}
}
