package memory

import (
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/domain/advisory"
)

// A CSAF document temporarily connects another source's GHSA to a CVE.
// Emptying the document must restore the GHSA without reimporting that source.
func TestEmptyDocumentRestoresIndependentGHSA(t *testing.T) {
	const cve, ghsa = "CVE-2099-0001", "GHSA-AAAA-AAAA-AAAA"
	m := NewAdvisoryMaterializer()
	write := func(record advisory.ObservationRecord) {
		t.Helper()
		if _, err := m.Materialize(t.Context(), []advisory.ObservationRecord{record}); err != nil {
			t.Fatal(err)
		}
	}
	check := func(pkg, want string) {
		t.Helper()
		got, err := m.ByPackage(t.Context(), "npm", pkg)
		if err != nil {
			t.Fatal(err)
		}
		var active []string
		for _, item := range got {
			if !item.Withdrawn {
				active = append(active, item.ID)
			}
		}
		if want == "" && len(active) == 0 {
			return
		}
		if len(active) != 1 || active[0] != want {
			t.Fatalf("package %s: active advisories %v, want %q", pkg, active, want)
		}
	}
	write(advisory.ObservationRecord{Observation: advisory.Observation{
		SourceType: "osv", SourceID: "independent", RecordID: ghsa, Status: advisory.StatusActive,
		Advisory: advisory.Advisory{ID: ghsa, Affected: []advisory.AffectedPackage{{Ecosystem: "npm", Package: "bravo", Versions: []string{"1.0.0"}}}},
	}})
	check("bravo", ghsa)
	document := csafDocumentRecord("D", cve, "npm", ghsa)
	write(document)
	check("kernel", cve)
	check("bravo", cve)
	document.Observation.Advisory = advisory.Advisory{ID: cve, Document: "D"}
	write(document)
	check("kernel", "")
	check("bravo", ghsa)
}
