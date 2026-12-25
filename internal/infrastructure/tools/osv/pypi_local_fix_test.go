package osv

import (
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/domain/sbom"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/domain/vulnerability"
)

// The live OSV path splits fixes the same way as the owned store: a same-lineage PyPI build gets the fix,
// an undecidable order is unresolved rather than rejected, and a really older fix is still rejected.
func TestValidatedFixedVersionsPyPILocalBuilds(t *testing.T) {
	ranges := []osvRange{{Type: "ECOSYSTEM", Events: []map[string]string{{"introduced": "0"}, {"fixed": "1.0+abc.10"}}}}
	for _, tc := range []struct {
		version                                 string
		wantFixed, wantRejected, wantUnresolved []string
	}{
		{version: "1.0+abc.2", wantFixed: []string{"1.0+abc.10"}},
		{version: "1.0", wantUnresolved: []string{"1.0+abc.10"}},
		{version: "1.0+abd", wantUnresolved: []string{"1.0+abc.10"}},
		{version: "2.0+abc.1", wantRejected: []string{"1.0+abc.10"}},
	} {
		identity := sbom.ComponentIdentity{Status: sbom.IdentityResolved, Ecosystem: "PyPI", Package: "demo", Version: tc.version}
		affected := []osvAffected{{Package: osvPackage{Ecosystem: "PyPI", Name: "demo"}, Ranges: ranges}}
		fixed, rejected, unresolved := validatedFixedVersions(identity, affected)
		if !equalStrings(fixed, tc.wantFixed) || !equalStrings(rejected, tc.wantRejected) || !equalStrings(unresolved, tc.wantUnresolved) {
			t.Errorf("%s: fixed=%v rejected=%v unresolved=%v, want %v %v %v", tc.version, fixed, rejected, unresolved, tc.wantFixed, tc.wantRejected, tc.wantUnresolved)
		}
	}
}

// Fixes of two lineages are both newer than 0.9, but neither can be placed against the range the other closes.
func TestValidatedFixedVersionsAcrossLocalLineages(t *testing.T) {
	affected := []osvAffected{pypiAffected("1.0+abc.10", "1.0+xyz.3")}
	identity := sbom.ComponentIdentity{Status: sbom.IdentityResolved, Ecosystem: "PyPI", Package: "demo", Version: "0.9"}
	fixed, rejected, unresolved := validatedFixedVersions(identity, affected)
	if len(fixed) != 0 || len(rejected) != 0 || !equalStrings(unresolved, []string{"1.0+abc.10", "1.0+xyz.3"}) {
		t.Fatalf("fixed=%v rejected=%v unresolved=%v, want both unresolved", fixed, rejected, unresolved)
	}
}

// One record that supports the match clears the unresolved mark, whichever record deduplication keeps.
func TestDedupRawsKeepsASupportedMatch(t *testing.T) {
	comp := sbom.Component{Name: "demo", Version: "1.0", PURL: "pkg:pypi/demo@1.0"}
	raw := func(id, severity, fixed string) vulnerability.RawFinding {
		return osvToRaw(comp, osvVuln{ID: id, Aliases: []string{"CVE-2099-1001"}, Affected: []osvAffected{pypiAffected(fixed)},
			DatabaseSpecific: map[string]any{"severity": severity}})
	}
	unresolved, supported := raw("GHSA-demo-0001", "HIGH", "1.0+abc.10"), raw("PYSEC-2099-1", "LOW", "1.1")
	for _, tc := range []struct {
		name string
		in   []vulnerability.RawFinding
		want bool
	}{
		{"unresolved first", []vulnerability.RawFinding{unresolved, supported}, false},
		{"supported first", []vulnerability.RawFinding{supported, unresolved}, false},
		{"no supporting record", []vulnerability.RawFinding{unresolved, unresolved}, true},
	} {
		out := dedupRaws(tc.in)
		if len(out) != 1 || out[0].Severity != shared.SeverityHigh || out[0].MatchUnresolved != tc.want {
			t.Errorf("%s: %+v, want one high finding with MatchUnresolved %v", tc.name, out, tc.want)
		}
	}
}

func pypiAffected(fixes ...string) osvAffected {
	affected := osvAffected{Package: osvPackage{Ecosystem: "PyPI", Name: "demo"}}
	for _, fix := range fixes {
		affected.Ranges = append(affected.Ranges, osvRange{Type: "ECOSYSTEM", Events: []map[string]string{{"introduced": "0"}, {"fixed": fix}}})
	}
	return affected
}
