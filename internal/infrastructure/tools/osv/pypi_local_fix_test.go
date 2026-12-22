package osv

import (
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/domain/sbom"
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
