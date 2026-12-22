package ownadvisory

import (
	"context"
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/domain/advisory"
	"github.com/KKloudTarus/synapse-ce/internal/domain/sbom"
	"github.com/KKloudTarus/synapse-ce/internal/domain/vulnerability"
)

// A private Python build is offered the published fix when it is an older build of the same lineage, and a
// fix whose order cannot be decided is reported as such instead of as invalid advisory data. The rows are
// the issue's OSV record (introduced 0, fixed 1.0+abc.10) plus controls for an older fix, public versions and
// a release-only bound.
func TestPyPILocalBuildFixThroughScanAndCorrelate(t *testing.T) {
	localFix := advisory.AffectedPackage{
		Ecosystem: "PyPI", Package: "demo",
		Ranges: []advisory.Range{{Type: "ECOSYSTEM", Events: []advisory.Event{{Introduced: "0"}, {Fixed: "1.0+abc.10"}}}},
	}
	for _, test := range []struct {
		name            string
		installed       string
		affected        []advisory.AffectedPackage
		wantHit         bool
		wantFix         string
		wantStatus      string
		wantUnresolved  []string
		wantRejected    []string
		wantMatchUnres  bool
		wantDescription bool
	}{
		{
			name: "older build of the same lineage gets the fix", installed: "1.0+abc.2",
			affected: []advisory.AffectedPackage{localFix},
			wantHit:  true, wantFix: "1.0+abc.10", wantStatus: vulnerability.FixStatusAvailable,
		},
		{
			name: "public release against a local fix is unresolved", installed: "1.0",
			affected: []advisory.AffectedPackage{localFix},
			wantHit:  true, wantStatus: vulnerability.FixStatusOrderUnresolved,
			wantUnresolved: []string{"1.0+abc.10"}, wantMatchUnres: true, wantDescription: true,
		},
		{
			name: "different build tag is unresolved", installed: "1.0+abd",
			affected: []advisory.AffectedPackage{localFix},
			wantHit:  true, wantStatus: vulnerability.FixStatusOrderUnresolved,
			wantUnresolved: []string{"1.0+abc.10"}, wantMatchUnres: true, wantDescription: true,
		},
		{
			name: "newer build of the same lineage is past the fix", installed: "1.0+abc.12",
			affected: []advisory.AffectedPackage{localFix},
			wantHit:  false,
		},
		{
			// The older local fix sits below the installed public version, so it is rejected; the newer public
			// fix of a second range is still offered.
			name: "older fix is still rejected beside a valid one", installed: "2.0+abc.1",
			affected: []advisory.AffectedPackage{localFix, {
				Ecosystem: "PyPI", Package: "demo",
				Ranges: []advisory.Range{{Type: "ECOSYSTEM", Events: []advisory.Event{{Introduced: "2.0"}, {Fixed: "2.1"}}}},
			}},
			wantHit: true, wantFix: "2.1", wantStatus: vulnerability.FixStatusAvailable, wantRejected: []string{"1.0+abc.10"},
		},
		{
			name: "public versions keep their result", installed: "1.0",
			affected: []advisory.AffectedPackage{{
				Ecosystem: "PyPI", Package: "demo",
				Ranges: []advisory.Range{{Type: "ECOSYSTEM", Events: []advisory.Event{{Introduced: "0"}, {Fixed: "1.1"}}}},
			}},
			wantHit: true, wantFix: "1.1", wantStatus: vulnerability.FixStatusAvailable,
		},
		{
			// A bound without a local segment ignores the installed build's local segment, so the build relates
			// to the fix as the release does: equal, not newer, and the match does not hold either.
			name: "release-only fix ignores the local segment", installed: "1.1+abc.2",
			affected: []advisory.AffectedPackage{{
				Ecosystem: "PyPI", Package: "demo",
				Ranges: []advisory.Range{{Type: "ECOSYSTEM", Events: []advisory.Event{{Introduced: "0"}, {Fixed: "1.1"}}}},
			}},
			wantHit: false,
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			adv := advisory.Advisory{ID: "GHSA-demo-0001", Summary: "Demo flaw.", Affected: test.affected}
			store := memStore{byKey: map[string][]advisory.Advisory{"PyPI|demo": {adv}}}
			purl := "pkg:pypi/demo@" + url.PathEscape(test.installed)
			doc := &sbom.SBOM{Components: []sbom.Component{{Name: "demo", Version: test.installed, PURL: purl}}}
			raws, err := New(store).Scan(context.Background(), doc)
			if err != nil {
				t.Fatal(err)
			}
			if !test.wantHit {
				if len(raws) != 0 {
					t.Fatalf("findings = %+v, want none", raws)
				}
				return
			}
			if len(raws) != 1 {
				t.Fatalf("findings = %+v, want one", raws)
			}
			if raws[0].MatchUnresolved != test.wantMatchUnres {
				t.Errorf("raw MatchUnresolved = %v, want %v", raws[0].MatchUnresolved, test.wantMatchUnres)
			}
			vulns := vulnerability.Correlate(raws)
			if len(vulns) != 1 {
				t.Fatalf("correlated = %+v, want one", vulns)
			}
			v := vulns[0]
			if v.FixedVersion != test.wantFix || v.FixStatus != test.wantStatus {
				t.Fatalf("fix = %q status %q (reason %q), want %q status %q", v.FixedVersion, v.FixStatus, v.FixReason, test.wantFix, test.wantStatus)
			}
			if v.FixStatus == vulnerability.FixStatusAdvisoryInvalid {
				t.Fatalf("valid advisory data must not read as invalid: %+v", v)
			}
			if !slices.Equal(v.UnresolvedFixedVersions, test.wantUnresolved) {
				t.Errorf("unresolved fixes = %v, want %v", v.UnresolvedFixedVersions, test.wantUnresolved)
			}
			if !slices.Equal(v.RejectedFixedVersions, test.wantRejected) {
				t.Errorf("rejected fixes = %v, want %v", v.RejectedFixedVersions, test.wantRejected)
			}
			if v.MatchUnresolved != test.wantMatchUnres {
				t.Errorf("MatchUnresolved = %v, want %v", v.MatchUnresolved, test.wantMatchUnres)
			}
			hasSentence := strings.Contains(v.Description, "This match is unresolved")
			if hasSentence != test.wantDescription {
				t.Errorf("description %q: unresolved sentence = %v, want %v", v.Description, hasSentence, test.wantDescription)
			}
		})
	}
}
