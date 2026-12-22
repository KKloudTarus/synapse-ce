package osv

import (
	"reflect"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/domain/sbom"
)

// TestValidatedFixedVersionsHonorsLimitEvents checks fixed-version candidates against ranges that carry an
// OSV "limit" event. A limit caps its range, so a candidate at or beyond it is outside that range and must
// stay a valid fix; reading the range as open would reject a real fix and drop the remediation version.
func TestValidatedFixedVersionsHonorsLimitEvents(t *testing.T) {
	events := func(pairs ...string) []map[string]string {
		out := make([]map[string]string, 0, len(pairs)/2)
		for i := 0; i+1 < len(pairs); i += 2 {
			out = append(out, map[string]string{pairs[i]: pairs[i+1]})
		}
		return out
	}
	for _, tc := range []struct {
		name         string
		version      string
		ranges       []osvRange
		wantFixed    []string
		wantRejected []string
	}{
		{
			name:    "fix beyond a capped range is accepted",
			version: "1.0.5",
			ranges: []osvRange{
				{Type: "ECOSYSTEM", Events: events("introduced", "0", "fixed", "1.2.0")},
				{Type: "ECOSYSTEM", Events: events("introduced", "1.0.0", "limit", "1.1.0")},
			},
			wantFixed: []string{"1.2.0"},
		},
		{
			name:    "fix exactly at the limit is accepted",
			version: "1.0.5",
			ranges: []osvRange{
				{Type: "ECOSYSTEM", Events: events("introduced", "0", "fixed", "1.1.0")},
				{Type: "ECOSYSTEM", Events: events("introduced", "1.0.0", "limit", "1.1.0")},
			},
			wantFixed: []string{"1.1.0"},
		},
		{
			name:    "fix inside a capped range is still rejected",
			version: "1.0.5",
			ranges: []osvRange{
				{Type: "ECOSYSTEM", Events: events("introduced", "0", "fixed", "1.2.0")},
				{Type: "ECOSYSTEM", Events: events("introduced", "1.0.0", "limit", "1.5.0")},
			},
			wantRejected: []string{"1.2.0"},
		},
		{
			name:    "limit value is never offered as a fix",
			version: "1.0.5",
			ranges: []osvRange{
				{Type: "ECOSYSTEM", Events: events("introduced", "1.0.0", "limit", "1.1.0")},
			},
		},
		{
			name:    "open range without limit keeps rejecting a later fix",
			version: "1.0.5",
			ranges: []osvRange{
				{Type: "ECOSYSTEM", Events: events("introduced", "0", "fixed", "1.2.0")},
				{Type: "ECOSYSTEM", Events: events("introduced", "1.0.0")},
			},
			wantRejected: []string{"1.2.0"},
		},
		{
			name:    "plain fixed range is unchanged",
			version: "1.0.5",
			ranges: []osvRange{
				{Type: "ECOSYSTEM", Events: events("introduced", "0", "fixed", "1.2.0")},
			},
			wantFixed: []string{"1.2.0"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			identity := sbom.ComponentIdentity{Status: sbom.IdentityResolved, Ecosystem: "npm", Package: "left-pad", Version: tc.version}
			affected := []osvAffected{{Package: osvPackage{Ecosystem: "npm", Name: "left-pad"}, Ranges: tc.ranges}}
			fixed, rejected, _ := validatedFixedVersions(identity, affected)
			if !equalStrings(fixed, tc.wantFixed) {
				t.Errorf("fixed = %v, want %v", fixed, tc.wantFixed)
			}
			if !equalStrings(rejected, tc.wantRejected) {
				t.Errorf("rejected = %v, want %v", rejected, tc.wantRejected)
			}
		})
	}
}

func equalStrings(got, want []string) bool {
	if len(got) == 0 && len(want) == 0 {
		return true
	}
	return reflect.DeepEqual(got, want)
}
