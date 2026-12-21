package ownsbom

import "testing"

// TestNPMRangeSatisfied pins the range forms npm documents, including partial versions, hyphen ranges and
// the rule that a prerelease only satisfies a range that names a prerelease of the same release.
func TestNPMRangeSatisfied(t *testing.T) {
	for _, tc := range []struct {
		rng, version string
		want         bool
	}{
		{"1.0.0 - 2.0.0", "1.2.3", true},
		{"1.0.0 - 2.0.0", "2.2.3", false},
		{"1.2 - 2.3", "2.3.9", true},
		{"1.2 - 2.3", "2.4.0", false},
		{"1.2.3 - 2", "2.9.9", true},
		{"^1.2.3+build", "1.3.0", true},
		{"^1.2.3+build", "2.0.0", false},
		{"*", "1.2.3", true},
		{"", "1.2.3", true},
		{"x", "1.2.3", true},
		{"*", "1.2.3-foo", false},
		{">=1.0.0", "1.0.0", true},
		{">= 1.0.0", "1.0.0", true},
		{">=1.2.3", "1.2.2", false},
		{">1.0.0", "1.1.0", true},
		{">1.2", "1.2.9", false},
		{">1.2", "1.3.0", true},
		{">1.2", "1.3.0-beta", false},
		{"<=2.0.0", "2.0.0", true},
		{"<=1.2", "1.2.9", true},
		{"<=1.2.3", "1.2.3-beta", false},
		{"<2.0.0", "1.9999.9999", true},
		{"<1.2", "1.1.1", true},
		{"<1.2", "1.2.0", false},
		{"<1", "1.0.0-beta", false},
		{"0.1.20 || 1.2.4", "1.2.4", true},
		{">=0.2.3 || <0.0.1", "0.0.0", true},
		{"2.x.x", "2.1.3", true},
		{"2.x.x", "3.1.3", false},
		{"1.2.x || 2.x", "2.1.3", true},
		{"1.2.x || 2.x", "3.1.3", false},
		{"=0.7.x", "0.7.0-asdf", false},
		{"~1.2.3", "1.2.9", true},
		{"~1.2.3", "1.3.0", false},
		{"~1", "1.9.0", true},
		{"~> 1", "1.2.3", true},
		{"~1.2.1 >=1.2.3", "1.2.3", true},
		{"~1.2.1 >=1.2.3", "1.2.2", false},
		{"~v0.5.4-beta", "0.5.4-alpha", false},
		{"^1.2.3", "1.9.9", true},
		{"^1.2.3", "2.0.0", false},
		{"^1.2.3", "1.2.3-beta", false},
		{"^1.2", "1.2.0-pre", false},
		{"^1.2.3-alpha", "1.2.3-pre", true},
		{"^1.2.3-alpha", "1.2.4-alpha", false},
		{"^0.2.3", "0.2.9", true},
		{"^0.2.3", "0.3.0", false},
		{"^0.0.3", "0.0.3", true},
		{"^0.0.3", "0.0.4", false},
		{"^0.0", "0.0.9", true},
		{"^0.0", "0.1.0", false},
		{"^0.x", "0.9.0", true},
		{"^0.x", "1.0.0", false},
		{"^0.0.1-alpha", "0.0.1-beta", true},
		{"latest", "1.2.3", false},
		{"^1.0.0", "1.0", false},
		{"^1.0.0", "", false},
		{"1.x || foo", "1.5.0", false},
		{"^1.0.0 || latest", "1.5.0", false},
		{"^1.0.0 || file:../x", "1.5.0", false},
		{"^1.0.0 || >=1.2.3<2", "1.5.0", false},
		{"foo || *", "1.0.0", false},
		{"==1.2.3", "1.2.3", false},
		{"==1.2", "1.2.5", true},
		{"~=1.2", "1.2.5", true},
		{"1.x.3", "1.2.3", true},
		{"1.x.3", "2.0.0", false},
		{"01.2.3", "1.2.3", false},
		{"^1.0.0", "01.0.0", false},
	} {
		if got := npmRangeSatisfied(tc.version, tc.rng); got != tc.want {
			t.Errorf("npmRangeSatisfied(%q, %q) = %v, want %v", tc.version, tc.rng, got, tc.want)
		}
	}
	for rng, want := range map[string]bool{"": true, "*": true, "x": true, "1.x || *": true, "foo || *": false, "1.x": false, "^1.0.0": false, "latest": false} {
		if got := npmRangeAny(rng); got != want {
			t.Errorf("npmRangeAny(%q) = %v, want %v", rng, got, want)
		}
	}
}
