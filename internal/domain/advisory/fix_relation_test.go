package advisory

import "testing"

func TestFixRelation(t *testing.T) {
	for _, test := range []struct {
		ecosystem, installed, candidate string
		cmp                             int
		comparable, resolved            bool
	}{
		// PyPI follows the local-version contract the matcher applies to range bounds.
		{"PyPI", "1.0+abc.2", "1.0+abc.10", -1, true, true}, // same lineage, numeric segments as integers
		{"PyPI", "1.0+abc.12", "1.0+abc.10", 1, true, true}, // same lineage, the fix is older
		{"PyPI", "1.0+Abc-10", "1.0+abc.10", 0, true, true}, // identical after normalization
		{"PyPI", "1.0", "1.0+abc.10", 0, true, false},       // public release against a local fix
		{"PyPI", "1.0+abd", "1.0+abc.10", 0, true, false},   // different build tag and shape
		{"PyPI", "1.0+cpu", "1.0+cu118", 0, true, false},    // different build tag
		{"PyPI", "1.0+abc.2", "1.1", -1, true, true},        // public versions decide
		{"PyPI", "1.1+abc.2", "1.1", 0, true, true},         // a release-only fix ignores the local segment
		{"PyPI", "2.0+abc.1", "1.0+abc.10", 1, true, true},  // public versions decide even with locals
		{"PyPI", "not a version", "1.0", 0, false, false},   // unparseable
		{"npm", "1.2.3", "1.2.4", -1, true, true},           // other ecosystems keep CompareVersions
		{"npm", "1.2.4", "1.2.3", 1, true, true},
		{"Unknown", "1.0", "1.1", 0, false, false},
	} {
		cmp, comparable, resolved := FixRelation(test.ecosystem, test.installed, test.candidate)
		if comparable != test.comparable || resolved != test.resolved || (resolved && sign(cmp) != test.cmp) {
			t.Errorf("FixRelation(%s, %q, %q) = (%d, %v, %v), want (%d, %v, %v)", test.ecosystem, test.installed, test.candidate,
				cmp, comparable, resolved, test.cmp, test.comparable, test.resolved)
		}
		if test.ecosystem != "PyPI" && comparable {
			want, ok := CompareVersions(test.ecosystem, test.installed, test.candidate)
			if !ok || sign(want) != sign(cmp) {
				t.Errorf("FixRelation(%s) must equal CompareVersions outside PyPI: got %d, CompareVersions %d/%v", test.ecosystem, cmp, want, ok)
			}
		}
	}
}

func TestMatchUnresolved(t *testing.T) {
	localFix := AffectedPackage{
		Ecosystem: "PyPI", Package: "demo",
		Ranges: []Range{{Type: "ECOSYSTEM", Events: []Event{{Introduced: "0"}, {Fixed: "1.0+abc.10"}}}},
	}
	publicRange := AffectedPackage{
		Ecosystem: "PyPI", Package: "demo",
		Ranges: []Range{{Type: "ECOSYSTEM", Events: []Event{{Introduced: "0"}, {Fixed: "1.1"}}}},
	}
	listed := AffectedPackage{Ecosystem: "PyPI", Package: "demo", Versions: []string{"1.0"}}
	for _, test := range []struct {
		name     string
		affected []AffectedPackage
		version  string
		want     bool
	}{
		{"same lineage is supported", []AffectedPackage{localFix}, "1.0+abc.2", false},
		{"public release against a local bound", []AffectedPackage{localFix}, "1.0", true},
		{"different build tag", []AffectedPackage{localFix}, "1.0+abd", true},
		{"a resolved block supports the match", []AffectedPackage{localFix, publicRange}, "1.0", false},
		{"an explicit version supports the match", []AffectedPackage{localFix, listed}, "1.0", false},
		{"no match is never unresolved", []AffectedPackage{publicRange}, "1.2", false},
	} {
		t.Run(test.name, func(t *testing.T) {
			adv := Advisory{ID: "GHSA-demo-0001", Affected: test.affected}
			if got := adv.MatchUnresolved("PyPI", "demo", test.version, ""); got != test.want {
				t.Fatalf("MatchUnresolved(%q) = %v, want %v", test.version, got, test.want)
			}
		})
	}
}
