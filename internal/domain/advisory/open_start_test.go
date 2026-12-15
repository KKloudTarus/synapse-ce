package advisory

import (
	"encoding/json"
	"testing"
)

// goPseudoFix is a Go vuln DB style fixed bound: the module has no release yet, so the fix is a
// pseudo-version, which SemVer orders below the release 0.0.0.
const goPseudoFix = "0.0.0-20210101000000-abcdef123456"

// TestOpenStartPrecedesEveryFiniteVersion pins the OSV "introduced":"0" open start (#1991). Each case is a
// before / equal / after comparison against the range's bounds. The "was" column records the verdict the
// matcher returned when it rewrote the open start to the literal 0.0.0, so the table doubles as the
// before-and-after comparison: rows where was != want are the disputed decisions.
func TestOpenStartPrecedesEveryFiniteVersion(t *testing.T) {
	cases := []struct {
		name    string
		eco     string
		version string
		ranges  []Range
		want    bool
		was     bool
	}{
		// Go: [open, pseudo-version). Every release lies after the fix; the old rewrite re-opened the range
		// at 0.0.0 after the fixed bound and flagged them (two wrong positives per record), and missed the
		// pseudo-version before the fix.
		{"go pseudo before the fix is affected", "Go", "v0.0.0-20200101000000-aaaaaaaaaaaa", []Range{ecoRange("0", goPseudoFix)}, true, false},
		{"go pseudo equal to the fix is not affected", "Go", "v" + goPseudoFix, []Range{ecoRange("0", goPseudoFix)}, false, false},
		{"go pseudo after the fix is not affected", "Go", "v0.0.0-20220101000000-bbbbbbbbbbbb", []Range{ecoRange("0", goPseudoFix)}, false, false},
		{"go release 0.0.0 after a pseudo fix is not affected", "Go", "v0.0.0", []Range{ecoRange("0", goPseudoFix)}, false, true},
		{"go release 1.0.0 after a pseudo fix is not affected", "Go", "v1.0.0", []Range{ecoRange("0", goPseudoFix)}, false, true},
		{"go release 2.3.4 after a pseudo fix is not affected", "Go", "v2.3.4", []Range{ecoRange("0", goPseudoFix)}, false, true},

		// Go: [open, 1.0.0). A pseudo-version and a pre-release of zero lie inside the open interval.
		{"go pseudo of zero is inside an open range", "Go", "v0.0.0-20200101000000-aaaaaaaaaaaa", []Range{ecoRange("0", "1.0.0")}, true, false},
		{"go prerelease of zero is inside an open range", "Go", "v0.0.0-alpha", []Range{ecoRange("0", "1.0.0")}, true, false},
		{"go release in an open range", "Go", "v0.5.0", []Range{ecoRange("0", "1.0.0")}, true, true},
		{"go prerelease of the fix is affected", "Go", "v1.0.0-rc.1", []Range{ecoRange("0", "1.0.0")}, true, true},
		{"go at the fix is not affected", "Go", "v1.0.0", []Range{ecoRange("0", "1.0.0")}, false, false},

		// Controls: an explicit zero release is a real version, so its pre-release stays outside.
		{"explicit zero release: prerelease below it is not affected", "Go", "v0.0.0-alpha", []Range{ecoRange("0.0.0", "1.0.0")}, false, false},
		{"explicit zero release: equal is affected", "Go", "v0.0.0", []Range{ecoRange("0.0.0", "1.0.0")}, true, true},
		{"explicit zero release: after is affected", "Go", "v0.1.0", []Range{ecoRange("0.0.0", "1.0.0")}, true, true},
		{"npm prerelease below a finite introduced is not affected", "npm", "1.0.0-rc.1", []Range{ecoRange("1.0.0", "2.0.0")}, false, false},

		// Open start with last_affected (inclusive close) keeps its boundary.
		{"open start to last_affected: equal is affected", "npm", "1.2.0", []Range{{Type: "ECOSYSTEM", Events: []Event{{Introduced: "0"}, {LastAffected: "1.2.0"}}}}, true, true},
		{"open start to last_affected: after is not affected", "npm", "1.2.1", []Range{{Type: "ECOSYSTEM", Events: []Event{{Introduced: "0"}, {LastAffected: "1.2.0"}}}}, false, false},

		// Open start with no close: every parseable version is affected, including a pseudo-version.
		{"open start with no close covers a pseudo-version", "Go", "v0.0.0-20200101000000-aaaaaaaaaaaa", []Range{ecoRange("0", "")}, true, false},

		// A re-introduction after a fix keeps the OSV timeline.
		{"open start, fix, re-introduced: between is not affected", "npm", "1.5.0", []Range{{Type: "ECOSYSTEM", Events: []Event{{Introduced: "0"}, {Fixed: "1.2.0"}, {Introduced: "2.0.0"}}}}, false, false},
		{"open start, fix, re-introduced: after is affected", "npm", "2.1.0", []Range{{Type: "ECOSYSTEM", Events: []Event{{Introduced: "0"}, {Fixed: "1.2.0"}, {Introduced: "2.0.0"}}}}, true, true},

		// PyPI: a dev or pre-release of zero lies inside the open interval.
		{"pypi dev release of zero is inside an open range", "PyPI", "0.0.dev1", []Range{ecoRange("0", "1.0")}, true, false},
		{"pypi prerelease of zero is inside an open range", "PyPI", "0a1", []Range{ecoRange("0", "1.0")}, true, false},
		{"pypi explicit zero release keeps its prerelease outside", "PyPI", "0a1", []Range{ecoRange("0.0", "1.0")}, false, false},

		// Debian: a tilde version of zero lies inside the open interval.
		{"debian tilde of zero is inside an open range", "Debian", "0~beta-1", []Range{ecoRange("0", "1.0-2")}, true, false},
		{"debian at the fix is not affected", "Debian", "1.0-2", []Range{ecoRange("0", "1.0-2")}, false, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := Affected(tc.eco, tc.version, tc.ranges, nil); got != tc.want {
				t.Errorf("Affected(%q, %q, %+v) = %v, want %v (literal-0.0.0 matcher returned %v)", tc.eco, tc.version, tc.ranges, got, tc.want, tc.was)
			}
		})
	}
}

// TestOpenStartSurvivesStorageRoundTrip encodes an affected block the way the advisory store does (JSON of
// the domain value), decodes it, normalizes it as Merge does, and checks the open start still precedes every
// finite bound while an ordinary closed interval keeps its verdicts.
func TestOpenStartSurvivesStorageRoundTrip(t *testing.T) {
	stored := AffectedPackage{
		Ecosystem: "Go",
		Package:   "example.com/mod",
		Ranges: []Range{
			{Type: "ECOSYSTEM", Events: []Event{{Introduced: " 0 "}, {Fixed: goPseudoFix}}},
			{Type: "ECOSYSTEM", Events: []Event{{Introduced: "1.2.0"}, {Fixed: "1.3.0"}}},
		},
	}
	blob, err := json.Marshal(stored)
	if err != nil {
		t.Fatal(err)
	}
	var read AffectedPackage
	if err := json.Unmarshal(blob, &read); err != nil {
		t.Fatal(err)
	}
	read = normalizeAffected(read)

	var open, closed *Range
	for i := range read.Ranges {
		switch read.Ranges[i].Events[0].Introduced {
		case "0":
			open = &read.Ranges[i]
		case "1.2.0":
			closed = &read.Ranges[i]
		}
	}
	if open == nil || closed == nil {
		t.Fatalf("round trip lost a range or the open start token: %+v", read.Ranges)
	}

	for _, tc := range []struct {
		version string
		r       *Range
		want    bool
	}{
		{"v0.0.0-20000101000000-000000000000", open, true},
		{"v0.0.0-20200101000000-aaaaaaaaaaaa", open, true},
		{"v" + goPseudoFix, open, false},
		{"v0.0.0", open, false},
		{"v9.9.9", open, false},
		{"v1.1.9", closed, false},
		{"v1.2.0", closed, true},
		{"v1.2.9", closed, true},
		{"v1.3.0", closed, false},
	} {
		if got := Affected(read.Ecosystem, tc.version, []Range{*tc.r}, nil); got != tc.want {
			t.Errorf("after round trip, Affected(%q, %+v) = %v, want %v", tc.version, tc.r.Events, got, tc.want)
		}
	}
}
