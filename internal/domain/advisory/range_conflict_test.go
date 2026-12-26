package advisory

import (
	"reflect"
	"testing"
)

func goRange(events ...Event) Range { return Range{Type: "SEMVER", Events: events} }

func cryptoObservation(record, introduced string) Observation {
	return Observation{
		SourceType: "osv", SourceID: record, RecordID: record, Status: StatusActive,
		Advisory: Advisory{
			ID: record, Aliases: []string{"CVE-2026-46595"},
			Affected: []AffectedPackage{{
				Ecosystem: "Go", Package: "golang.org/x/crypto", FixedVersion: "0.52.0",
				Ranges: []Range{goRange(Event{Introduced: introduced}, Event{Fixed: "0.52.0"})},
			}},
		},
	}
}

// The Go vulnerability database starts the range at 0.43.0 and the GitHub record starts it at 0. The merged
// advisory still matches both older versions, and now says which range includes them, in both input orders.
func TestMergedGoRangesReportDisagreementForTheInstalledVersion(t *testing.T) {
	goRecord := cryptoObservation("GO-2026-5023", "0.43.0")
	ghsa := cryptoObservation("GHSA-X527-X647-Q7GG", "0")
	orders := map[string][]Observation{"go first": {goRecord, ghsa}, "ghsa first": {ghsa, goRecord}}
	cases := []struct {
		version   string
		matched   bool
		conflict  bool
		including []string
		excluding []string
	}{
		{"0.36.0", true, true, []string{">= 0, < 0.52.0"}, []string{">= 0.43.0, < 0.52.0"}},
		{"0.38.0", true, true, []string{">= 0, < 0.52.0"}, []string{">= 0.43.0, < 0.52.0"}},
		{"0.43.0", true, false, nil, nil},
		{"0.51.0", true, false, nil, nil},
		{"0.52.0", false, false, nil, nil},
	}
	for name, observations := range orders {
		merged, err := Merge(observations)
		if err != nil {
			t.Fatalf("%s: merge: %v", name, err)
		}
		for _, tc := range cases {
			matched, fixed := merged.Advisory.Match("Go", "golang.org/x/crypto", tc.version, "")
			if matched != tc.matched {
				t.Fatalf("%s %s: matched=%v want %v", name, tc.version, matched, tc.matched)
			}
			if matched && fixed != "0.52.0" {
				t.Fatalf("%s %s: fixed=%q want 0.52.0", name, tc.version, fixed)
			}
			got, conflict := merged.Advisory.RangeDisagreement("Go", "golang.org/x/crypto", tc.version, "")
			if conflict != tc.conflict {
				t.Fatalf("%s %s: conflict=%v want %v (%+v)", name, tc.version, conflict, tc.conflict, got)
			}
			if !conflict {
				continue
			}
			if !reflect.DeepEqual(got.Including, tc.including) || !reflect.DeepEqual(got.Excluding, tc.excluding) {
				t.Fatalf("%s %s: including=%v excluding=%v", name, tc.version, got.Including, got.Excluding)
			}
			want := "Affected ranges for golang.org/x/crypto disagree at " + tc.version +
				": included by >= 0, < 0.52.0, excluded by >= 0.43.0, < 0.52.0. Review which source record applies."
			if got.Sentence() != want {
				t.Fatalf("%s %s: sentence=%q", name, tc.version, got.Sentence())
			}
		}
	}
}

// Each record alone is self-consistent, so neither reports a disagreement for any version.
func TestSingleRecordRangesNeverDisagree(t *testing.T) {
	for _, record := range []Observation{cryptoObservation("GO-2026-5023", "0.43.0"), cryptoObservation("GHSA-X527-X647-Q7GG", "0")} {
		for _, version := range []string{"0.36.0", "0.43.0", "0.52.0"} {
			if got, conflict := record.Advisory.RangeDisagreement("Go", "golang.org/x/crypto", version, ""); conflict {
				t.Fatalf("%s %s: unexpected disagreement %+v", record.RecordID, version, got)
			}
		}
	}
}

func TestRangeDisagreementKeepsDisjointAndAdjacentRangesValid(t *testing.T) {
	block := func(ranges ...Range) AffectedPackage {
		return AffectedPackage{Ecosystem: "Go", Package: "example.com/mod", Ranges: ranges}
	}
	cases := []struct {
		name     string
		affected []AffectedPackage
		version  string
		conflict bool
	}{
		{
			name: "disjoint intervals in separate blocks",
			affected: []AffectedPackage{
				block(goRange(Event{Introduced: "1.0.0"}, Event{Fixed: "1.5.0"})),
				block(goRange(Event{Introduced: "2.0.0"}, Event{Fixed: "2.3.0"})),
			},
			version: "1.2.0",
		},
		{
			name: "adjacent intervals share a value across kinds only",
			affected: []AffectedPackage{
				block(goRange(Event{Introduced: "1.0.0"}, Event{Fixed: "1.5.0"})),
				block(goRange(Event{Introduced: "1.5.0"}, Event{Fixed: "2.0.0"})),
			},
			version: "1.2.0",
		},
		{
			name: "same lower bound, different fixed releases",
			affected: []AffectedPackage{
				block(goRange(Event{Introduced: "1.0.0"}, Event{Fixed: "1.5.0"})),
				block(goRange(Event{Introduced: "1.0.0"}, Event{Fixed: "1.4.0"})),
			},
			version:  "1.4.2",
			conflict: true,
		},
		{
			name: "a block with no range data is not an excluding answer",
			affected: []AffectedPackage{
				block(goRange(Event{Introduced: "0"}, Event{Fixed: "0.52.0"})),
				{Ecosystem: "Go", Package: "example.com/mod"},
			},
			version: "0.36.0",
		},
		{
			name: "a block listing only explicit versions is not compared",
			affected: []AffectedPackage{
				block(goRange(Event{Introduced: "0"}, Event{Fixed: "0.52.0"})),
				{Ecosystem: "Go", Package: "example.com/mod", Versions: []string{"0.50.0"}, Ranges: []Range{goRange(Event{Introduced: "0.43.0"}, Event{Fixed: "0.52.0"})}},
			},
			version: "0.36.0",
		},
		{
			name: "a GIT range cannot be evaluated and is not compared",
			affected: []AffectedPackage{
				block(goRange(Event{Introduced: "0"}, Event{Fixed: "0.52.0"})),
				block(Range{Type: "GIT", Events: []Event{{Introduced: "0"}, {Fixed: "0.52.0"}}}),
			},
			version: "0.36.0",
		},
		{
			name: "another package is not compared",
			affected: []AffectedPackage{
				block(goRange(Event{Introduced: "0"}, Event{Fixed: "0.52.0"})),
				{Ecosystem: "Go", Package: "example.com/other", Ranges: []Range{goRange(Event{Introduced: "0.43.0"}, Event{Fixed: "0.52.0"})}},
			},
			version: "0.36.0",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			a := Advisory{ID: "GHSA-TEST", Affected: tc.affected}
			if got, conflict := a.RangeDisagreement("Go", "example.com/mod", tc.version, ""); conflict != tc.conflict {
				t.Fatalf("conflict=%v want %v (%+v)", conflict, tc.conflict, got)
			}
		})
	}
}

// GO-2026-7051 and GO-2026-7052 both affect golang.org/x/net before 0.64.0. A version inside the shared
// range matches without a disagreement, and the fixed boundary does not match.
func TestAgreeingGoRecordsMatchWithoutDisagreement(t *testing.T) {
	record := func(id string) Observation {
		return Observation{
			SourceType: "osv", SourceID: id, RecordID: id, Status: StatusActive,
			Advisory: Advisory{ID: id, Affected: []AffectedPackage{{
				Ecosystem: "Go", Package: "golang.org/x/net", FixedVersion: "0.64.0",
				Ranges: []Range{goRange(Event{Introduced: "0"}, Event{Fixed: "0.64.0"})},
			}}},
		}
	}
	for _, id := range []string{"GO-2026-7051", "GO-2026-7052"} {
		a := record(id).Advisory
		if matched, fixed := a.Match("Go", "golang.org/x/net", "0.62.0", ""); !matched || fixed != "0.64.0" {
			t.Fatalf("%s v0.62.0: matched=%v fixed=%q", id, matched, fixed)
		}
		if matched, _ := a.Match("Go", "golang.org/x/net", "0.64.0", ""); matched {
			t.Fatalf("%s v0.64.0 must not match", id)
		}
		if _, conflict := a.RangeDisagreement("Go", "golang.org/x/net", "0.62.0", ""); conflict {
			t.Fatalf("%s: an agreeing record reported a disagreement", id)
		}
	}
}

// An explicit 0.0.0 release is an ordinary lower bound, not the open start, so a Go pseudo-version of zero
// sits inside a range opened at 0 and outside one opened at 0.0.0. The sentence keeps the two bounds apart.
func TestRangeDisagreementKeepsExplicitZeroReleaseApartFromOpenStart(t *testing.T) {
	a := Advisory{ID: "GHSA-TEST", Affected: []AffectedPackage{
		{Ecosystem: "Go", Package: "example.com/mod", Ranges: []Range{goRange(Event{Introduced: "0"}, Event{Fixed: "0.52.0"})}},
		{Ecosystem: "Go", Package: "example.com/mod", Ranges: []Range{goRange(Event{Introduced: "0.0.0"}, Event{Fixed: "0.52.0"})}},
	}}
	got, conflict := a.RangeDisagreement("Go", "example.com/mod", "0.0.0-20210101000000-abcdef123456", "")
	if !conflict {
		t.Fatal("want a disagreement for a pseudo-version of zero")
	}
	if !reflect.DeepEqual(got.Including, []string{">= 0, < 0.52.0"}) || !reflect.DeepEqual(got.Excluding, []string{">= 0.0.0, < 0.52.0"}) {
		t.Fatalf("including=%v excluding=%v", got.Including, got.Excluding)
	}
}

// The note is scoped to Go modules: other ecosystems keep their findings unchanged.
func TestRangeDisagreementIgnoresOtherEcosystems(t *testing.T) {
	a := Advisory{ID: "GHSA-TEST", Affected: []AffectedPackage{
		{Ecosystem: "npm", Package: "left-pad", Ranges: []Range{goRange(Event{Introduced: "0"}, Event{Fixed: "1.5.0"})}},
		{Ecosystem: "npm", Package: "left-pad", Ranges: []Range{goRange(Event{Introduced: "1.2.0"}, Event{Fixed: "1.5.0"})}},
	}}
	if matched, _ := a.Match("npm", "left-pad", "1.0.0", ""); !matched {
		t.Fatal("the npm match must be unchanged")
	}
	if got, conflict := a.RangeDisagreement("npm", "left-pad", "1.0.0", ""); conflict {
		t.Fatalf("unexpected disagreement outside Go: %+v", got)
	}
}

// The scan-facing projection names the records behind each side of a disagreement, in both input orders. The
// ids stay out of the canonical advisory, so its content hash does not move.
func TestProjectedGoRangesNameTheirRecords(t *testing.T) {
	goRecord := cryptoObservation("GO-2026-5023", "0.43.0")
	ghsa := cryptoObservation("GHSA-X527-X647-Q7GG", "0")
	mirror := cryptoObservation("GHSA-AAAA-AAAA-AAAA", "0")
	for _, tc := range []struct {
		name         string
		observations []Observation
		including    string
	}{
		{"go first", []Observation{goRecord, ghsa}, ">= 0, < 0.52.0 (GHSA-X527-X647-Q7GG)"},
		{"ghsa first", []Observation{ghsa, goRecord}, ">= 0, < 0.52.0 (GHSA-X527-X647-Q7GG)"},
		{"two records share a range", []Observation{ghsa, goRecord, mirror}, ">= 0, < 0.52.0 (GHSA-AAAA-AAAA-AAAA, GHSA-X527-X647-Q7GG)"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			merged, err := Merge(tc.observations)
			if err != nil {
				t.Fatal(err)
			}
			projected := merged.Project()
			got, conflict := projected.RangeDisagreement("Go", "golang.org/x/crypto", "0.36.0", "")
			if !conflict || !reflect.DeepEqual(got.Including, []string{tc.including}) ||
				!reflect.DeepEqual(got.Excluding, []string{">= 0.43.0, < 0.52.0 (GO-2026-5023)"}) {
				t.Fatalf("conflict=%v including=%v excluding=%v", conflict, got.Including, got.Excluding)
			}
			for _, affected := range merged.Advisory.Affected {
				if affected.Records != nil {
					t.Fatalf("the canonical advisory carries record ids: %+v", affected)
				}
			}
			want, err := merged.ContentHash()
			if err != nil {
				t.Fatal(err)
			}
			withRecords := merged
			withRecords.Advisory.Affected = projected.Affected
			if hash, err := withRecords.ContentHash(); err != nil || hash != want {
				t.Fatalf("record ids changed the content hash: %s, want %s (err %v)", hash, want, err)
			}
		})
	}
}

func TestProjectionKeepsRecordIDsOutOfOtherEcosystems(t *testing.T) {
	first, second := cryptoObservation("GHSA-AAAA-AAAA-AAAA", "0"), cryptoObservation("GHSA-BBBB-BBBB-BBBB", "0.43.0")
	first.Advisory.Affected[0].Ecosystem, second.Advisory.Affected[0].Ecosystem = "npm", "npm"
	merged, err := Merge([]Observation{first, second})
	if err != nil {
		t.Fatal(err)
	}
	if projected := merged.Project(); !reflect.DeepEqual(projected.Affected, merged.Advisory.Affected) {
		t.Fatalf("projection changed npm blocks: %+v", projected.Affected)
	}
}
