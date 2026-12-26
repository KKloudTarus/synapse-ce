package advisory

import "testing"

// The expected values below were taken from an independent implementation, the Python packaging library
// (24.0): cmp is (Version(a) > Version(b)) - (Version(a) < Version(b)). The one deliberate difference is the
// public-bound row: packaging's total order puts "1.0+ubuntu.1" above "1.0", but its specifiers treat a
// public bound as matching every local build ("1.0+cu118" is in "<=1.0" and not in "<1.0"), and that
// specifier rule is the contract the matcher follows.
func TestPEP440BoundRelation(t *testing.T) {
	cases := []struct {
		version, bound string
		cmp            int
		resolved       bool
	}{
		{"1.0+ubuntu.1", "1.0", 0, true},              // public bound: local build relates as the release
		{"1.0", "1.0", 0, true},                       // no local on either side
		{"1.0+ubuntu.1", "1.0+ubuntu.1", 0, true},     // identical local
		{"1.0+Ubuntu-1", "1.0+ubuntu.1", 0, true},     // case and separator normalization
		{"1.0+build.007", "1.0+build.7", 0, true},     // numeric segments compare as integers
		{"1.0.0+cu118", "1.0+cu118", 0, true},         // trailing-zero release, same local
		{"1.0+ubuntu.1", "1.0+ubuntu.2", -1, true},    // same lineage, earlier build
		{"1.0+ubuntu.10", "1.0+ubuntu.9", 1, true},    // same lineage, numeric not lexical
		{"1.1+cpu", "1.0+cu118", 1, true},             // public versions decide
		{"0.9", "1.0+cu118", -1, true},                // public versions decide
		{"1.0a1+x", "1.0+x", -1, true},                // pre-release of the public version decides
		{"1.0", "1.0+ubuntu.1", -1, false},            // absent local against a local bound
		{"1.0+cpu", "1.0+cu118", -1, false},           // different build tags
		{"1.0+ubuntu.1", "1.0+ubuntu.1.1", -1, false}, // different segment shape
		{"1.0+1", "1.0+abc", 1, false},                // numeric against alphanumeric segment
	}
	for _, c := range cases {
		cmp, resolved := pep440BoundRelation(c.version, c.bound)
		if cmp != c.cmp || resolved != c.resolved {
			t.Errorf("pep440BoundRelation(%q, %q) = (%d, %v), want (%d, %v)", c.version, c.bound, cmp, resolved, c.cmp, c.resolved)
		}
	}
}

// TestComparePEP440TotalOrder checks the bound sort order against a chain packaging orders strictly
// ascending: absent local < alphanumeric segments < numeric segments, numeric segments as integers, and a
// longer list above its prefix.
func TestComparePEP440TotalOrder(t *testing.T) {
	ascending := []string{"1.0", "1.0+abc", "1.0+abc.1", "1.0+abc.2", "1.0+abc.10", "1.0+abd", "1.0+1", "1.0+2", "1.0+10", "1.0+10.a", "1.0.post1", "1.1+0"}
	for i := range ascending {
		for j := range ascending {
			if got, want := comparePEP440Total(ascending[i], ascending[j]), cmpInt(i, j); got != want {
				t.Errorf("comparePEP440Total(%q, %q) = %d, want %d", ascending[i], ascending[j], got, want)
			}
		}
	}
}

// TestPEP440LocalRangeMatching reconciles the private-build boundaries: equal public releases with
// different local identifiers and with absent local metadata, against fixed, last_affected and introduced
// bounds. onMain records what the matcher returned before local segments were read, for the PR record.
func TestPEP440LocalRangeMatching(t *testing.T) {
	from := Event{Introduced: "0"}
	cases := []struct {
		name      string
		version   string
		events    []Event
		affected  bool
		evaluable bool
		onMain    bool // affected verdict before this change; evaluable was always true
	}{
		{"earlier build of the fixed lineage stays affected", "2.0+ubuntu.1", []Event{from, {Fixed: "2.0+ubuntu.2"}}, true, true, false},
		{"fixed build itself is clear", "2.0+ubuntu.2", []Event{from, {Fixed: "2.0+ubuntu.2"}}, false, true, false},
		{"later build of the fixed lineage is clear", "2.0+ubuntu.3", []Event{from, {Fixed: "2.0+ubuntu.2"}}, false, true, false},
		{"public release against a local fixed build is unresolved and kept", "2.0", []Event{from, {Fixed: "2.0+ubuntu.2"}}, true, false, false},
		{"other build tag against a local fixed build is unresolved and kept", "2.0+cpu", []Event{from, {Fixed: "2.0+cu118"}}, true, false, false},
		{"later build past last_affected is clear", "2.0+ubuntu.2", []Event{from, {LastAffected: "2.0+ubuntu.1"}}, false, true, true},
		{"last_affected build itself is affected", "2.0+ubuntu.1", []Event{from, {LastAffected: "2.0+ubuntu.1"}}, true, true, true},
		{"other build tag at a local last_affected is unresolved and kept", "2.0+cpu", []Event{from, {LastAffected: "2.0+cu118"}}, true, false, true},
		{"other build tag at a local introduced is unresolved and kept", "2.0+cpu", []Event{{Introduced: "2.0+cu118"}, {Fixed: "2.1"}}, true, false, true},
		{"local bounds sharing a public version are walked in build order", "2.0+ubuntu.2", []Event{from, {Introduced: "2.0+ubuntu.2"}, {Fixed: "2.0+ubuntu.1"}, {Fixed: "2.1"}}, true, true, false},
		{"public fixed bound clears every local build of it", "2.0+cu118", []Event{from, {Fixed: "2.0"}}, false, true, false},
		{"public last_affected bound keeps every local build of it", "2.0+cu118", []Event{from, {LastAffected: "2.0"}}, true, true, true},
		{"public introduced bound opens every local build of it", "2.0+cu118", []Event{{Introduced: "2.0"}, {Fixed: "2.1"}}, true, true, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			ranges := []Range{{Type: "ECOSYSTEM", Events: c.events}}
			if got := Affected("PyPI", c.version, ranges, nil); got != c.affected {
				t.Errorf("Affected = %v, want %v", got, c.affected)
			}
			if got := RangesEvaluable("PyPI", c.version, ranges); got != c.evaluable {
				t.Errorf("RangesEvaluable = %v, want %v", got, c.evaluable)
			}
			legacy := scheme{compare: comparePEP440, valid: validPEP440}
			if got := affectedInRange(c.version, c.events, legacy); got != c.onMain {
				t.Errorf("legacy verdict = %v, recorded onMain %v", got, c.onMain)
			}
		})
	}
}

// TestPEP440PublicRelationsUnchanged compares every public-bound range verdict before and after the
// local-segment contract over a corpus of candidates (with and without local segments) and bounds. No
// public-bound verdict may change, and every input stays evaluable. It also counts, for bounds that carry a
// local segment, how many relations the contract supports and how many it leaves unresolved.
func TestPEP440PublicRelationsUnchanged(t *testing.T) {
	candidates := []string{"0.9", "1.0.dev1", "1.0a1", "1.0rc1", "1.0", "1.0+cpu", "1.0+cu118", "1.0+ubuntu.1", "1.0+ubuntu.2", "1.0.post1", "1.0.post1+local.3", "1.1", "1.1+cu118", "2!0.5"}
	publicBounds := []string{"0.9", "1.0a1", "1.0", "1.0.post1", "1.1", "2!0.5"}
	localBounds := []string{"1.0+cu118", "1.0+ubuntu.1", "1.0+ubuntu.2", "1.0.post1+local.1", "1.1+cu118"}
	legacy := scheme{compare: comparePEP440, valid: validPEP440}
	shapes := func(bound string) [][]Event {
		return [][]Event{
			{{Introduced: "0"}, {Fixed: bound}},
			{{Introduced: "0"}, {LastAffected: bound}},
			{{Introduced: bound}},
			{{Introduced: "0"}, {Limit: bound}},
			{{Introduced: bound}, {Fixed: "3.0"}},
		}
	}
	changed := 0
	for _, version := range candidates {
		for _, bound := range publicBounds {
			for _, events := range shapes(bound) {
				before := affectedInRange(version, events, legacy)
				after := affectedInRange(version, events, pep440Scheme)
				if before != after {
					changed++
					t.Errorf("public bound verdict changed: version %q events %+v: %v -> %v", version, events, before, after)
				}
				if !RangesEvaluable("PyPI", version, []Range{{Type: "ECOSYSTEM", Events: events}}) {
					t.Errorf("public bound reported unresolved: version %q events %+v", version, events)
				}
			}
		}
	}
	supported, unresolved := 0, 0
	for _, version := range candidates {
		for _, bound := range localBounds {
			if _, ok := pep440BoundRelation(version, bound); ok {
				supported++
			} else {
				unresolved++
			}
		}
	}
	t.Logf("public-bound verdicts changed: %d; local-bound relations: %d supported, %d unresolved", changed, supported, unresolved)
	if supported != 58 || unresolved != 12 {
		t.Errorf("local-bound relations = %d supported, %d unresolved; want 58 and 12", supported, unresolved)
	}
}

// TestPEP440LocalMultiIntervalMatchesSeparateRanges checks that one range holding several intervals gives the
// same verdict as the same intervals in separate ranges. A resolved bound above the version must not end the
// walk before a later opening that is unresolved at the same public version, and an earlier interval that
// keeps the version at an unresolved close must not be erased by a later interval the version has passed.
func TestPEP440LocalMultiIntervalMatchesSeparateRanges(t *testing.T) {
	cases := []struct {
		name      string
		version   string
		intervals [][]Event
		affected  bool
	}{
		{"later unresolved opening after a resolved interval above the version", "1.0+a.1",
			[][]Event{{{Introduced: "1.0+a.2"}, {Fixed: "1.0+a.3"}}, {{Introduced: "1.0+b"}, {Fixed: "2.0"}}}, true},
		{"later unresolved opening after a resolved last_affected above the version", "1.0+a.1",
			[][]Event{{{Introduced: "1.0+a.2"}, {LastAffected: "1.0+a.3"}}, {{Introduced: "1.0+b"}, {Fixed: "2.0"}}}, true},
		{"earlier unresolved close survives a later resolved interval below the version", "1.0+b.2",
			[][]Event{{{Introduced: "0.9"}, {Fixed: "1.0+a.1"}}, {{Introduced: "1.0+b.0"}, {Fixed: "1.0+b.1"}}}, true},
		{"earlier unresolved last_affected survives a later resolved interval below the version", "1.0+b.2",
			[][]Event{{{Introduced: "0.9"}, {LastAffected: "1.0+a.1"}}, {{Introduced: "1.0+b.0"}, {Fixed: "1.0+b.1"}}}, true},
		{"earlier resolved close below the version stays clear before a later passed interval", "1.0+b.2",
			[][]Event{{{Introduced: "0.9"}, {Fixed: "1.0"}}, {{Introduced: "1.0+b.0"}, {Fixed: "1.0+b.1"}}}, false},
		{"resolved intervals on both sides of the version stay clear", "1.0+a.2",
			[][]Event{{{Introduced: "1.0+a.0"}, {Fixed: "1.0+a.1"}}, {{Introduced: "1.0+a.3"}, {Fixed: "2.0"}}}, false},
		{"version inside the first resolved interval stays affected", "1.0+a.2",
			[][]Event{{{Introduced: "1.0+a.1"}, {Fixed: "1.0+a.3"}}, {{Introduced: "1.1"}, {Fixed: "2.0"}}}, true},
		{"public last_affected matching a local build survives a later passed interval of that release", "1.0+b.5",
			[][]Event{{{Introduced: "0"}, {LastAffected: "1.0"}}, {{Introduced: "1.0+b.1"}, {Fixed: "1.0+b.5"}}}, true},
		{"unresolved close among three intervals with the version between local bounds", "1.0+b.2",
			[][]Event{{{Introduced: "0.9"}, {Fixed: "1.0+a.1"}}, {{Introduced: "1.0+b.0"}, {Fixed: "1.0+b.1"}}, {{Introduced: "1.0+b.3"}, {Fixed: "2.0"}}}, true},
		{"version at a resolved local fixed bound between intervals stays clear", "1.0+b.1",
			[][]Event{{{Introduced: "1.0+b.0"}, {Fixed: "1.0+b.1"}}, {{Introduced: "1.0+b.2"}, {Fixed: "2.0"}}}, false},
		{"unresolved fixed close of an interval opening above the version stays clear", "1.0+a.1",
			[][]Event{{{Introduced: "1.0+a.5"}, {Fixed: "1.0+b"}}}, false},
		{"unresolved limit close of an interval opening above the version stays clear", "1.0+a.1",
			[][]Event{{{Introduced: "1.0+a.5"}, {Limit: "1.0+b"}}}, false},
		{"unresolved last_affected close of an interval opening above the version stays clear", "1.0+a.1",
			[][]Event{{{Introduced: "1.0+a.5"}, {LastAffected: "1.0+b"}}}, false},
		{"public intervals are unchanged", "1.5",
			[][]Event{{{Introduced: "1.0"}, {Fixed: "1.2"}}, {{Introduced: "1.4"}, {Fixed: "2.0"}}}, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			var separate []Range
			var combined []Event
			for _, events := range c.intervals {
				separate = append(separate, Range{Type: "ECOSYSTEM", Events: events})
				combined = append(combined, events...)
			}
			// The same intervals listed last to first must give the same verdict.
			var reversed []Event
			for i := len(c.intervals) - 1; i >= 0; i-- {
				reversed = append(reversed, c.intervals[i]...)
			}
			joined := []Range{{Type: "ECOSYSTEM", Events: combined}}
			gotSeparate := Affected("PyPI", c.version, separate, nil)
			gotCombined := Affected("PyPI", c.version, joined, nil)
			gotReversed := Affected("PyPI", c.version, []Range{{Type: "ECOSYSTEM", Events: reversed}}, nil)
			if gotSeparate != c.affected || gotCombined != c.affected || gotReversed != c.affected {
				t.Errorf("Affected separate = %v, combined = %v, reversed = %v, want %v for all", gotSeparate, gotCombined, gotReversed, c.affected)
			}
			if a, b := RangesEvaluable("PyPI", c.version, separate), RangesEvaluable("PyPI", c.version, joined); a != b {
				t.Errorf("RangesEvaluable separate = %v, combined = %v, want equal", a, b)
			}
		})
	}
}

func TestSplitLocal(t *testing.T) {
	got := splitLocal("Ubuntu-1_2.B")
	want := []string{"ubuntu", "1", "2", "b"}
	if len(got) != len(want) {
		t.Fatalf("splitLocal = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("splitLocal = %v, want %v", got, want)
		}
	}
}

func TestFixListed(t *testing.T) {
	for _, test := range []struct {
		name, ecosystem, candidate string
		versions                   []string
		listed, supported          bool
	}{
		{"older builds of the lineage do not list a later one", "PyPI", "1.0+abc.10", []string{"1.0+abc.1", "1.0+abc.2"}, false, false},
		{"the same build after normalization", "PyPI", "1.0+abc.10", []string{"1.0+abc.2", "1.0+ABC-10"}, true, true},
		{"a listed release covers every build", "PyPI", "1.0+abc.10", []string{"1.0"}, true, true},
		{"another lineage is undecided", "PyPI", "1.0+abc.10", []string{"1.0+xyz.1"}, true, false},
		{"another release", "PyPI", "1.0+abc.10", []string{"0.9"}, false, false},
		{"other ecosystems use the plain list", "npm", "1.0.0", []string{"1.0.0"}, true, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			listed, supported := FixListed(test.ecosystem, test.candidate, test.versions)
			if listed != test.listed || supported != test.supported {
				t.Fatalf("FixListed = %v, %v, want %v, %v", listed, supported, test.listed, test.supported)
			}
		})
	}
}
