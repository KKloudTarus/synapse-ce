package ownsbom

import (
	"context"
	"strings"
	"testing"
)

func TestParseMavenVersionRange(t *testing.T) {
	cases := []struct {
		spec  string
		ok    bool
		count int
	}{
		{"[1.0,2.0)", true, 1},
		{"(,1.0]", true, 1},
		{"[1.5,)", true, 1},
		{"[1.2]", true, 1},
		{"(,1.0],[1.2,)", true, 2},
		{"(1.0,1.2),(1.2,2.0]", true, 2},
		{" [1.0 , 2.0) ", true, 1},
		{"(1.2)", false, 0},         // a single version must be [x]
		{"[1.2)", false, 0},         // likewise
		{"[2.0,1.0]", false, 0},     // lower above upper
		{"[1.0,1.0)", false, 0},     // identical bounds must both be inclusive
		{"[1.0,2.0", false, 0},      // unclosed
		{"[1.0,2.0),", false, 0},    // trailing comma
		{"[1.0,2.0)1.5", false, 0},  // trailing text after a set
		{"[]", false, 0},            // no version
		{"[1.0,2.0,3.0]", false, 0}, // three bounds
		{"[${v},2.0)", false, 0},    // unresolved property
		{"[abc,2.0)", false, 0},     // a bound the comparator cannot order
		{"1.0", false, 0},           // a soft requirement is not range syntax
	}
	for _, tc := range cases {
		rs, ok := parseMavenVersionRange(tc.spec)
		if ok != tc.ok || len(rs) != tc.count {
			t.Errorf("parseMavenVersionRange(%q) = %d restrictions, ok=%v; want %d, ok=%v", tc.spec, len(rs), ok, tc.count, tc.ok)
		}
	}
}

func TestHighestInMavenRange(t *testing.T) {
	published := []string{"0.9", "1.0", "1.1", "1.2", "1.5", "2.0-alpha-1", "2.0", "2.1-SNAPSHOT", "2.1", "3.0-SNAPSHOT"}
	cases := []struct {
		spec string
		want string
		ok   bool
	}{
		{"[1.0,2.0)", "2.0-alpha-1", true}, // Maven orders 2.0-alpha-1 below 2.0, so the exclusive bound admits it
		{"[1.0,2.0]", "2.0", true},         // inclusive upper bound
		{"[1.0,1.5)", "1.2", true},         // exclusive upper bound drops 1.5
		{"(,1.0]", "1.0", true},            // unbounded below, inclusive above
		{"(,1.0)", "0.9", true},            // unbounded below, exclusive above
		{"[1.5,)", "2.1", true},            // unbounded above: the highest release, never a SNAPSHOT
		{"(2.1,)", "", false},              // exclusive lower bound with nothing above it but a SNAPSHOT
		{"(1.0,1.2),(1.2,2.0]", "2.0", true},
		{"(1.0,1.2),(1.2,1.4]", "1.1", true}, // the gap at 1.2 is honoured
		{"[5.0,6.0)", "", false},             // no published version in range
		{"[2.1-SNAPSHOT,2.1-SNAPSHOT]", "", false},
	}
	for _, tc := range cases {
		rs, ok := parseMavenVersionRange(tc.spec)
		if !ok {
			t.Fatalf("parse %q", tc.spec)
		}
		got, ok := highestInMavenRange(rs, published)
		if got != tc.want || ok != tc.ok {
			t.Errorf("highestInMavenRange(%q) = %q, %v; want %q, %v", tc.spec, got, ok, tc.want, tc.ok)
		}
	}
}

func TestMavenHardPinNeedsNoMetadata(t *testing.T) {
	for spec, want := range map[string]string{"[1.2]": "1.2", "[1.2,1.2]": "1.2"} {
		rs, _ := parseMavenVersionRange(spec)
		if got, ok := mavenHardPin(rs); !ok || got != want {
			t.Errorf("mavenHardPin(%q) = %q, %v", spec, got, ok)
		}
	}
	for _, spec := range []string{"[1.0,2.0)", "(,1.0],[1.2]"} {
		rs, _ := parseMavenVersionRange(spec)
		if _, ok := mavenHardPin(rs); ok {
			t.Errorf("%q is not a hard pin", spec)
		}
	}
}

// metadataStub answers FetchVersions from a map and counts calls.
type metadataStub struct {
	stubFetcher
	versions map[string][]string
	asked    int
	partial  bool // every answer is missing a repository that could not be asked
}

func (m *metadataStub) FetchVersions(_ context.Context, group, artifact string, _ []MavenRepository) ([]string, bool, bool) {
	m.asked++
	v, ok := m.versions[group+":"+artifact]
	return v, ok, !m.partial
}

// Offline, a range is unresolved: it never resolves to its lower bound, and the scan is told.
func TestRangeResolverOfflineIsUnresolvedNotGuessed(t *testing.T) {
	notes := &producerNotes{}
	r := newRangeResolver(context.Background(), nil, nil, notes)
	if v, ok := r.resolve("g", "a", "[1.0,2.0)"); ok || v != "" {
		t.Fatalf("offline range resolved to %q", v)
	}
	if v, ok := r.resolve("g", "a", "[1.4]"); !ok || v != "1.4" {
		t.Fatalf("a hard pin needs no metadata, got %q %v", v, ok)
	}
	got := strings.Join(notes.lines(), "\n")
	if !strings.Contains(got, "g:a declares version range [1.0,2.0)") || !strings.Contains(got, "offline") {
		t.Errorf("the unresolved range must be stated with its reason, got %q", got)
	}
	if strings.Contains(got, "[1.4]") {
		t.Errorf("a resolved pin is not a note, got %q", got)
	}
}

func TestRangeResolverUsesMetadataOnceAndStatesFailures(t *testing.T) {
	stub := &metadataStub{versions: map[string][]string{"g:a": {"1.0", "1.9.3", "2.0"}, "g:empty": {"0.1"}}}
	notes := &producerNotes{}
	r := newRangeResolver(context.Background(), stub, nil, notes)
	for range 3 {
		if v, ok := r.resolve("g", "a", "[1.0,2.0)"); !ok || v != "1.9.3" {
			t.Fatalf("resolve = %q %v, want 1.9.3", v, ok)
		}
	}
	if stub.asked != 1 {
		t.Errorf("one artifact and range must read metadata once, read %d times", stub.asked)
	}
	if _, ok := r.resolve("g", "empty", "[1.0,)"); ok {
		t.Error("no version in range must be unresolved")
	}
	if _, ok := r.resolve("g", "missing", "[1.0,)"); ok {
		t.Error("absent metadata must be unresolved")
	}
	if _, ok := r.resolve("g", "bad", "[1.0"); ok {
		t.Error("a malformed range must be unresolved")
	}
	got := strings.Join(notes.lines(), "\n")
	for _, want := range []string{"no published release version satisfies it", "no repository returned maven-metadata.xml", "the range is malformed"} {
		if !strings.Contains(got, want) {
			t.Errorf("notes must say %q, got %q", want, got)
		}
	}
}
