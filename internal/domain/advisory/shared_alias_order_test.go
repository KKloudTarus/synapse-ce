package advisory

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestSharedAliasDisplacementBoundaries(t *testing.T) {
	a := Observation{SourceID: "a", RecordID: "same", Advisory: Advisory{ID: "CVE-2099-0001", Aliases: []string{"GHSA-SHARED"}}}
	b := Observation{SourceID: "b", RecordID: "same", Advisory: Advisory{ID: "CVE-2099-0002", Aliases: []string{"ghsa-shared", ""}}}
	pair := []Observation{a, b}
	incoming := []ObservationRecord{{Observation: a}}
	winner, displaced, err := MergeImport(pair, incoming, false)
	if err != nil || winner.Advisory.ID != a.Advisory.ID || displaced == nil || displaced.SourceID != "b" || displaced.CanonicalID != b.Advisory.ID {
		t.Fatalf("winner = %s, displaced = %+v, err=%v", winner.Advisory.ID, displaced, err)
	}
	winner, displaced, err = MergeImport([]Observation{b, a}, incoming, false)
	if err != nil || winner.Advisory.ID != a.Advisory.ID || displaced == nil || displaced.SourceID != "b" || displaced.RecordID != "same" {
		t.Fatalf("reversed current: winner = %s, displaced = %+v, err=%v", winner.Advisory.ID, displaced, err)
	}

	// Source id sorts before record id, so a later record in the earlier source wins.
	earlierSource := Observation{SourceID: "a", RecordID: "z", Advisory: Advisory{ID: "CVE-2099-0003", Aliases: []string{"GHSA-SHARED"}}}
	earlierRecord := Observation{SourceID: "b", RecordID: "a", Advisory: Advisory{ID: "CVE-2099-0004", Aliases: []string{"GHSA-SHARED"}}}
	bySource := []Observation{earlierSource, earlierRecord}
	winner, displaced, err = MergeImport(bySource, []ObservationRecord{{Observation: earlierSource}}, false)
	if err != nil || winner.Advisory.ID != earlierSource.Advisory.ID || displaced == nil || displaced.SourceID != "b" || displaced.RecordID != "a" {
		t.Fatalf("source order winner = %s, displaced = %+v, err=%v", winner.Advisory.ID, displaced, err)
	}
	if _, displaced, err := MergeImport(bySource, []ObservationRecord{{Observation: earlierRecord}}, false); displaced != nil || ConflictReasonOf(err) != ConflictMultipleCVEs {
		t.Fatalf("record-later loser displaced = %+v, err=%v", displaced, err)
	}

	unrelated := b
	unrelated.Advisory.Aliases = nil
	if _, d, err := MergeImport([]Observation{a, unrelated}, incoming, false); d != nil || ConflictReasonOf(err) != ConflictDisconnected {
		t.Fatalf("disconnected records: displaced = %+v, err=%v", d, err)
	}
	later := b
	later.SourceID, later.RecordID = a.SourceID, "z"
	sameKey := b
	sameKey.SourceID, sameKey.RecordID = a.SourceID, a.RecordID
	notCurrent := Observation{SourceID: "c", RecordID: "same", Advisory: Advisory{ID: "CVE-2099-0005", Aliases: []string{"GHSA-SHARED"}}}
	multi := a
	multi.Advisory.Aliases = []string{"GHSA-SHARED", "CVE-2099-0003"}
	for _, tc := range []struct {
		name     string
		current  []Observation
		records  []ObservationRecord
		snapshot bool
	}{
		{"later record", []Observation{a, later}, []ObservationRecord{{Observation: later}}, false},
		{"later source", pair, []ObservationRecord{{Observation: b}}, false},
		{"snapshot", pair, incoming, true},
		{"atomic batch", pair, []ObservationRecord{{Observation: a}, {Observation: b}}, false},
		{"ambiguous input", []Observation{multi, b}, []ObservationRecord{{Observation: multi}}, false},
		{"more than two observations", []Observation{a, b, {SourceID: "c", RecordID: "c", Advisory: b.Advisory}}, incoming, false},
		{"equal keys", []Observation{a, sameKey}, incoming, false},
		{"incoming not in current", pair, []ObservationRecord{{Observation: notCurrent}}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, displaced, err := MergeImport(tc.current, tc.records, tc.snapshot); ConflictReasonOf(err) != ConflictMultipleCVEs || displaced != nil {
				t.Fatalf("displaced = %+v, err=%v, want an unresolved conflict", displaced, err)
			}
		})
	}
}

func TestDisplaceRetiresWithoutAliasesOrPackages(t *testing.T) {
	published := time.Date(2099, 1, 2, 3, 4, 5, 0, time.UTC)
	previous := Canonical{
		Advisory: Advisory{
			ID: "cve-2099-0002", Aliases: []string{"GHSA-B", "GHSA-SHARED"}, Summary: "loser",
			Affected: []AffectedPackage{{Ecosystem: "npm", Package: "serialize-javascript", Versions: []string{"6.0.2"}}},
			CPEs:     []CPEMatch{{Criteria: "cpe:2.3:a:vendor:product:*:*:*:*:*:*:*:*", Vulnerable: true}},
		},
		Status: StatusActive, PublishedAt: published, ModifiedAt: published, Sources: []string{"b", "a", "a"},
	}
	retired := Displace(previous)
	want := Canonical{
		Advisory:    Advisory{ID: "CVE-2099-0002", Aliases: []string{}, Summary: "loser"},
		Status:      StatusWithdrawn,
		PublishedAt: published,
		ModifiedAt:  published,
		Sources:     []string{"a", "b"},
	}
	if !reflect.DeepEqual(retired, want) {
		t.Fatalf("Displace = %+v, want %+v", retired, want)
	}
	if !retired.Project().Withdrawn || retired.SupersededBy != "" {
		t.Fatalf("retired projection must be withdrawn with no successor: %+v", retired)
	}
	encoded, err := json.Marshal(retired)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(encoded), `"Aliases":[]`) {
		t.Fatalf("displaced canonical must encode empty JSON array for Aliases: %s", encoded)
	}
	nilAliases := retired
	nilAliases.Advisory.Aliases = nil
	withHash, err := retired.ContentHash()
	if err != nil {
		t.Fatal(err)
	}
	nilHash, err := nilAliases.ContentHash()
	if err != nil {
		t.Fatal(err)
	}
	if withHash != nilHash {
		t.Fatal("empty alias slice must hash like nil so repeat checks never re-revision")
	}
}
