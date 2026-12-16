package advisory

import (
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestSubsumes(t *testing.T) {
	successor := Canonical{Advisory: Advisory{ID: "CVE-2099-0001", Aliases: []string{"GHSA-AAAA-AAAA-AAAA", "GHSA-BBBB-BBBB-BBBB"}}}
	for _, tc := range []struct {
		name string
		id   string
		want bool
	}{
		{name: "own id", id: "CVE-2099-0001", want: true},
		{name: "alias", id: "GHSA-AAAA-AAAA-AAAA", want: true},
		{name: "alias in other case with spaces", id: " ghsa-bbbb-bbbb-bbbb ", want: true},
		{name: "unrelated canonical", id: "GHSA-CCCC-CCCC-CCCC", want: false},
		{name: "blank", id: "  ", want: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := Subsumes(successor, tc.id); got != tc.want {
				t.Fatalf("Subsumes(%q) = %v, want %v", tc.id, got, tc.want)
			}
		})
	}
}

func TestSupersedeRetiresWithoutAliases(t *testing.T) {
	published := time.Date(2099, 1, 2, 3, 4, 5, 0, time.UTC)
	previous := Canonical{
		Advisory: Advisory{ID: "ghsa-aaaa-aaaa-aaaa", Aliases: []string{"OSV-1"}, Summary: "old",
			Affected: []AffectedPackage{{Ecosystem: "npm", Package: "pkg"}}},
		Status: StatusActive, PublishedAt: published, ModifiedAt: published, Sources: []string{"b", "a", "a"},
	}
	retired := Supersede(previous, " cve-2099-0001 ")
	want := Canonical{Advisory: Advisory{ID: "GHSA-AAAA-AAAA-AAAA", Aliases: []string{}, Summary: "old", Affected: previous.Advisory.Affected}, Status: StatusWithdrawn, PublishedAt: published,
		ModifiedAt: published, Sources: []string{"a", "b"}, SupersededBy: "CVE-2099-0001"}
	if !reflect.DeepEqual(retired, want) {
		t.Fatalf("Supersede = %+v, want %+v", retired, want)
	}
	if !retired.Project().Withdrawn {
		t.Fatal("a retired canonical must project as withdrawn so scans skip it")
	}
	encoded, err := json.Marshal(retired)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(encoded), `"Aliases":[]`) {
		t.Fatalf("a retired canonical must store its aliases as an empty JSON array, got %s", encoded)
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
		t.Fatal("an empty alias slice must hash like a nil one, or every stored retirement would re-revision")
	}
}

// An ordinary canonical must keep its content hash: SupersededBy is omitted from its JSON when empty, and
// only the retirement revision carries it.
func TestSupersededByDoesNotChangeOrdinaryHash(t *testing.T) {
	ordinary, err := Canonical{Advisory: Advisory{ID: "CVE-2099-0001"}, Status: StatusActive}.CanonicalJSON()
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(ordinary), "SupersededBy") {
		t.Fatalf("ordinary canonical JSON gained a field: %s", ordinary)
	}
	retired, err := Supersede(Canonical{Advisory: Advisory{ID: "GHSA-A"}}, "CVE-2099-0001").CanonicalJSON()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(retired), `"SupersededBy":"CVE-2099-0001"`) {
		t.Fatalf("retired canonical JSON lacks its successor: %s", retired)
	}
}

func TestMergeConflictReasons(t *testing.T) {
	obs := func(id string, aliases ...string) Observation {
		return Observation{SourceType: "osv", SourceID: "s", RecordID: id, Advisory: Advisory{ID: id, Aliases: aliases}}
	}
	for _, tc := range []struct {
		name       string
		input      []Observation
		reason     ConflictReason
		message    string
		identities []string
	}{
		{name: "two CVEs", input: []Observation{obs("GHSA-CCCC-CCCC-CCCC", "CVE-2099-0002", "CVE-2099-0001")}, reason: ConflictMultipleCVEs,
			message:    "advisory alias conflict: multiple CVE identities CVE-2099-0001, CVE-2099-0002",
			identities: []string{"CVE-2099-0001", "CVE-2099-0002", "GHSA-CCCC-CCCC-CCCC"}},
		{name: "disconnected", input: []Observation{obs("GHSA-A"), obs("GHSA-B")}, reason: ConflictDisconnected,
			message: "advisory alias conflict: observations do not share an id or alias", identities: []string{"GHSA-A", "GHSA-B"}},
		{name: "missing id", input: []Observation{obs(" ")}, reason: ConflictMissingID,
			message: "advisory alias conflict: observation has no advisory id"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Merge(tc.input)
			if !errors.Is(err, ErrAliasConflict) {
				t.Fatalf("Merge error %v does not wrap ErrAliasConflict", err)
			}
			if got := ConflictReasonOf(err); got != tc.reason {
				t.Fatalf("reason = %q, want %q", got, tc.reason)
			}
			if err.Error() != tc.message {
				t.Fatalf("message = %q, want %q", err.Error(), tc.message)
			}
			if got := ConflictIdentities(err); len(tc.identities) > 0 && !reflect.DeepEqual(got, tc.identities) {
				t.Fatalf("identities = %v, want %v", got, tc.identities)
			}
		})
	}
	if ConflictReasonOf(errors.New("other")) != "" || ConflictIdentities(nil) != nil {
		t.Fatal("an unclassified error must carry no reason or identities")
	}
}
