package memory

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/domain/advisory"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
)

// splitWrite is one record of a source. Its package has the name of the source.
type splitWrite struct {
	source, id string
	aliases    []string
}

func (w splitWrite) record() advisory.ObservationRecord {
	return advisory.ObservationRecord{Observation: advisory.Observation{SourceType: "osv", SourceID: w.source, RecordID: w.source + "-record", Status: advisory.StatusActive,
		Advisory: advisory.Advisory{ID: w.id, Aliases: w.aliases, Affected: []advisory.AffectedPackage{{Ecosystem: "npm", Package: w.source, Versions: []string{"1.0.0"}}}}}}
}

// activeAdvisories lists "package:advisory" for every advisory that a scan matches.
func activeAdvisories(t *testing.T, m *AdvisoryMaterializer, packages ...string) string {
	t.Helper()
	var out []string
	for _, pkg := range packages {
		advisories, err := m.ByPackage(context.Background(), "npm", pkg)
		if err != nil {
			t.Fatal(err)
		}
		for _, a := range advisories {
			if !a.Withdrawn {
				out = append(out, pkg+":"+a.ID)
			}
		}
	}
	slices.Sort(out)
	return strings.Join(out, " ")
}

func TestLostAliasSplitsTheAdvisory(t *testing.T) {
	for _, tc := range []struct {
		name   string
		writes []splitWrite // in any order
		change splitWrite
		want   string
	}{
		{"the CVE record drops the alias", []splitWrite{{"a", "CVE-2099-0001", []string{"GHSA-1"}}, {"b", "GHSA-1", nil}},
			splitWrite{"a", "CVE-2099-0001", nil}, "a:CVE-2099-0001 b:GHSA-1"},
		{"the other record drops the CVE", []splitWrite{{"a", "CVE-2099-0001", nil}, {"b", "GHSA-1", []string{"CVE-2099-0001"}}},
			splitWrite{"b", "GHSA-1", nil}, "a:CVE-2099-0001 b:GHSA-1"},
		{"a middle record splits three", []splitWrite{{"a", "CVE-2099-0001", []string{"GHSA-1"}}, {"b", "GHSA-1", []string{"GHSA-2"}}, {"c", "GHSA-2", nil}},
			splitWrite{"b", "GHSA-3", nil}, "a:CVE-2099-0001 b:GHSA-3 c:GHSA-2"},
		{"one record joined two", []splitWrite{{"a", "CVE-2099-0001", []string{"GHSA-1", "GHSA-2"}}, {"b", "GHSA-1", nil}, {"c", "GHSA-2", nil}},
			splitWrite{"a", "CVE-2099-0001", nil}, "a:CVE-2099-0001 b:GHSA-1 c:GHSA-2"},
		{"another record still joins them", []splitWrite{{"a", "CVE-2099-0001", []string{"GHSA-1"}}, {"b", "GHSA-1", []string{"CVE-2099-0001"}}},
			splitWrite{"a", "CVE-2099-0001", nil}, "a:CVE-2099-0001 b:CVE-2099-0001"},
		{"the CVE is known through a third record", []splitWrite{{"a", "GHSA-1", []string{"GHSA-2"}}, {"b", "GHSA-2", []string{"CVE-2099-0001"}}},
			splitWrite{"a", "GHSA-1", nil}, "a:GHSA-1 b:CVE-2099-0001"},
		{"the CVE record becomes another CVE", []splitWrite{{"a", "CVE-2099-0001", []string{"GHSA-1"}}, {"b", "GHSA-1", nil}},
			splitWrite{"a", "CVE-2099-0002", nil}, "a:CVE-2099-0002 b:GHSA-1"},
		{"the record drops its CVE", []splitWrite{{"a", "CVE-2099-0001", []string{"GHSA-1"}}},
			splitWrite{"a", "GHSA-1", nil}, "a:GHSA-1"},
		{"the joined records drop the CVE", []splitWrite{{"a", "CVE-2099-0001", []string{"GHSA-1"}}, {"b", "GHSA-1", nil}},
			splitWrite{"a", "GHSA-1", nil}, "a:GHSA-1 b:GHSA-1"},
		{"an alias moves", []splitWrite{{"a", "CVE-2099-0001", []string{"GHSA-1"}}, {"b", "GHSA-1", nil}, {"c", "GHSA-2", nil}},
			splitWrite{"a", "CVE-2099-0001", []string{"GHSA-2"}}, "a:CVE-2099-0001 b:GHSA-1 c:CVE-2099-0001"},
	} {
		for reverse := range 2 {
			t.Run(fmt.Sprintf("%s/%d", tc.name, reverse), func(t *testing.T) {
				m := NewAdvisoryMaterializer()
				writes := slices.Clone(tc.writes)
				if reverse == 1 {
					slices.Reverse(writes)
				}
				for _, w := range writes {
					if _, err := m.Materialize(context.Background(), []advisory.ObservationRecord{w.record()}); err != nil {
						t.Fatal(err)
					}
				}
				if _, err := m.Materialize(context.Background(), []advisory.ObservationRecord{tc.change.record()}); err != nil {
					t.Fatal(err)
				}
				if got := activeAdvisories(t, m, "a", "b", "c"); got != tc.want {
					t.Errorf("active = %q, want %q", got, tc.want)
				}
				// Reading a record again changes nothing.
				result, err := m.Materialize(context.Background(), []advisory.ObservationRecord{tc.change.record()})
				if err != nil || result.CreatedRevision || len(result.Split) != 0 {
					t.Errorf("repeated: %+v, err = %v", result, err)
				}
			})
		}
	}
}

// After any history, each current record has its package in an advisory that a scan matches.
func TestEveryCurrentRecordStaysMatchable(t *testing.T) {
	ids := []string{"CVE-2099-0001", "CVE-2099-0002", "GHSA-1", "GHSA-2", "GHSA-3"}
	sources := []string{"a", "b", "c", "d"}
	for seed := range uint64(300) {
		random := rand.New(rand.NewPCG(seed, 0))
		m := NewAdvisoryMaterializer()
		var history []string
		for range 12 {
			w := splitWrite{source: sources[random.IntN(len(sources))], id: ids[random.IntN(len(ids))]}
			for _, id := range ids {
				if id != w.id && random.IntN(4) == 0 {
					w.aliases = append(w.aliases, id)
				}
			}
			result, err := m.Materialize(context.Background(), []advisory.ObservationRecord{w.record()})
			if err != nil && !errors.Is(err, advisory.ErrAliasConflict) {
				t.Fatal(err)
			}
			history = append(history, fmt.Sprintf("%s=%s%v err=%v split=%d", w.source, w.id, w.aliases, err != nil, len(result.Split)))
			for key := range m.current {
				source, _, _ := strings.Cut(key, "\x00")
				if activeAdvisories(t, m, source) == "" {
					t.Fatalf("seed %d: the package of %s is in no active advisory after\n%s", seed, source, strings.Join(history, "\n"))
				}
			}
		}
	}
}

// A catalog that followed every revision matches the same packages as one that only read the current records.
func TestSplitAdvisoriesEqualAFreshCatalog(t *testing.T) {
	ids := []string{"CVE-2099-0001", "GHSA-1", "GHSA-2", "GHSA-3", "GHSA-4"} // one CVE, so that no records conflict
	sources := []string{"a", "b", "c", "d"}
	for seed := range uint64(300) {
		random := rand.New(rand.NewPCG(seed, 1))
		followed, current := NewAdvisoryMaterializer(), map[string]splitWrite{}
		var history []string
		for range 12 {
			w := splitWrite{source: sources[random.IntN(len(sources))], id: ids[random.IntN(len(ids))]}
			for _, id := range ids {
				if id != w.id && random.IntN(5) == 0 {
					w.aliases = append(w.aliases, id)
				}
			}
			current[w.source] = w
			history = append(history, fmt.Sprintf("%s=%s%v", w.source, w.id, w.aliases))
			if _, err := followed.Materialize(context.Background(), []advisory.ObservationRecord{w.record()}); err != nil {
				t.Fatalf("seed %d: %v after\n%s", seed, err, strings.Join(history, "\n"))
			}
			fresh := NewAdvisoryMaterializer()
			for _, source := range sources {
				if w, ok := current[source]; ok {
					if _, err := fresh.Materialize(context.Background(), []advisory.ObservationRecord{w.record()}); err != nil {
						t.Fatal(err)
					}
				}
			}
			if got, want := activeAdvisories(t, followed, sources...), activeAdvisories(t, fresh, sources...); got != want {
				t.Fatalf("seed %d: active = %q, want %q after\n%s", seed, got, want, strings.Join(history, "\n"))
			}
		}
	}
}

// Earlier versions did not separate records, so an upgraded catalog has advisories that still hold them. No write hides a
// record that such an advisory matches, and reading every record again gives a fresh catalog.
func TestWritesRepairACatalogWithStaleAdvisories(t *testing.T) {
	ctx := context.Background()
	ids := []string{"CVE-2099-0001", "CVE-2099-0002", "GHSA-1", "GHSA-2", "GHSA-3"}
	sources := []string{"a", "b", "c", "d"}
	for seed := range uint64(500) {
		random := rand.New(rand.NewPCG(seed, 2))
		m := NewAdvisoryMaterializer()
		current := map[string]splitWrite{}
		for _, source := range sources {
			w := splitWrite{source: source, id: ids[random.IntN(len(ids))]}
			for _, id := range ids {
				if id != w.id && random.IntN(3) == 0 {
					w.aliases = append(w.aliases, id)
				}
			}
			if _, err := m.Materialize(ctx, []advisory.ObservationRecord{w.record()}); err == nil {
				current[source] = w
			}
		}
		// Each record keeps one of its ids, and the advisories stay as they are.
		clear(m.withheld)
		for _, source := range sources {
			old, ok := current[source]
			if !ok {
				continue
			}
			named := append(old.aliases, old.id)
			w := splitWrite{source: source, id: named[random.IntN(len(named))]}
			current[source] = w
			record, err := w.record().Normalize()
			if err != nil {
				t.Fatal(err)
			}
			if err := m.replaceCurrentObservation(record); err != nil {
				t.Fatal(err)
			}
		}
		var steps []string
		for _, source := range []string{"d", "b", "a", "c"} {
			w, ok := current[source]
			if !ok {
				continue
			}
			before := map[string]bool{}
			for _, other := range sources {
				before[other] = activeAdvisories(t, m, other) != ""
			}
			steps = append(steps, fmt.Sprintf("%s=%s", source, w.id))
			if _, err := m.Materialize(ctx, []advisory.ObservationRecord{w.record()}); err != nil {
				t.Fatalf("seed %d, %v: %v", seed, steps, err)
			}
			for _, other := range sources {
				if _, exists := current[other]; exists && before[other] && activeAdvisories(t, m, other) == "" {
					t.Fatalf("seed %d: %v hides the package of %s", seed, steps, other)
				}
			}
		}
		for source, w := range current {
			if got := activeAdvisories(t, m, source); !strings.Contains(got, source+":"+w.id) {
				t.Fatalf("seed %d: after %v the package of %s is in %q, want %s", seed, steps, source, got, w.id)
			}
		}
	}
}

// A sync run is linked to every advisory that its record separates.
func TestSyncRunIsLinkedToSplitAdvisoriesInMemory(t *testing.T) {
	ctx := shared.WithTenant(context.Background(), "tenant")
	m := NewAdvisoryMaterializer()
	changed := splitWrite{"a", "CVE-2099-0001", nil}.record()
	changed.SyncRunID = "run"
	for _, record := range []advisory.ObservationRecord{
		splitWrite{"a", "CVE-2099-0001", []string{"GHSA-1"}}.record(), splitWrite{"b", "GHSA-1", nil}.record(), changed,
	} {
		if _, err := m.Materialize(ctx, []advisory.ObservationRecord{record}); err != nil {
			t.Fatal(err)
		}
	}
	for _, id := range []string{"CVE-2099-0001", "GHSA-1"} {
		if revisions := m.revisions[id]; len(revisions) == 0 || len(revisions[len(revisions)-1].syncRuns) != 1 {
			t.Errorf("revisions of %s = %+v, want the last one linked", id, revisions)
		}
	}
}
