package postgres

import (
	"context"
	"fmt"
	"math/rand/v2"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/KKloudTarus/synapse-ce/internal/domain/advisory"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
)

func TestLostAliasSplitsTheAdvisory(t *testing.T) {
	pool, suffix := withheldTestPool(t)
	ctx := context.Background()
	type write struct {
		source, id string
		aliases    []string
	}
	for n, tc := range []struct {
		name   string
		writes []write // in any order
		change write
		want   string
	}{
		{"the CVE record drops the alias", []write{{"a", "CVE-1", []string{"GHSA-1"}}, {"b", "GHSA-1", nil}},
			write{"a", "CVE-1", nil}, "a:CVE-1 b:GHSA-1"},
		{"the other record drops the CVE", []write{{"a", "CVE-1", nil}, {"b", "GHSA-1", []string{"CVE-1"}}},
			write{"b", "GHSA-1", nil}, "a:CVE-1 b:GHSA-1"},
		{"a middle record splits three", []write{{"a", "CVE-1", []string{"GHSA-1"}}, {"b", "GHSA-1", []string{"GHSA-2"}}, {"c", "GHSA-2", nil}},
			write{"b", "GHSA-3", nil}, "a:CVE-1 b:GHSA-3 c:GHSA-2"},
		{"one record joined two", []write{{"a", "CVE-1", []string{"GHSA-1", "GHSA-2"}}, {"b", "GHSA-1", nil}, {"c", "GHSA-2", nil}},
			write{"a", "CVE-1", nil}, "a:CVE-1 b:GHSA-1 c:GHSA-2"},
		{"another record still joins them", []write{{"a", "CVE-1", []string{"GHSA-1"}}, {"b", "GHSA-1", []string{"CVE-1"}}},
			write{"a", "CVE-1", nil}, "a:CVE-1 b:CVE-1"},
		{"the CVE is known through a third record", []write{{"a", "GHSA-1", []string{"GHSA-2"}}, {"b", "GHSA-2", []string{"CVE-1"}}},
			write{"a", "GHSA-1", nil}, "a:GHSA-1 b:CVE-1"},
		{"the CVE record becomes another CVE", []write{{"a", "CVE-1", []string{"GHSA-1"}}, {"b", "GHSA-1", nil}},
			write{"a", "CVE-2", nil}, "a:CVE-2 b:GHSA-1"},
		{"the record drops its CVE", []write{{"a", "CVE-1", []string{"GHSA-1"}}},
			write{"a", "GHSA-1", nil}, "a:GHSA-1"},
		{"the joined records drop the CVE", []write{{"a", "CVE-1", []string{"GHSA-1"}}, {"b", "GHSA-1", nil}},
			write{"a", "GHSA-1", nil}, "a:GHSA-1 b:GHSA-1"},
		{"an alias moves", []write{{"a", "CVE-1", []string{"GHSA-1"}}, {"b", "GHSA-1", nil}, {"c", "GHSA-2", nil}},
			write{"a", "CVE-1", []string{"GHSA-2"}}, "a:CVE-1 b:GHSA-1 c:CVE-1"},
	} {
		for reverse := range 2 {
			t.Run(fmt.Sprintf("%s/%d", tc.name, reverse), func(t *testing.T) {
				run := fmt.Sprintf("-%s%d%d", strings.ToUpper(suffix), n, reverse)
				var ids []string
				unique, short := map[string]string{}, map[string]string{} // the ids of this run, and back
				for _, id := range []string{"CVE-1", "CVE-2", "GHSA-1", "GHSA-2", "GHSA-3"} {
					unique[id] = id + run
					if number, isCVE := strings.CutPrefix(id, "CVE-"); isCVE {
						unique[id] = fmt.Sprintf("%s%d%d%s", documentCVE(suffix), n, reverse, number)
					}
					short[unique[id]] = id
					ids = append(ids, unique[id])
				}
				t.Cleanup(func() { _, _ = pool.Exec(context.Background(), `DELETE FROM advisories WHERE id = ANY($1)`, ids) })
				m := NewAdvisoryMaterializer(pool)
				materialize := func(w write) advisory.MaterializationResult {
					t.Helper()
					if _, err := NewMaterializingAdvisoryWriter(ctx, pool, w.source+run, w.source, "osv", nil); err != nil {
						t.Fatal(err)
					}
					aliases := make([]string, 0, len(w.aliases))
					for _, alias := range w.aliases {
						aliases = append(aliases, unique[alias])
					}
					result, err := m.Materialize(ctx, []advisory.ObservationRecord{{Observation: advisory.Observation{SourceType: "osv", SourceID: w.source + run, RecordID: w.source + "-record", Status: advisory.StatusActive,
						Advisory: advisory.Advisory{ID: unique[w.id], Aliases: aliases, Affected: []advisory.AffectedPackage{{Ecosystem: "npm", Package: w.source + run, Versions: []string{"1.0.0"}}}}}}})
					if err != nil {
						t.Fatal(err)
					}
					return result
				}
				writes := slices.Clone(tc.writes)
				if reverse == 1 {
					slices.Reverse(writes)
				}
				for _, w := range writes {
					materialize(w)
				}
				materialize(tc.change)
				var active []string
				for _, source := range []string{"a", "b", "c"} {
					advisories, err := NewAdvisoryRepository(pool).ByPackage(ctx, "npm", source+run)
					if err != nil {
						t.Fatal(err)
					}
					for _, a := range advisories {
						if !a.Withdrawn {
							active = append(active, source+":"+short[a.ID])
						}
					}
				}
				slices.Sort(active)
				if got := strings.Join(active, " "); got != tc.want {
					t.Errorf("active = %q, want %q", got, tc.want)
				}
				// Reading a record again changes nothing.
				if result := materialize(tc.change); result.CreatedRevision || len(result.Split) != 0 {
					t.Errorf("repeated: %+v", result)
				}
			})
		}
	}
}

// Earlier versions left an alias with an advisory that no record connects to it. A record that names the alias takes it.
func TestRecordTakesAStaleAlias(t *testing.T) {
	pool, suffix := withheldTestPool(t)
	ctx := context.Background()
	for name, tc := range map[string]struct {
		stale string // makes the alias stale, $1 is the source of the old record
		want  int    // advisories that match the package of the old record
	}{
		"no record names the advisory": {`UPDATE advisory_observations SET is_current=FALSE WHERE source_id=$1`, 0},
		"its record dropped the alias": {`UPDATE advisory_observations SET identity_ids=identity_ids[1:1],
			normalized_payload=jsonb_set(normalized_payload, '{Advisory,Aliases}', '[]') WHERE source_id=$1`, 1},
	} {
		t.Run(name, func(t *testing.T) {
			suffix := fmt.Sprintf("%s%d", suffix, tc.want)
			cve, ghsa, old, next := documentCVE(suffix), "GHSA-1-"+suffix, "old-"+suffix, "next-"+suffix
			t.Cleanup(func() {
				_, _ = pool.Exec(context.Background(), `DELETE FROM advisories WHERE id = ANY($1)`, []string{strings.ToUpper(cve), strings.ToUpper(ghsa)})
			})
			write := func(source string, a advisory.Advisory) error {
				writer, err := NewMaterializingAdvisoryWriter(ctx, pool, source, source, "osv", func(_ advisory.Advisory, err error, _ *advisory.DisplacedObservation) { t.Error(err) })
				if err != nil {
					return err
				}
				return writer.Upsert(ctx, a)
			}
			matches := func(pkg string) (active int) {
				t.Helper()
				advisories, err := NewAdvisoryRepository(pool).ByPackage(ctx, "npm", pkg)
				if err != nil {
					t.Fatal(err)
				}
				for _, a := range advisories {
					if !a.Withdrawn {
						active++
					}
				}
				return active
			}
			if err := write(old, npmAdvisory(cve, []string{ghsa}, old, "1.0.0")); err != nil {
				t.Fatal(err)
			}
			if _, err := pool.Exec(ctx, tc.stale, old); err != nil {
				t.Fatal(err)
			}
			if err := write(next, npmAdvisory(ghsa, nil, next, "1.0.0")); err != nil {
				t.Fatal(err)
			}
			if matches(next) != 1 || matches(old) != tc.want {
				t.Errorf("new record matches %d, old record %d, want 1 and %d", matches(next), matches(old), tc.want)
			}
		})
	}
}

// An advisory that earlier versions left stale can hold several records. A write that takes one of its ids, or writes the
// advisory again, gives every one of them its own advisory.
func TestStaleAdvisoryReleasesEveryRecord(t *testing.T) {
	pool, suffix := withheldTestPool(t)
	ctx := context.Background()
	for name, tc := range map[string]struct {
		number          int
		joined, again   int      // records: the one that joins the others and becomes stale, and the one that is read again
		ids             []string // of the records 0, 1 and 2
		aliases         []string // of the joining record
		remainingActive []int
	}{
		"no record names the advisory":    {1, 0, 1, []string{"CVE", "GHSA-1", "GHSA-2"}, []string{"GHSA-1", "GHSA-2"}, []int{1, 2}},
		"another record names it as well": {2, 1, 0, []string{"CVE", "CVE", "GHSA-1"}, []string{"GHSA-1"}, []int{0, 2}},
	} {
		t.Run(name, func(t *testing.T) {
			suffix := fmt.Sprintf("%s%d", suffix, tc.number)
			unique := func(id string) string {
				if id == "CVE" {
					return documentCVE(suffix)
				}
				return id + "-" + strings.ToUpper(suffix)
			}
			t.Cleanup(func() {
				_, _ = pool.Exec(context.Background(), `DELETE FROM advisories WHERE id = ANY($1)`, []string{unique("CVE"), unique("GHSA-1"), unique("GHSA-2")})
			})
			write := func(record int) {
				t.Helper()
				source := fmt.Sprintf("record%d-%s", record, suffix)
				writer, err := NewMaterializingAdvisoryWriter(ctx, pool, source, source, "osv", func(_ advisory.Advisory, err error, _ *advisory.DisplacedObservation) { t.Error(err) })
				if err != nil {
					t.Fatal(err)
				}
				var aliases []string
				if record == tc.joined {
					for _, alias := range tc.aliases {
						aliases = append(aliases, unique(alias))
					}
				}
				if err := writer.Upsert(ctx, npmAdvisory(unique(tc.ids[record]), aliases, source, "1.0.0")); err != nil {
					t.Fatal(err)
				}
			}
			for record := range tc.ids {
				write(record)
			}
			if _, err := pool.Exec(ctx, `UPDATE advisory_observations SET is_current=FALSE WHERE source_id=$1`, fmt.Sprintf("record%d-%s", tc.joined, suffix)); err != nil {
				t.Fatal(err)
			}
			write(tc.again)
			for _, record := range tc.remainingActive {
				advisories, err := NewAdvisoryRepository(pool).ByPackage(ctx, "npm", fmt.Sprintf("record%d-%s", record, suffix))
				if err != nil {
					t.Fatal(err)
				}
				advisories = slices.DeleteFunc(advisories, func(a advisory.Advisory) bool { return a.Withdrawn })
				if len(advisories) != 1 || advisories[0].ID != unique(tc.ids[record]) {
					t.Errorf("record %d is in %+v, want %s", record, advisories, unique(tc.ids[record]))
				}
			}
		})
	}
}

// Concurrent sources join and separate the same ids. No write fails, and every current record stays matchable.
func TestConcurrentSplitsKeepEveryRecord(t *testing.T) {
	pool, suffix := withheldTestPool(t)
	ctx := context.Background()
	cve := documentCVE(suffix)
	suffix = strings.ToUpper(suffix)
	ids := []string{cve, "GHSA-1-" + suffix, "GHSA-2-" + suffix, "GHSA-3-" + suffix, "GHSA-4-" + suffix}
	t.Cleanup(func() { _, _ = pool.Exec(context.Background(), `DELETE FROM advisories WHERE id = ANY($1)`, ids) })
	const writers, writes = 4, 25
	m := NewAdvisoryMaterializer(pool)
	var group sync.WaitGroup
	for n := range writers {
		source := fmt.Sprintf("split-%d-%s", n, suffix)
		if _, err := NewMaterializingAdvisoryWriter(ctx, pool, source, source, "osv", nil); err != nil {
			t.Fatal(err)
		}
		group.Go(func() {
			random := rand.New(rand.NewPCG(uint64(n), 0))
			for range writes {
				names := slices.Clone(ids)
				random.Shuffle(len(names), func(i, j int) { names[i], names[j] = names[j], names[i] })
				if _, err := m.Materialize(ctx, []advisory.ObservationRecord{{Observation: advisory.Observation{SourceType: "osv", SourceID: source, RecordID: "record",
					Status: advisory.StatusActive, Advisory: npmAdvisory(names[0], names[1:1+random.IntN(3)], source, "1.0.0")}}}); err != nil {
					t.Errorf("%s: %v", source, err)
				}
			}
		})
	}
	group.Wait()
	for n := range writers {
		advisories, err := NewAdvisoryRepository(pool).ByPackage(ctx, "npm", fmt.Sprintf("split-%d-%s", n, suffix))
		if err != nil {
			t.Fatal(err)
		}
		if active := slices.DeleteFunc(advisories, func(a advisory.Advisory) bool { return a.Withdrawn }); len(active) != 1 {
			t.Errorf("record %d is in %d active advisories, want 1", n, len(active))
		}
	}
}

// A sync run is linked to every advisory that its record separates.
func TestSyncRunIsLinkedToSplitAdvisories(t *testing.T) {
	fixture := newAdvisorySnapshotPostgresFixture(t)
	ctx := shared.WithTenant(fixture.ctx, fixture.tenantID)
	cve, ghsa := fixture.advisoryID(), "GHSA-1-"+fixture.suffix
	other, err := NewMaterializingAdvisoryWriter(ctx, fixture.pool, "other-"+fixture.suffix, "other", "osv", nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = fixture.pool.Exec(context.Background(), `DELETE FROM advisories WHERE id=$1`, ghsa) })
	joined := fixture.record(cve, "joined")
	joined.Observation.Advisory.Aliases = []string{ghsa}
	if _, err := fixture.materializer.Materialize(ctx, []advisory.ObservationRecord{joined}); err != nil {
		t.Fatal(err)
	}
	if err := other.Upsert(ctx, npmAdvisory(ghsa, nil, "other", "1.0.0")); err != nil {
		t.Fatal(err)
	}
	changed := fixture.record(cve, "changed")
	changed.SyncRunID = fixture.runID.String()
	if _, err := fixture.materializer.Materialize(ctx, []advisory.ObservationRecord{changed}); err != nil {
		t.Fatal(err)
	}
	var linked []string
	if err := WithTenant(ctx, fixture.pool, fixture.tenantID.String(), func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT array_agg(advisory_id ORDER BY advisory_id) FROM advisory_revision_sync_runs WHERE sync_run_id=$1`, fixture.runID.String()).Scan(&linked)
	}); err != nil || !slices.Equal(linked, []string{cve, ghsa}) {
		t.Errorf("linked advisories = %v, want %s and %s (err = %v)", linked, cve, ghsa, err)
	}
}
