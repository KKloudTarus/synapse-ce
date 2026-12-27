package postgres

import (
	"context"
	"slices"
	"strings"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/domain/advisory"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/persistence/memory"
)

// A snapshot replaces the records of its own source. What other sources say about the same advisory stays, also when the
// snapshot retires its record. Both stores give the same advisory.
func TestSnapshotKeepsTheRecordsOfOtherSources(t *testing.T) {
	for name, tc := range map[string]struct {
		aliases []string // of the record of the other source
		chained bool     // a third source joins through the alias
		retired bool     // the snapshot retires its record
		both    bool     // the snapshot contains both the canonical id and its alias
	}{
		"the same id":               {},
		"both sides of an alias":    {aliases: []string{"GHSA-1"}, both: true},
		"an alias":                  {aliases: []string{"GHSA-1"}},
		"a chain of aliases":        {aliases: []string{"GHSA-1"}, chained: true},
		"a retired record":          {retired: true},
		"a retired record and more": {aliases: []string{"GHSA-1"}, chained: true, retired: true},
	} {
		t.Run(name, func(t *testing.T) {
			fixture := newAdvisorySnapshotPostgresFixture(t)
			ctx, id := fixture.ctx, fixture.advisoryID()
			twin := memory.NewAdvisoryMaterializer()
			packages := []string{"other-" + id}
			write := func(source string, a advisory.Advisory) {
				t.Helper()
				writer, err := NewMaterializingAdvisoryWriter(ctx, fixture.pool, source+"-"+id, source, "osv", nil)
				if err != nil {
					t.Fatal(err)
				}
				if err := writer.Upsert(ctx, a); err != nil {
					t.Fatal(err)
				}
				if _, err := twin.Materialize(ctx, []advisory.ObservationRecord{{Observation: advisory.Observation{SourceType: "osv", SourceID: source + "-" + id, RecordID: a.ID, Status: advisory.StatusActive, Advisory: a}}}); err != nil {
					t.Fatal(err)
				}
			}
			var aliases []string
			for _, alias := range tc.aliases {
				aliases = append(aliases, alias+"-"+id)
			}
			write("other", npmAdvisory(id, aliases, packages[0], "1.0.0"))
			if tc.chained {
				packages = append(packages, "chained-"+id)
				write("chained", npmAdvisory(aliases[0], nil, packages[1], "1.0.0"))
			}
			record := fixture.record(id, "snapshot")
			if tc.retired {
				record.Observation.AbsenceRetirement, record.Observation.Advisory.Affected = true, nil
			}
			records := []advisory.ObservationRecord{record}
			if tc.both {
				sibling := fixture.record(aliases[0], "second snapshot record")
				sibling.Observation.Advisory.Affected[0].Package += "-alias"
				records = append(records, sibling)
			}
			for range 2 {
				pg, err := fixture.materializer.MaterializeSourceSnapshot(ctx, records)
				if err != nil {
					t.Fatal(err)
				}
				mem, err := twin.MaterializeSourceSnapshot(ctx, records)
				if err != nil {
					t.Fatal(err)
				}
				if len(pg) != len(records) || len(mem) != len(records) {
					t.Fatalf("result counts PG=%d, memory=%d", len(pg), len(mem))
				}
				for i, result := range pg {
					if result.Revision != mem[i].Revision || result.ContentHash != mem[i].ContentHash || result.CreatedRevision != mem[i].CreatedRevision {
						t.Fatalf("result %d differs: PostgreSQL %+v, memory %+v", i, result, mem[i])
					}
				}
			}
			for _, pkg := range packages {
				if got, err := NewAdvisoryRepository(fixture.pool).ByPackage(ctx, "npm", pkg); err != nil || len(got) != 1 || got[0].ID != id || got[0].Withdrawn {
					t.Errorf("%s is in %+v (err = %v)", pkg, got, err)
				}
			}
			got, err := fixture.materializer.GetCanonical(ctx, id)
			if err != nil {
				t.Fatal(err)
			}
			want, err := twin.GetCanonical(ctx, id)
			if err != nil {
				t.Fatal(err)
			}
			gotHash, _ := got.ContentHash()
			wantHash, _ := want.ContentHash()
			if gotHash != wantHash || !slices.Equal(got.Sources, want.Sources) {
				t.Errorf("PostgreSQL has %+v, memory has %+v", got, want)
			}
			gotRevision, _ := fixture.materializer.CurrentRevision(ctx, id)
			if wantRevision, _ := twin.CurrentRevision(ctx, id); gotRevision != wantRevision {
				t.Errorf("revision %d, memory has %d", gotRevision, wantRevision)
			}
		})
	}
}

// Earlier versions left an alias with an advisory that no record connects to it. A snapshot that names the alias takes it,
// also when it writes that advisory in the same batch.
func TestSnapshotTakesAStaleAlias(t *testing.T) {
	for name, named := range map[string]bool{"no record names the advisory": false, "the snapshot names the advisory too": true} {
		t.Run(name, func(t *testing.T) {
			fixture := newAdvisorySnapshotPostgresFixture(t)
			ctx, owner, alias := fixture.ctx, fixture.advisoryID(), fixture.advisoryID()
			source := "other-" + owner
			writer, err := NewMaterializingAdvisoryWriter(ctx, fixture.pool, source, source, "osv", nil)
			if err != nil {
				t.Fatal(err)
			}
			if err := writer.Upsert(ctx, npmAdvisory(owner, []string{alias}, source, "1.0.0")); err != nil {
				t.Fatal(err)
			}
			if _, err := fixture.pool.Exec(ctx, `UPDATE advisory_observations SET is_current=FALSE WHERE source_id=$1`, source); err != nil {
				t.Fatal(err)
			}
			records := []advisory.ObservationRecord{fixture.record(alias, "alias")}
			if named {
				records = append(records, fixture.record(owner, "owner"))
			}
			if _, err := fixture.materializer.MaterializeSourceSnapshot(ctx, records); err != nil {
				t.Fatal(err)
			}
			for id, active := range map[string]bool{alias: true, owner: named} {
				got, err := fixture.materializer.GetCanonical(ctx, id)
				if err != nil || got.Advisory.ID != id || (got.Status == advisory.StatusActive) != active || len(got.Advisory.Aliases) != 0 {
					t.Errorf("%s = %+v (err = %v), want active %v", id, got, err, active)
				}
			}
		})
	}
}

// The advisory of a snapshot record can hold a record that dropped out of it before the upgrade. Publishing the snapshot
// gives that record its own advisory.
func TestSnapshotReleasesRecordsOfAStaleAdvisory(t *testing.T) {
	t.Run("complete alias index", func(t *testing.T) { testSnapshotReleasesRecords(t, false) })
	t.Run("missing canonical self row", func(t *testing.T) { testSnapshotReleasesRecords(t, true) })
}

func testSnapshotReleasesRecords(t *testing.T, missingSelf bool) {
	fixture := newAdvisorySnapshotPostgresFixture(t)
	ctx, cve, alias := fixture.ctx, fixture.advisoryID(), "GHSA-"+fixture.suffix
	t.Cleanup(func() {
		_, _ = fixture.pool.Exec(context.Background(), `DELETE FROM advisories WHERE id=$1`, strings.ToUpper(alias))
	})
	write := func(source, id string, aliases ...string) {
		t.Helper()
		writer, err := NewMaterializingAdvisoryWriter(ctx, fixture.pool, source, source, "osv", nil)
		if err != nil {
			t.Fatal(err)
		}
		if err := writer.Upsert(ctx, npmAdvisory(id, aliases, source, "1.0.0")); err != nil {
			t.Fatal(err)
		}
	}
	joining, joined := "joining-"+fixture.suffix, "joined-"+fixture.suffix
	write(joining, cve, alias)
	write(joined, alias)
	if _, err := fixture.pool.Exec(ctx, `UPDATE advisory_observations SET is_current=FALSE WHERE source_id=$1`, joining); err != nil {
		t.Fatal(err)
	}
	if missingSelf {
		if _, err := fixture.pool.Exec(ctx, `DELETE FROM advisory_aliases WHERE alias_id=$1`, cve); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := fixture.materializer.MaterializeSourceSnapshot(ctx, []advisory.ObservationRecord{fixture.record(cve, "snapshot")}); err != nil {
		t.Fatal(err)
	}
	got, err := NewAdvisoryRepository(fixture.pool).ByPackage(ctx, "npm", joined)
	if err != nil || len(got) != 1 || got[0].ID != strings.ToUpper(alias) {
		t.Errorf("the package of the joined record is in %+v (err = %v)", got, err)
	}
}

// The alias rows of an earlier version can be incomplete. The snapshot names an id that belongs to the advisory of
// another source, but no alias row says so.
func TestSnapshotJoinsAnAdvisoryWithoutItsAliasRow(t *testing.T) {
	fixture := newAdvisorySnapshotPostgresFixture(t)
	ctx, cve, alias := fixture.ctx, fixture.advisoryID(), strings.ToUpper("GHSA-"+fixture.suffix)
	source := "other-" + fixture.suffix
	writer, err := NewMaterializingAdvisoryWriter(ctx, fixture.pool, source, source, "osv", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := writer.Upsert(ctx, npmAdvisory(cve, []string{alias}, source, "1.0.0")); err != nil {
		t.Fatal(err)
	}
	if _, err := fixture.pool.Exec(ctx, `DELETE FROM advisory_aliases WHERE alias_id=$1`, alias); err != nil {
		t.Fatal(err)
	}
	if _, err := fixture.materializer.MaterializeSourceSnapshot(ctx, []advisory.ObservationRecord{fixture.record(alias, "snapshot")}); err != nil {
		t.Fatal(err)
	}
	got, err := fixture.materializer.GetCanonical(ctx, alias)
	if err != nil || got.Advisory.ID != cve || len(got.Sources) != 2 {
		t.Errorf("%s is %+v (err = %v), want %s of both sources", alias, got, err, cve)
	}
}

// An ordinary write finds the records that the advisory still holds in the same way.
func TestWriteReleasesRecordsOfAnAdvisoryWithoutItsAliasRow(t *testing.T) {
	fixture := newAdvisorySnapshotPostgresFixture(t)
	ctx, cve, alias := fixture.ctx, fixture.advisoryID(), strings.ToUpper("GHSA-"+fixture.suffix)
	t.Cleanup(func() {
		_, _ = fixture.pool.Exec(context.Background(), `DELETE FROM advisories WHERE id=$1`, alias)
	})
	write := func(source, id string, aliases ...string) {
		t.Helper()
		writer, err := NewMaterializingAdvisoryWriter(ctx, fixture.pool, source, source, "osv", nil)
		if err != nil {
			t.Fatal(err)
		}
		if err := writer.Upsert(ctx, npmAdvisory(id, aliases, source, "1.0.0")); err != nil {
			t.Fatal(err)
		}
	}
	joining, joined, third := "joining-"+fixture.suffix, "joined-"+fixture.suffix, "third-"+fixture.suffix
	write(joining, cve, alias)
	write(joined, alias)
	if _, err := fixture.pool.Exec(ctx, `UPDATE advisory_observations SET is_current=FALSE WHERE source_id=$1`, joining); err != nil {
		t.Fatal(err)
	}
	if _, err := fixture.pool.Exec(ctx, `DELETE FROM advisory_aliases WHERE alias_id=$1`, cve); err != nil {
		t.Fatal(err)
	}
	write(third, cve)
	for pkg, want := range map[string]string{joined: alias, third: cve} {
		got, err := NewAdvisoryRepository(fixture.pool).ByPackage(ctx, "npm", pkg)
		if err != nil || len(got) != 1 || got[0].ID != want {
			t.Errorf("%s is in %+v (err = %v), want %s", pkg, got, err, want)
		}
	}
}
