package memory

import (
	"context"
	"errors"
	"reflect"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/domain/advisory"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
)

// identityFixture is a sanitized version of the conflicting npm input from #1990: three source records for
// one package, where a later record joins a GHSA-only advisory to a CVE and a third record names two CVEs.
type identityFixture struct {
	name    string
	record  advisory.ObservationRecord
	control bool // an ordinary duplicate of an earlier record
}

func identityRecord(id string, aliases []string, introduced, fixed string) advisory.ObservationRecord {
	return advisory.ObservationRecord{Observation: advisory.Observation{
		SourceType: "osv", SourceID: "cli-osv-bulk", RecordID: id, Status: advisory.StatusActive,
		Advisory: advisory.Advisory{ID: id, Aliases: aliases, Affected: []advisory.AffectedPackage{{
			Ecosystem: "npm", Package: "fixture-pkg",
			Ranges: []advisory.Range{{Type: "SEMVER", Events: []advisory.Event{{Introduced: introduced}, {Fixed: fixed}}}},
		}}},
	}}
}

func identityFixtures() []identityFixture {
	ghsaOnly := identityRecord("GHSA-AAAA-AAAA-AAAA", nil, "1.0.0", "1.2.0")
	return []identityFixture{
		{name: "ghsa-only", record: ghsaOnly},
		{name: "joins-cve", record: identityRecord("GHSA-BBBB-BBBB-BBBB", []string{"CVE-2099-0001", "GHSA-AAAA-AAAA-AAAA"}, "2.0.0", "2.1.0")},
		{name: "two-cves", record: identityRecord("GHSA-CCCC-CCCC-CCCC", []string{"CVE-2099-0001", "CVE-2099-0002"}, "3.0.0", "3.1.0")},
		{name: "duplicate", record: ghsaOnly, control: true},
	}
}

type identityOutcome struct {
	rejected   map[string]advisory.ConflictReason
	canonical  advisory.Canonical
	scanIDs    []string
	affected   map[string]bool
	retiredBy  string
	retirement bool
}

func runIdentityFixture(t *testing.T, m *AdvisoryMaterializer, order []identityFixture) identityOutcome {
	t.Helper()
	ctx := context.Background()
	out := identityOutcome{rejected: map[string]advisory.ConflictReason{}, affected: map[string]bool{}}
	for _, item := range order {
		result, err := m.Materialize(ctx, []advisory.ObservationRecord{item.record})
		if err != nil {
			if !errors.Is(err, advisory.ErrAliasConflict) {
				t.Fatalf("%s: unexpected error %v", item.name, err)
			}
			out.rejected[item.record.Observation.RecordID] = advisory.ConflictReasonOf(err)
			continue
		}
		for _, retired := range result.Superseded {
			out.retirement = true
			out.retiredBy = retired.Canonical.SupersededBy
		}
	}
	canonical, err := m.GetCanonical(ctx, "CVE-2099-0001")
	if err != nil {
		t.Fatalf("CVE canonical: %v", err)
	}
	out.canonical = canonical
	advisories, err := m.ByPackage(ctx, "npm", "fixture-pkg")
	if err != nil {
		t.Fatal(err)
	}
	for _, current := range advisories {
		if current.Withdrawn {
			continue
		}
		out.scanIDs = append(out.scanIDs, current.ID)
		for _, version := range []string{"1.1.0", "1.5.0", "2.0.5", "3.0.5"} {
			for _, affected := range current.Affected {
				if advisory.Affected("npm", version, affected.Ranges, affected.Versions) {
					out.affected[version] = true
				}
			}
		}
	}
	return out
}

func permutations(items []identityFixture) [][]identityFixture {
	if len(items) <= 1 {
		return [][]identityFixture{append([]identityFixture(nil), items...)}
	}
	var out [][]identityFixture
	for index := range items {
		rest := append(append([]identityFixture(nil), items[:index]...), items[index+1:]...)
		for _, tail := range permutations(rest) {
			out = append(out, append([]identityFixture{items[index]}, tail...))
		}
	}
	return out
}

// TestMaterializerIdentityReconciliationIsOrderIndependent reconciles the three records and the four
// expected relationships by source identity in every input order, twice in succession. Before #1990 the
// record that joined the GHSA-only advisory to a CVE was rejected as an alias conflict whenever the
// GHSA-only record arrived first, so its 2.x range was lost in some orders and kept in others.
func TestMaterializerIdentityReconciliationIsOrderIndependent(t *testing.T) {
	wantRejected := map[string]advisory.ConflictReason{"GHSA-CCCC-CCCC-CCCC": advisory.ConflictMultipleCVEs}
	wantAliases := []string{"GHSA-AAAA-AAAA-AAAA", "GHSA-BBBB-BBBB-BBBB"}
	// 1.1.0 and 2.0.5 are affected through the merged canonical, 1.5.0 is not affected, and 3.0.5 is only
	// described by the rejected record, so it stays unresolved rather than silently unaffected.
	wantAffected := map[string]bool{"1.1.0": true, "2.0.5": true}
	var baseline *identityOutcome
	for _, order := range permutations(identityFixtures()) {
		m := NewAdvisoryMaterializer()
		first := runIdentityFixture(t, m, order)
		second := runIdentityFixture(t, m, order)
		for run, got := range []identityOutcome{first, second} {
			if !reflect.DeepEqual(got.rejected, wantRejected) {
				t.Fatalf("order %v run %d: rejected = %v, want %v", names(order), run+1, got.rejected, wantRejected)
			}
			if !reflect.DeepEqual(got.canonical.Advisory.Aliases, wantAliases) {
				t.Fatalf("order %v run %d: aliases = %v, want %v", names(order), run+1, got.canonical.Advisory.Aliases, wantAliases)
			}
			if !reflect.DeepEqual(got.scanIDs, []string{"CVE-2099-0001"}) {
				t.Fatalf("order %v run %d: scan-visible advisories = %v, want only the CVE canonical", names(order), run+1, got.scanIDs)
			}
			if !reflect.DeepEqual(got.affected, wantAffected) {
				t.Fatalf("order %v run %d: affected versions = %v, want %v", names(order), run+1, got.affected, wantAffected)
			}
		}
		if second.retirement {
			t.Fatalf("order %v: a repeated run wrote another retirement revision", names(order))
		}
		if baseline == nil {
			baseline = &first
			continue
		}
		if !reflect.DeepEqual(first.canonical.Advisory.Affected, baseline.canonical.Advisory.Affected) {
			t.Fatalf("order %v: retained range sets differ: %+v vs %+v", names(order), first.canonical.Advisory.Affected, baseline.canonical.Advisory.Affected)
		}
	}
}

// TestMaterializerRetiresRekeyedCanonical pins the retirement itself: the GHSA-only canonical gets one
// withdrawn revision naming its successor, keeps its revision history, and resolves to the CVE canonical.
func TestMaterializerRetiresRekeyedCanonical(t *testing.T) {
	ctx := context.Background()
	fixtures := identityFixtures()
	m := NewAdvisoryMaterializer()
	if _, err := m.Materialize(ctx, []advisory.ObservationRecord{fixtures[0].record}); err != nil {
		t.Fatal(err)
	}
	result, err := m.Materialize(ctx, []advisory.ObservationRecord{fixtures[1].record})
	if err != nil {
		t.Fatalf("a record that re-keys an existing canonical must merge: %v", err)
	}
	if len(result.Superseded) != 1 {
		t.Fatalf("superseded = %+v, want one retirement", result.Superseded)
	}
	retired := result.Superseded[0]
	if retired.Canonical.Advisory.ID != "GHSA-AAAA-AAAA-AAAA" || retired.Canonical.SupersededBy != "CVE-2099-0001" ||
		retired.Canonical.Status != advisory.StatusWithdrawn || retired.Revision != 2 || !retired.CreatedRevision {
		t.Fatalf("retirement = %+v", retired)
	}
	stored, err := m.GetCanonicalAtRevision(ctx, "GHSA-AAAA-AAAA-AAAA", 2)
	if err != nil || stored.Advisory.ID != "GHSA-AAAA-AAAA-AAAA" || stored.SupersededBy != "CVE-2099-0001" {
		t.Fatalf("the retirement revision must be readable by its own id: %+v, %v", stored, err)
	}
	if len(stored.Advisory.Affected) != 1 || !stored.Project().Withdrawn {
		t.Fatalf("the retirement must keep its affected package for reconciliation and project as withdrawn: %+v", stored)
	}
	original, err := m.GetCanonicalAtRevision(ctx, "GHSA-AAAA-AAAA-AAAA", 1)
	if err != nil || original.Advisory.ID != "GHSA-AAAA-AAAA-AAAA" || original.Status != advisory.StatusActive {
		t.Fatalf("an occurrence pinned to the original revision must read that revision, not the successor's: %+v, %v", original, err)
	}
	resolved, err := m.GetCanonical(ctx, "GHSA-AAAA-AAAA-AAAA")
	if err != nil || resolved.Advisory.ID != "CVE-2099-0001" {
		t.Fatalf("the retired id must resolve to its successor: %+v, %v", resolved, err)
	}

	// Two updates give the successor a third revision while the retired id keeps two of its own.
	for _, fixed := range []string{"2.2.0", "2.3.0"} {
		if _, err := m.Materialize(ctx, []advisory.ObservationRecord{identityRecord("GHSA-BBBB-BBBB-BBBB", []string{"CVE-2099-0001", "GHSA-AAAA-AAAA-AAAA"}, "2.0.0", fixed)}); err != nil {
			t.Fatalf("update successor to %s: %v", fixed, err)
		}
	}
	successorRevision, err := m.CurrentRevision(ctx, "CVE-2099-0001")
	if err != nil || successorRevision < 3 {
		t.Fatalf("successor revision = %d, %v; want at least 3", successorRevision, err)
	}
	// A revision the retired id never had is absent, even though the successor has that number.
	for _, revision := range []int64{0, 3, successorRevision} {
		if got, err := m.GetCanonicalAtRevision(ctx, "GHSA-AAAA-AAAA-AAAA", revision); !errors.Is(err, shared.ErrNotFound) {
			t.Fatalf("retired id revision %d = %+v, %v; want not found", revision, got.Advisory.ID, err)
		}
	}
	// An alias with no history of its own still resolves to the successor's revision.
	aliased, err := m.GetCanonicalAtRevision(ctx, "GHSA-BBBB-BBBB-BBBB", 3)
	if err != nil || aliased.Advisory.ID != "CVE-2099-0001" {
		t.Fatalf("alias without history at revision 3 = %+v, %v; want the successor", aliased.Advisory.ID, err)
	}
}

// An alias owned by a canonical the merge does not carry is still a conflict.
func TestMaterializerKeepsForeignAliasConflict(t *testing.T) {
	ctx := context.Background()
	m := NewAdvisoryMaterializer()
	// Seed a canonical that owns the alias OSV-FOREIGN without sharing any id with the next record.
	m.aliases["OSV-FOREIGN"] = "CVE-2099-0009"
	_, err := m.Materialize(ctx, []advisory.ObservationRecord{identityRecord("GHSA-DDDD-DDDD-DDDD", []string{"OSV-FOREIGN"}, "1.0.0", "1.1.0")})
	if advisory.ConflictReasonOf(err) != advisory.ConflictAliasOwned {
		t.Fatalf("err = %v, want an alias-owned conflict", err)
	}
}

func names(order []identityFixture) []string {
	out := make([]string, len(order))
	for index, item := range order {
		out[index] = item.name
	}
	return out
}
