package memory

import (
	"context"
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/advisory"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/domain/vulnerabilityintel"
)

// identityFixture is a sanitized version of the conflicting npm input: three source records for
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
// expected relationships by source identity in every input order, twice in succession. Before the fix the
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

	// The public history of the retired id lists only its own revisions, so a single-revision read
	// built on it finds revisions 2 and 1 and no revision 3.
	tenantCtx := shared.WithTenant(ctx, shared.DefaultTenant)
	history := func(id string, before int64, limit int) []vulnerabilityintel.AdvisoryRevisionItem {
		t.Helper()
		page, err := m.ListVulnerabilityAdvisoryRevisions(tenantCtx, vulnerabilityintel.AdvisoryRevisionQuery{AdvisoryID: id, BeforeRevision: before, Limit: limit})
		if err != nil {
			t.Fatalf("history of %s before %d: %v", id, before, err)
		}
		return page.Items
	}
	if items := history("GHSA-AAAA-AAAA-AAAA", 0, 10); len(items) != 2 ||
		items[0].Revision != 2 || items[0].Canonical.Advisory.ID != "GHSA-AAAA-AAAA-AAAA" || items[0].Canonical.SupersededBy != "CVE-2099-0001" ||
		items[1].Revision != 1 || items[1].Canonical.Advisory.ID != "GHSA-AAAA-AAAA-AAAA" {
		t.Fatalf("retired id history = %+v; want its own revisions 2 and 1", items)
	}
	for _, tc := range []struct {
		before  int64
		wantRev int64
	}{{before: successorRevision + 1, wantRev: 2}, {before: 3, wantRev: 2}, {before: 2, wantRev: 1}} {
		items := history("GHSA-AAAA-AAAA-AAAA", tc.before, 1)
		if len(items) != 1 || items[0].Revision != tc.wantRev || items[0].Canonical.Advisory.ID != "GHSA-AAAA-AAAA-AAAA" {
			t.Fatalf("retired id history before %d = %+v; want its own revision %d", tc.before, items, tc.wantRev)
		}
	}
	if items := history("GHSA-BBBB-BBBB-BBBB", 0, 10); len(items) != int(successorRevision) ||
		items[0].Revision != successorRevision || items[0].Canonical.Advisory.ID != "CVE-2099-0001" {
		t.Fatalf("alias without history = %+v; want the successor's history from revision %d", items, successorRevision)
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

// A snapshot read for an id with its own history stays on that history after a re-key: before the
// re-key it reads the original revision (the successor did not exist yet), after it reads the
// withdrawn retirement. Only an id without history resolves through its alias.
func TestAdvisoryRevisionAtPinsRetiredIDHistory(t *testing.T) {
	ctx := context.Background()
	fixtures := identityFixtures()
	base := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	clock := base
	m := NewAdvisoryMaterializer().WithClock(func() time.Time {
		at := clock
		clock = clock.Add(time.Minute)
		return at
	})
	if _, err := m.Materialize(ctx, []advisory.ObservationRecord{fixtures[0].record}); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Materialize(ctx, []advisory.ObservationRecord{fixtures[1].record}); err != nil {
		t.Fatalf("re-key: %v", err)
	}
	cases := []struct {
		name     string
		id       string
		at       time.Time
		wantID   string
		wantRev  int64
		notFound bool
	}{
		{name: "retired id before the re-key", id: "GHSA-AAAA-AAAA-AAAA", at: base.Add(30 * time.Second), wantID: "GHSA-AAAA-AAAA-AAAA", wantRev: 1},
		{name: "retired id at the re-key", id: "GHSA-AAAA-AAAA-AAAA", at: base.Add(time.Minute), wantID: "GHSA-AAAA-AAAA-AAAA", wantRev: 2},
		{name: "alias without history at the re-key", id: "GHSA-BBBB-BBBB-BBBB", at: base.Add(time.Minute), wantID: "CVE-2099-0001", wantRev: 1},
		{name: "alias without history before the successor existed", id: "GHSA-BBBB-BBBB-BBBB", at: base.Add(30 * time.Second), notFound: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := m.AdvisoryRevisionAt(ctx, tc.id, tc.at)
			if tc.notFound {
				if !errors.Is(err, shared.ErrNotFound) {
					t.Fatalf("AdvisoryRevisionAt(%s) = %+v, %v; want not found", tc.id, got, err)
				}
				return
			}
			if err != nil || got.ID != tc.wantID || got.Revision != tc.wantRev {
				t.Fatalf("AdvisoryRevisionAt(%s) = %+v, %v; want %s revision %d", tc.id, got, err, tc.wantID, tc.wantRev)
			}
		})
	}
}

// An alias the retired canonical carried and the successor does not stops resolving, as in the
// PostgreSQL store, which deletes every alias row of the retired canonical.
func TestRetiredCanonicalDropsAliasesTheSuccessorDoesNotCarry(t *testing.T) {
	ctx := context.Background()
	m := NewAdvisoryMaterializer()
	if _, err := m.Materialize(ctx, []advisory.ObservationRecord{identityRecord("GHSA-EEEE-EEEE-EEEE", []string{"OSV-2099-0005"}, "1.0.0", "1.1.0")}); err != nil {
		t.Fatal(err)
	}
	if got, err := m.GetCanonical(ctx, "OSV-2099-0005"); err != nil || got.Advisory.ID != "GHSA-EEEE-EEEE-EEEE" {
		t.Fatalf("alias before the re-key = %+v, %v", got.Advisory.ID, err)
	}
	// The same provider record now names a CVE and no longer carries the OSV alias.
	result, err := m.Materialize(ctx, []advisory.ObservationRecord{identityRecord("GHSA-EEEE-EEEE-EEEE", []string{"CVE-2099-0005"}, "1.0.0", "1.1.0")})
	if err != nil {
		t.Fatalf("re-key: %v", err)
	}
	if len(result.Superseded) != 1 || result.Superseded[0].Canonical.Advisory.ID != "GHSA-EEEE-EEEE-EEEE" {
		t.Fatalf("superseded = %+v, want the GHSA canonical retired", result.Superseded)
	}
	if got, err := m.GetCanonical(ctx, "OSV-2099-0005"); !errors.Is(err, shared.ErrNotFound) {
		t.Fatalf("removed alias = %+v, %v; want not found", got.Advisory.ID, err)
	}
	if got, err := m.AdvisoryRevisionAt(ctx, "OSV-2099-0005", time.Now().UTC().Add(time.Hour)); !errors.Is(err, shared.ErrNotFound) {
		t.Fatalf("removed alias snapshot = %+v, %v; want not found", got, err)
	}
	if got, err := m.GetCanonical(ctx, "GHSA-EEEE-EEEE-EEEE"); err != nil || got.Advisory.ID != "CVE-2099-0005" {
		t.Fatalf("retired id = %+v, %v; want the successor", got.Advisory.ID, err)
	}
}

func names(order []identityFixture) []string {
	out := make([]string, len(order))
	for index, item := range order {
		out[index] = item.name
	}
	return out
}

// A re-key creates the retired id's withdrawn revision in the same write as the successor's revision,
// so both belong to the sync run that delivered the re-keying record. The forward history of each
// revision names the run, and the run's reverse list holds both, for the run's tenant only.
func TestRekeyLinksRetirementRevisionToItsSyncRun(t *testing.T) {
	ctx := context.Background()
	tenantID := shared.ID("tenant-rekey-run")
	tenantCtx := shared.WithTenant(ctx, tenantID)
	runID := shared.ID("run-rekey")
	fixtures := identityFixtures()
	m := NewAdvisoryMaterializer()
	if _, err := m.Materialize(ctx, []advisory.ObservationRecord{fixtures[0].record}); err != nil {
		t.Fatal(err)
	}
	rekey := fixtures[1].record
	rekey.SyncRunID = runID.String()
	result, err := m.Materialize(tenantCtx, []advisory.ObservationRecord{rekey})
	if err != nil {
		t.Fatalf("re-key: %v", err)
	}
	if len(result.Superseded) != 1 || result.Superseded[0].Canonical.Advisory.ID != "GHSA-AAAA-AAAA-AAAA" || result.Superseded[0].Revision != 2 {
		t.Fatalf("superseded = %+v, want GHSA-AAAA-AAAA-AAAA revision 2", result.Superseded)
	}

	for _, tc := range []struct {
		id      string
		before  int64
		wantRev int64
		wantRun []shared.ID
	}{
		{id: "GHSA-AAAA-AAAA-AAAA", wantRev: 2, wantRun: []shared.ID{runID}},
		{id: "GHSA-AAAA-AAAA-AAAA", before: 2, wantRev: 1, wantRun: []shared.ID{}},
		{id: "CVE-2099-0001", wantRev: 1, wantRun: []shared.ID{runID}},
	} {
		page, err := m.ListVulnerabilityAdvisoryRevisions(tenantCtx, vulnerabilityintel.AdvisoryRevisionQuery{AdvisoryID: tc.id, BeforeRevision: tc.before, Limit: 1})
		if err != nil || len(page.Items) != 1 {
			t.Fatalf("history of %s before %d = %+v, %v", tc.id, tc.before, page.Items, err)
		}
		item := page.Items[0]
		if item.Canonical.Advisory.ID != tc.id || item.Revision != tc.wantRev || !reflect.DeepEqual(item.SyncRunIDs, tc.wantRun) {
			t.Fatalf("history of %s before %d = %s revision %d runs %v; want revision %d runs %v",
				tc.id, tc.before, item.Canonical.Advisory.ID, item.Revision, item.SyncRunIDs, tc.wantRev, tc.wantRun)
		}
	}

	links, err := m.ListVulnerabilitySyncRunRevisions(tenantCtx, []shared.ID{runID}, 10)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]int64{}
	for _, link := range links[runID].Items {
		got[link.AdvisoryID] = link.Revision
	}
	if want := map[string]int64{"GHSA-AAAA-AAAA-AAAA": 2, "CVE-2099-0001": 1}; !reflect.DeepEqual(got, want) {
		t.Fatalf("run revisions = %v, want %v", got, want)
	}
	other, err := m.ListVulnerabilitySyncRunRevisions(shared.WithTenant(ctx, "tenant-other"), []shared.ID{runID}, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(other[runID].Items) != 0 {
		t.Fatalf("another tenant sees the run's revisions: %+v", other[runID].Items)
	}
}
