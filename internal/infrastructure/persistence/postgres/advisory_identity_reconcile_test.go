package postgres

import (
	"context"
	"errors"
	"fmt"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/KKloudTarus/synapse-ce/internal/domain/advisory"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/domain/vulnerabilityintel"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/vulnerabilityinteluc"
)

// TestAdvisoryMaterializerIdentityReconciliationIsOrderIndependent is the Postgres twin of the
// memory test. A record that joins a GHSA-only canonical to a CVE must merge in every order, retire the
// GHSA canonical with a withdrawn revision that keeps its own history, and leave only the CVE canonical
// visible to a scan. A record with two CVEs stays rejected with its reason.
func TestAdvisoryMaterializerIdentityReconciliationIsOrderIndependent(t *testing.T) {
	dsn := os.Getenv("SYNAPSE_TEST_DB_DSN")
	if dsn == "" {
		t.Skip("set SYNAPSE_TEST_DB_DSN to run the postgres integration test")
	}
	ctx := context.Background()
	if err := MigrateLocked(ctx, dsn); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	pool, err := Connect(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)

	for _, order := range [][]int{{0, 1, 2}, {2, 1, 0}, {1, 0, 2}} {
		t.Run(fmt.Sprint(order), func(t *testing.T) {
			suffix := strings.ToUpper(randHex(t))
			// The CVE ids must be numeric and unique per run because the advisory tables are global.
			number := time.Now().UnixNano() % 1_000_000_000
			cve1, cve2 := fmt.Sprintf("CVE-2099-%09d", number), fmt.Sprintf("CVE-2098-%09d", number)
			ghsaA, ghsaB, ghsaC := "GHSA-A-"+suffix, "GHSA-B-"+suffix, "GHSA-C-"+suffix
			pkg := "fixture-pkg-" + strings.ToLower(suffix)
			sourceID := "src-osv-identity-" + strings.ToLower(suffix)
			if _, err := pool.Exec(ctx, `INSERT INTO vulnerability_sources
				(id,source_key,display_name,adapter_type,endpoint,cadence_seconds,stale_after_seconds,sync_mode,enabled)
				VALUES($1,$1,$1,'osv',$2,3600,7200,'full',TRUE)`, sourceID, "https://example.test/"+sourceID); err != nil {
				t.Fatalf("seed source: %v", err)
			}
			t.Cleanup(func() {
				_, _ = pool.Exec(ctx, `DELETE FROM advisory_observations WHERE source_id=$1`, sourceID)
				_, _ = pool.Exec(ctx, `DELETE FROM advisories WHERE id = ANY($1::text[])`, []string{ghsaA, ghsaB, ghsaC, cve1, cve2})
				_, _ = pool.Exec(ctx, `DELETE FROM vulnerability_sources WHERE id=$1`, sourceID)
			})
			record := func(id string, aliases []string, introduced, fixed string) advisory.ObservationRecord {
				return advisory.ObservationRecord{Observation: advisory.Observation{
					SourceType: "osv", SourceID: sourceID, RecordID: id, Status: advisory.StatusActive,
					Advisory: advisory.Advisory{ID: id, Aliases: aliases, Affected: []advisory.AffectedPackage{{Ecosystem: "npm", Package: pkg,
						Ranges: []advisory.Range{{Type: "SEMVER", Events: []advisory.Event{{Introduced: introduced}, {Fixed: fixed}}}}}}},
				}}
			}
			records := []advisory.ObservationRecord{
				record(ghsaA, nil, "1.0.0", "1.2.0"),
				record(ghsaB, []string{cve1, ghsaA}, "2.0.0", "2.1.0"),
				record(ghsaC, []string{cve1, cve2}, "3.0.0", "3.1.0"),
			}
			materializer := NewAdvisoryMaterializer(pool)
			rejected := map[string]advisory.ConflictReason{}
			retirements := 0
			for range 2 { // twice in succession: the second pass must change nothing
				for _, index := range order {
					result, err := materializer.Materialize(ctx, []advisory.ObservationRecord{records[index]})
					if err != nil {
						if !errors.Is(err, advisory.ErrAliasConflict) {
							t.Fatalf("record %d: %v", index, err)
						}
						rejected[records[index].Observation.RecordID] = advisory.ConflictReasonOf(err)
						continue
					}
					retirements += len(result.Superseded)
				}
			}
			if want := map[string]advisory.ConflictReason{ghsaC: advisory.ConflictMultipleCVEs}; !reflect.DeepEqual(rejected, want) {
				t.Fatalf("rejected = %v, want %v", rejected, want)
			}
			canonical, err := materializer.GetCanonical(ctx, ghsaA)
			if err != nil || canonical.Advisory.ID != cve1 || !reflect.DeepEqual(canonical.Advisory.Aliases, []string{ghsaA, ghsaB}) {
				t.Fatalf("GHSA-only id must resolve to the CVE canonical: %+v, %v", canonical.Advisory, err)
			}
			if len(canonical.Advisory.Affected) != 2 {
				t.Fatalf("the CVE canonical must keep both source range sets: %+v", canonical.Advisory.Affected)
			}
			visible := []string{}
			advisories, err := materializer.ByPackage(ctx, "npm", pkg)
			if err != nil {
				t.Fatal(err)
			}
			for _, current := range advisories {
				if !current.Withdrawn {
					visible = append(visible, current.ID)
				}
			}
			if !reflect.DeepEqual(visible, []string{cve1}) {
				t.Fatalf("scan-visible advisories = %v, want only %s", visible, cve1)
			}
			ghsaFirst := order[0] == 0
			if ghsaFirst {
				if retirements != 1 {
					t.Fatalf("retirements = %d, want exactly one across both passes", retirements)
				}
				retired, err := materializer.GetCanonicalAtRevision(ctx, ghsaA, 2)
				if err != nil || retired.SupersededBy != cve1 || retired.Status != advisory.StatusWithdrawn || len(retired.Advisory.Aliases) != 0 {
					t.Fatalf("retirement revision = %+v, %v", retired, err)
				}
				original, err := materializer.GetCanonicalAtRevision(ctx, ghsaA, 1)
				if err != nil || original.Advisory.ID != ghsaA || original.Status != advisory.StatusActive {
					t.Fatalf("the original revision must stay readable by its own id: %+v, %v", original, err)
				}
				// Two updates give the successor a third revision while the retired id keeps two of its own.
				for _, fixed := range []string{"2.2.0", "2.3.0"} {
					if _, err := materializer.Materialize(ctx, []advisory.ObservationRecord{record(ghsaB, []string{cve1, ghsaA}, "2.0.0", fixed)}); err != nil {
						t.Fatalf("update successor to %s: %v", fixed, err)
					}
				}
				successorRevision, err := materializer.CurrentRevision(ctx, cve1)
				if err != nil || successorRevision < 3 {
					t.Fatalf("successor revision = %d, %v; want at least 3", successorRevision, err)
				}
				// A revision the retired id never had is absent, even though the successor has that number.
				for _, revision := range []int64{0, 3, successorRevision} {
					if got, err := materializer.GetCanonicalAtRevision(ctx, ghsaA, revision); !errors.Is(err, shared.ErrNotFound) {
						t.Fatalf("retired id revision %d = %+v, %v; want not found", revision, got.Advisory.ID, err)
					}
				}
				// An alias with no history of its own still resolves to the successor's revision.
				aliased, err := materializer.GetCanonicalAtRevision(ctx, ghsaB, 3)
				if err != nil || aliased.Advisory.ID != cve1 {
					t.Fatalf("alias without history at revision 3 = %+v, %v; want the successor", aliased.Advisory.ID, err)
				}
			} else if retirements != 0 {
				t.Fatalf("no canonical needed retiring in this order, got %d", retirements)
			}
		})
	}
}

// TestAdvisoryRevisionAtPinsRetiredIDHistory is the PostgreSQL twin of the memory tests. A snapshot
// read and a history listing for an id with its own history stay on that history across a re-key, and
// an alias the retired canonical carried but the successor does not stops resolving in both stores.
func TestAdvisoryRevisionAtPinsRetiredIDHistory(t *testing.T) {
	dsn := os.Getenv("SYNAPSE_TEST_DB_DSN")
	if dsn == "" {
		t.Skip("set SYNAPSE_TEST_DB_DSN to run the postgres integration test")
	}
	ctx := context.Background()
	if err := MigrateLocked(ctx, dsn); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	pool, err := Connect(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)

	suffix := strings.ToUpper(randHex(t))
	number := time.Now().UnixNano() % 1_000_000_000
	cve, cveRemoved := fmt.Sprintf("CVE-2097-%09d", number), fmt.Sprintf("CVE-2096-%09d", number)
	ghsaA, ghsaB, ghsaE := "GHSA-PA-"+suffix, "GHSA-PB-"+suffix, "GHSA-PE-"+suffix
	osvAlias := "OSV-PE-" + suffix
	pkg := "fixture-pin-" + strings.ToLower(suffix)
	sourceID := "src-osv-pin-" + strings.ToLower(suffix)
	if _, err := pool.Exec(ctx, `INSERT INTO vulnerability_sources
		(id,source_key,display_name,adapter_type,endpoint,cadence_seconds,stale_after_seconds,sync_mode,enabled)
		VALUES($1,$1,$1,'osv',$2,3600,7200,'full',TRUE)`, sourceID, "https://example.test/"+sourceID); err != nil {
		t.Fatalf("seed source: %v", err)
	}
	t.Cleanup(func() {
		_, _ = pool.Exec(ctx, `DELETE FROM advisory_observations WHERE source_id=$1`, sourceID)
		_, _ = pool.Exec(ctx, `DELETE FROM advisories WHERE id = ANY($1::text[])`, []string{ghsaA, ghsaB, ghsaE, cve, cveRemoved})
		_, _ = pool.Exec(ctx, `DELETE FROM vulnerability_sources WHERE id=$1`, sourceID)
	})
	record := func(id string, aliases []string) advisory.ObservationRecord {
		return advisory.ObservationRecord{Observation: advisory.Observation{
			SourceType: "osv", SourceID: sourceID, RecordID: id, Status: advisory.StatusActive,
			Advisory: advisory.Advisory{ID: id, Aliases: aliases, Affected: []advisory.AffectedPackage{{Ecosystem: "npm", Package: pkg,
				Ranges: []advisory.Range{{Type: "SEMVER", Events: []advisory.Event{{Introduced: "1.0.0"}, {Fixed: "1.1.0"}}}}}}},
		}}
	}
	createdAt := func(id string, revision int64) time.Time {
		t.Helper()
		var at time.Time
		if err := pool.QueryRow(ctx, `SELECT created_at FROM advisory_revisions WHERE advisory_id=$1 AND revision=$2`, id, revision).Scan(&at); err != nil {
			t.Fatalf("created_at of %s revision %d: %v", id, revision, err)
		}
		return at
	}
	materializer := NewAdvisoryMaterializer(pool)

	if _, err := materializer.Materialize(ctx, []advisory.ObservationRecord{record(ghsaA, nil)}); err != nil {
		t.Fatal(err)
	}
	beforeRekey := createdAt(ghsaA, 1)
	if _, err := materializer.Materialize(ctx, []advisory.ObservationRecord{record(ghsaB, []string{cve, ghsaA})}); err != nil {
		t.Fatalf("re-key: %v", err)
	}
	afterRekey := createdAt(ghsaA, 2)
	if successorAt := createdAt(cve, 1); !successorAt.After(beforeRekey) {
		t.Fatalf("fixture needs the successor created after the original revision: %v vs %v", successorAt, beforeRekey)
	}
	for _, tc := range []struct {
		name    string
		at      time.Time
		wantRev int64
	}{
		{name: "before the re-key", at: beforeRekey, wantRev: 1},
		{name: "after the re-key", at: afterRekey, wantRev: 2},
	} {
		got, err := materializer.AdvisoryRevisionAt(ctx, ghsaA, tc.at)
		if err != nil || got.ID != ghsaA || got.Revision != tc.wantRev {
			t.Fatalf("%s: AdvisoryRevisionAt(%s) = %+v, %v; want %s revision %d", tc.name, ghsaA, got, err, ghsaA, tc.wantRev)
		}
	}
	aliased, err := materializer.AdvisoryRevisionAt(ctx, ghsaB, afterRekey)
	if err != nil || aliased.ID != cve || aliased.Revision != 1 || !aliased.CreatedAt.Equal(afterRekey) {
		t.Fatalf("alias without history = %+v, %v; want %s revision 1 at %v", aliased, err, cve, afterRekey)
	}

	// The public history of the retired id stays its own after the successor reaches revision 3.
	for _, fixed := range []string{"1.2.0", "1.3.0"} {
		update := record(ghsaB, []string{cve, ghsaA})
		update.Observation.Advisory.Affected[0].Ranges[0].Events[1].Fixed = fixed
		if _, err := materializer.Materialize(ctx, []advisory.ObservationRecord{update}); err != nil {
			t.Fatalf("update successor to %s: %v", fixed, err)
		}
	}
	if successorRevision, err := materializer.CurrentRevision(ctx, cve); err != nil || successorRevision != 3 {
		t.Fatalf("successor revision = %d, %v; want 3", successorRevision, err)
	}
	tenantCtx := shared.WithTenant(ctx, shared.DefaultTenant)
	detail, err := materializer.GetVulnerabilityAdvisory(tenantCtx, ghsaA)
	if err != nil || detail.Canonical.Advisory.ID != cve || detail.Revision != 3 {
		t.Fatalf("current detail of retired id = %+v, %v; want successor revision 3", detail, err)
	}
	history := func(id string, before int64, limit int) []vulnerabilityintel.AdvisoryRevisionItem {
		t.Helper()
		page, err := materializer.ListVulnerabilityAdvisoryRevisions(tenantCtx, vulnerabilityintel.AdvisoryRevisionQuery{AdvisoryID: id, BeforeRevision: before, Limit: limit})
		if err != nil {
			t.Fatalf("history of %s before %d: %v", id, before, err)
		}
		return page.Items
	}
	if items := history(ghsaA, 0, 10); len(items) != 2 ||
		items[0].Revision != 2 || items[0].Canonical.Advisory.ID != ghsaA || items[0].Canonical.SupersededBy != cve ||
		items[1].Revision != 1 || items[1].Canonical.Advisory.ID != ghsaA {
		t.Fatalf("retired id history = %+v; want %s revisions 2 and 1", items, ghsaA)
	}
	for _, tc := range []struct {
		before  int64
		wantRev int64
	}{{before: 4, wantRev: 2}, {before: 3, wantRev: 2}, {before: 2, wantRev: 1}} {
		items := history(ghsaA, tc.before, 1)
		if len(items) != 1 || items[0].Revision != tc.wantRev || items[0].Canonical.Advisory.ID != ghsaA {
			t.Fatalf("retired id history before %d = %+v; want %s revision %d", tc.before, items, ghsaA, tc.wantRev)
		}
	}
	if items := history(ghsaB, 0, 10); len(items) != 3 || items[0].Revision != 3 || items[0].Canonical.Advisory.ID != cve {
		t.Fatalf("alias without history = %+v; want the successor %s from revision 3", items, cve)
	}

	// A new retirement revision stores its aliases as an empty JSON array, and the catalog text search
	// expands aliases without failing, including on a revision stored before that with a JSON null.
	var aliasesType string
	if err := pool.QueryRow(ctx, `SELECT jsonb_typeof(data#>'{canonical,Advisory,Aliases}') FROM advisory_revisions WHERE advisory_id=$1 AND revision=2`, ghsaA).Scan(&aliasesType); err != nil {
		t.Fatal(err)
	}
	if aliasesType != "array" {
		t.Fatalf("retirement revision aliases are stored as %s, want array", aliasesType)
	}
	search := func(text string) []vulnerabilityintel.AdvisoryItem {
		t.Helper()
		page, err := materializer.ListVulnerabilityAdvisories(tenantCtx, shared.DefaultTenant, vulnerabilityintel.AdvisoryQuery{Search: text, Limit: 50})
		if err != nil {
			t.Fatalf("catalog search %q: %v", text, err)
		}
		return page.Items
	}
	if items := search("catalog-no-such-entry-xyz"); len(items) != 0 {
		t.Fatalf("search for an absent entry = %+v, want none", items)
	}
	if _, err := pool.Exec(ctx, `UPDATE advisory_revisions SET data=jsonb_set(data,'{canonical,Advisory,Aliases}','null'::jsonb) WHERE advisory_id=$1 AND revision=2`, ghsaA); err != nil {
		t.Fatalf("store a legacy null alias list: %v", err)
	}
	if items := search("catalog-no-such-entry-xyz"); len(items) != 0 {
		t.Fatalf("search over a legacy null alias list = %+v, want none", items)
	}
	if items := search(strings.ToLower(ghsaA)); len(items) == 0 {
		t.Fatalf("search for the retired id %s found nothing", ghsaA)
	}

	// The same provider record now names a CVE and no longer carries the OSV alias.
	if _, err := materializer.Materialize(ctx, []advisory.ObservationRecord{record(ghsaE, []string{osvAlias})}); err != nil {
		t.Fatal(err)
	}
	if got, err := materializer.GetCanonical(ctx, osvAlias); err != nil || got.Advisory.ID != ghsaE {
		t.Fatalf("alias before the re-key = %+v, %v", got.Advisory.ID, err)
	}
	if _, err := materializer.Materialize(ctx, []advisory.ObservationRecord{record(ghsaE, []string{cveRemoved})}); err != nil {
		t.Fatalf("re-key dropping the alias: %v", err)
	}
	if got, err := materializer.GetCanonical(ctx, osvAlias); !errors.Is(err, shared.ErrNotFound) {
		t.Fatalf("removed alias = %+v, %v; want not found", got.Advisory.ID, err)
	}
	if got, err := materializer.AdvisoryRevisionAt(ctx, osvAlias, time.Now().UTC().Add(time.Hour)); !errors.Is(err, shared.ErrNotFound) {
		t.Fatalf("removed alias snapshot = %+v, %v; want not found", got, err)
	}
}

// TestRekeyLinksRetirementRevisionToItsSyncRun is the PostgreSQL twin of the memory test. The
// re-keying record arrives through a sync run owned by the fixture tenant. Both the retired id's new
// withdrawn revision and the successor's revision are linked to that run, read forward through each
// revision's history and in reverse through the run, and the links survive a fresh materializer.
func TestRekeyLinksRetirementRevisionToItsSyncRun(t *testing.T) {
	dsn := os.Getenv("SYNAPSE_TEST_DB_DSN")
	if dsn == "" {
		t.Skip("set SYNAPSE_TEST_DB_DSN to run the postgres integration test")
	}
	ctx := context.Background()
	if err := MigrateLocked(ctx, dsn); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	pool, err := Connect(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)

	suffix := strings.ToUpper(randHex(t))
	number := time.Now().UnixNano() % 1_000_000_000
	cve := fmt.Sprintf("CVE-2095-%09d", number)
	ghsaA, ghsaB := "GHSA-RA-"+suffix, "GHSA-RB-"+suffix
	pkg := "fixture-rekey-run-" + strings.ToLower(suffix)
	sourceID := "src-osv-rekey-run-" + strings.ToLower(suffix)
	tenantID := shared.ID("tenant-rekey-run-" + strings.ToLower(suffix))
	jobID := "job-rekey-run-" + strings.ToLower(suffix)
	runID := shared.ID("run-rekey-run-" + strings.ToLower(suffix))
	if _, err := pool.Exec(ctx, `INSERT INTO vulnerability_sources
		(id,source_key,display_name,adapter_type,endpoint,cadence_seconds,stale_after_seconds,sync_mode,enabled)
		VALUES($1,$1,$1,'osv',$2,3600,7200,'full',TRUE)`, sourceID, "https://example.test/"+sourceID); err != nil {
		t.Fatalf("seed source: %v", err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO tenants(id,name) VALUES($1,$1)`, tenantID.String()); err != nil {
		t.Fatalf("seed tenant: %v", err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO jobs(id,tenant_id,kind,payload,status) VALUES($1,$2,'vulnerability_sync','{}','queued')`, jobID, tenantID.String()); err != nil {
		t.Fatalf("seed job: %v", err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO vulnerability_sync_runs(id,source_id,adapter_type,mode,trigger,actor,durable_job_id,state) VALUES($1,$2,'osv','full','manual','test',$3,'queued')`, runID.String(), sourceID, jobID); err != nil {
		t.Fatalf("seed run: %v", err)
	}
	t.Cleanup(func() {
		_, _ = pool.Exec(ctx, `DELETE FROM advisory_observations WHERE source_id=$1`, sourceID)
		_, _ = pool.Exec(ctx, `DELETE FROM advisories WHERE id = ANY($1::text[])`, []string{ghsaA, ghsaB, cve})
		_, _ = pool.Exec(ctx, `DELETE FROM vulnerability_sync_runs WHERE id=$1`, runID.String())
		_, _ = pool.Exec(ctx, `DELETE FROM jobs WHERE id=$1`, jobID)
		_, _ = pool.Exec(ctx, `DELETE FROM tenants WHERE id=$1`, tenantID.String())
		_, _ = pool.Exec(ctx, `DELETE FROM vulnerability_sources WHERE id=$1`, sourceID)
	})
	record := func(id string, aliases []string) advisory.ObservationRecord {
		return advisory.ObservationRecord{Observation: advisory.Observation{
			SourceType: "osv", SourceID: sourceID, RecordID: id, Status: advisory.StatusActive,
			Advisory: advisory.Advisory{ID: id, Aliases: aliases, Affected: []advisory.AffectedPackage{{Ecosystem: "npm", Package: pkg,
				Ranges: []advisory.Range{{Type: "SEMVER", Events: []advisory.Event{{Introduced: "1.0.0"}, {Fixed: "1.1.0"}}}}}}},
		}}
	}
	tenantCtx := shared.WithTenant(ctx, tenantID)
	if _, err := NewAdvisoryMaterializer(pool).Materialize(ctx, []advisory.ObservationRecord{record(ghsaA, nil)}); err != nil {
		t.Fatal(err)
	}
	rekey := record(ghsaB, []string{cve, ghsaA})
	rekey.SyncRunID = runID.String()
	result, err := NewAdvisoryMaterializer(pool).Materialize(tenantCtx, []advisory.ObservationRecord{rekey})
	if err != nil {
		t.Fatalf("re-key: %v", err)
	}
	if len(result.Superseded) != 1 || result.Superseded[0].Canonical.Advisory.ID != ghsaA || result.Superseded[0].Revision != 2 {
		t.Fatalf("superseded = %+v, want %s revision 2", result.Superseded, ghsaA)
	}

	// A fresh materializer reads only what was committed.
	reopened := NewAdvisoryMaterializer(pool)
	for _, tc := range []struct {
		id      string
		before  int64
		wantRev int64
		wantRun []shared.ID
	}{
		{id: ghsaA, wantRev: 2, wantRun: []shared.ID{runID}},
		{id: ghsaA, before: 2, wantRev: 1},
		{id: cve, wantRev: 1, wantRun: []shared.ID{runID}},
	} {
		page, err := reopened.ListVulnerabilityAdvisoryRevisions(tenantCtx, vulnerabilityintel.AdvisoryRevisionQuery{AdvisoryID: tc.id, BeforeRevision: tc.before, Limit: 1})
		if err != nil || len(page.Items) != 1 {
			t.Fatalf("history of %s before %d = %+v, %v", tc.id, tc.before, page.Items, err)
		}
		item := page.Items[0]
		if item.Canonical.Advisory.ID != tc.id || item.Revision != tc.wantRev || len(item.SyncRunIDs) != len(tc.wantRun) ||
			(len(tc.wantRun) > 0 && !reflect.DeepEqual(item.SyncRunIDs, tc.wantRun)) {
			t.Fatalf("history of %s before %d = %s revision %d runs %v; want revision %d runs %v",
				tc.id, tc.before, item.Canonical.Advisory.ID, item.Revision, item.SyncRunIDs, tc.wantRev, tc.wantRun)
		}
	}

	foreignPage, err := reopened.ListVulnerabilityAdvisoryRevisions(shared.WithTenant(ctx, shared.DefaultTenant),
		vulnerabilityintel.AdvisoryRevisionQuery{AdvisoryID: ghsaA, Limit: 1})
	if err != nil || len(foreignPage.Items) != 1 || foreignPage.Items[0].Revision != 2 || len(foreignPage.Items[0].SyncRunIDs) != 0 {
		t.Fatalf("another tenant's history = %+v, %v; want retirement without sync run IDs", foreignPage, err)
	}

	links, err := reopened.ListVulnerabilitySyncRunRevisions(tenantCtx, []shared.ID{runID}, 10)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]int64{}
	for _, link := range links[runID].Items {
		got[link.AdvisoryID] = link.Revision
	}
	if want := map[string]int64{ghsaA: 2, cve: 1}; !reflect.DeepEqual(got, want) {
		t.Fatalf("run revisions = %v, want %v", got, want)
	}
	other, err := reopened.ListVulnerabilitySyncRunRevisions(shared.WithTenant(ctx, shared.DefaultTenant), []shared.ID{runID}, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(other[runID].Items) != 0 {
		t.Fatalf("another tenant sees the run's revisions: %+v", other[runID].Items)
	}
}

type beforeHistoryPage func(context.Context)

func (f beforeHistoryPage) TraceQueryStart(ctx context.Context, _ *pgx.Conn, data pgx.TraceQueryStartData) context.Context {
	if strings.Contains(data.SQL, "advisory_revision_sync_runs") {
		f(ctx)
	}
	return ctx
}

func (beforeHistoryPage) TraceQueryEnd(context.Context, *pgx.Conn, pgx.TraceQueryEndData) {}

func seedAdvisoryHistory(t *testing.T, ctx context.Context) (*pgxpool.Pool, string, string) {
	t.Helper()
	dsn := testDSN(t)
	if err := MigrateLocked(ctx, dsn); err != nil {
		t.Fatal(err)
	}
	pool, err := Connect(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	id := "HISTORY-" + strings.ToUpper(randHex(t))
	alias := id + "-ALIAS"
	if _, err := pool.Exec(ctx, `INSERT INTO advisories(id,data) VALUES($1,jsonb_build_object('ID',$1::text))`, id); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = pool.Exec(context.Background(), `DELETE FROM advisories WHERE id=$1`, id) })
	if _, err := pool.Exec(ctx, `INSERT INTO advisory_aliases(alias_id,canonical_id) VALUES($1,$2)`, alias, id); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO advisory_revisions(advisory_id,revision,content_hash,data)
		SELECT id,1,'original',data FROM advisories WHERE id=$1`, id); err != nil {
		t.Fatal(err)
	}
	return pool, id, alias
}

func retireAdvisoryAlias(t *testing.T, ctx context.Context, pool *pgxpool.Pool, alias string) bool {
	t.Helper()
	tag, err := pool.Exec(ctx, `WITH removed AS (DELETE FROM advisory_aliases WHERE alias_id=$1 RETURNING canonical_id)
		INSERT INTO advisory_revisions(advisory_id,revision,content_hash,data)
		SELECT id,2,'retired',data FROM removed JOIN advisories ON id=canonical_id`, alias)
	if err != nil {
		t.Errorf("retire alias: %v", err)
	}
	return tag.RowsAffected() == 1
}

func TestAdvisoryHistoryUsesOneSnapshotDuringAliasRetirement(t *testing.T) {
	ctx, cancel := context.WithTimeout(shared.WithTenant(t.Context(), shared.DefaultTenant), 20*time.Second)
	defer cancel()
	pool, id, alias := seedAdvisoryHistory(t, ctx)
	reader := NewAdvisoryMaterializer(pool)
	query := vulnerabilityintel.AdvisoryRevisionQuery{AdvisoryID: alias, BeforeRevision: 1, Limit: 1}
	if page, err := reader.ListVulnerabilityAdvisoryRevisions(ctx, query); err != nil || len(page.Items) != 0 || page.Next != 0 {
		t.Fatalf("exhausted history = %+v, %v", page, err)
	}

	query.BeforeRevision = 3
	page, err := reader.ListVulnerabilityAdvisoryRevisions(ctx, query)
	if err != nil || len(page.Items) != 1 || page.Items[0].Revision != 1 || page.Items[0].Canonical.Advisory.ID != id {
		t.Fatalf("original alias history = %+v, %v", page, err)
	}

	// Commit the retirement on a second connection just before the history page is read.
	config := pool.Config()
	var retired bool
	config.ConnConfig.Tracer = beforeHistoryPage(func(ctx context.Context) {
		retired = retireAdvisoryAlias(t, ctx, pool, alias)
	})
	racingPool, err := pgxpool.NewWithConfig(ctx, config)
	if err != nil {
		t.Fatal(err)
	}
	defer racingPool.Close()
	page, err = NewAdvisoryMaterializer(racingPool).ListVulnerabilityAdvisoryRevisions(ctx, query)
	if !retired || !errors.Is(err, shared.ErrNotFound) {
		t.Fatalf("retired = %t, alias history = %+v, %v, want not found", retired, page, err)
	}
	query.AdvisoryID = id
	page, err = reader.ListVulnerabilityAdvisoryRevisions(ctx, query)
	if err != nil || len(page.Items) != 1 || page.Items[0].Revision != 2 || page.Next != 2 {
		t.Fatalf("canonical history after retirement = %+v, %v", page, err)
	}
}

type afterAdvisoryRead struct {
	table  string
	change func(context.Context)
}

func (f *afterAdvisoryRead) TraceQueryStart(ctx context.Context, _ *pgx.Conn, data pgx.TraceQueryStartData) context.Context {
	if f.change != nil && strings.Contains(data.SQL, f.table) {
		return context.WithValue(ctx, f, true)
	}
	return ctx
}

func (f *afterAdvisoryRead) TraceQueryEnd(ctx context.Context, _ *pgx.Conn, _ pgx.TraceQueryEndData) {
	if ctx.Value(f) == true {
		change := f.change
		f.change = nil
		change(ctx)
	}
}

func TestAdvisoryRevisionUsesOneSnapshotDuringAliasRetirement(t *testing.T) {
	for _, method := range []string{"GetCanonicalAtRevision", "AdvisoryRevisionAt"} {
		t.Run(method, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
			defer cancel()
			pool, id, alias := seedAdvisoryHistory(t, ctx)

			// The alias only ever points to revision 1. Publish revision 2 and remove the
			// alias together on a second connection as soon as the reader resolves it.
			var retired bool
			config := pool.Config()
			config.ConnConfig.Tracer = &afterAdvisoryRead{table: "advisory_aliases", change: func(ctx context.Context) {
				retired = retireAdvisoryAlias(t, ctx, pool, alias)
			}}
			reader, err := pgxpool.NewWithConfig(ctx, config)
			if err != nil {
				t.Fatal(err)
			}
			defer reader.Close()
			store := NewAdvisoryMaterializer(reader)
			input := " " + strings.ToLower(alias) + " "
			if method == "GetCanonicalAtRevision" {
				if got, err := store.GetCanonicalAtRevision(ctx, input, 2); !errors.Is(err, shared.ErrNotFound) {
					t.Errorf("alias revision 2 returned %q, %v, want not found", got.Advisory.ID, err)
				}
			} else {
				got, err := store.AdvisoryRevisionAt(ctx, input, time.Now().UTC().Add(time.Hour))
				if err != nil || got.ID != id || got.Revision != 1 {
					t.Errorf("alias at snapshot = %+v, %v, want %s revision 1", got, err, id)
				}
			}
			if !retired {
				t.Fatal("alias retirement did not commit")
			}
		})
	}
}

func TestAdvisoryDetailUsesOneSnapshot(t *testing.T) {
	dsn := testDSN(t)
	ctx, cancel := context.WithTimeout(shared.WithTenant(t.Context(), shared.DefaultTenant), 20*time.Second)
	defer cancel()
	if err := MigrateLocked(ctx, dsn); err != nil {
		t.Fatal(err)
	}
	pool, err := Connect(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	id := "DETAIL-" + strings.ToUpper(randHex(t))
	alias, next := id+"-ALIAS", id+"-NEXT"
	if _, err := pool.Exec(ctx, `INSERT INTO advisories(id,data)
		SELECT id,jsonb_build_object('ID',id,'Summary','original') FROM unnest($1::text[]) id`, []string{id, next}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = pool.Exec(context.Background(), `DELETE FROM advisories WHERE id=ANY($1::text[])`, []string{id, next})
	})
	if _, err := pool.Exec(ctx, `INSERT INTO advisory_aliases(alias_id,canonical_id) VALUES($1,$2)`, alias, id); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO advisory_revisions(advisory_id,revision,content_hash,data)
		SELECT id,1,'original',data FROM advisories WHERE id=ANY($1::text[])`, []string{id, next}); err != nil {
		t.Fatal(err)
	}

	// Commit on another connection as soon as the reader has its first saved revision.
	tracer := &afterAdvisoryRead{table: "advisory_revisions"}
	config := pool.Config()
	config.ConnConfig.Tracer = tracer
	reader, err := pgxpool.NewWithConfig(ctx, config)
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	store := NewAdvisoryMaterializer(reader)
	occurrences, risks := NewVulnerabilityOccurrenceStore(pool), NewVulnerabilityRiskAssessmentStore(pool)
	service, err := vulnerabilityinteluc.NewService(store, store, store, occurrences, occurrences, risks, risks, NewVulnerabilityActionStore(pool), NewSyncRunStore(pool, nil), nil)
	if err != nil {
		t.Fatal(err)
	}
	versions := []struct{ owner, summary string }{{id, "original"}, {next, "reassigned"}, {next, "edited"}}
	for i, want := range versions {
		revision := int64(i + 1)
		if i+1 < len(versions) {
			update := versions[i+1]
			tracer.change = func(ctx context.Context) {
				_, err := pool.Exec(ctx, `WITH moved AS (
					UPDATE advisory_aliases SET canonical_id=$2 WHERE alias_id=$1 RETURNING canonical_id
				) INSERT INTO advisory_revisions(advisory_id,revision,content_hash,data)
				SELECT canonical_id,$3,$4,jsonb_build_object('ID',canonical_id,'Summary',$4::text) FROM moved`,
					alias, update.owner, revision+1, update.summary)
				if err != nil {
					t.Errorf("change advisory: %v", err)
				}
			}
		}
		got, err := service.GetAdvisory(ctx, " "+strings.ToLower(alias)+" ")
		if tracer.change != nil || err != nil || got.Canonical.Advisory.ID != want.owner || got.Revision != revision || got.Canonical.Advisory.Summary != want.summary {
			t.Errorf("detail = %s rev %d %q, %v, want %s rev %d %q", got.Canonical.Advisory.ID, got.Revision, got.Canonical.Advisory.Summary, err, want.owner, revision, want.summary)
		}
	}
}

func TestAdvisoryDetailRequiresSavedOwner(t *testing.T) {
	dsn := testDSN(t)
	ctx, cancel := context.WithTimeout(shared.WithTenant(t.Context(), shared.DefaultTenant), 20*time.Second)
	defer cancel()
	if err := MigrateLocked(ctx, dsn); err != nil {
		t.Fatal(err)
	}
	pool, err := Connect(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	reader := NewAdvisoryMaterializer(pool)
	id := "LEGACY-" + strings.ToUpper(randHex(t))
	if _, err := pool.Exec(ctx, `INSERT INTO advisories(id,data) VALUES($1,jsonb_build_object('ID',$1::text))`, id); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = pool.Exec(context.Background(), `DELETE FROM advisories WHERE id=$1`, id) })
	if _, err := reader.GetVulnerabilityAdvisory(t.Context(), id); !errors.Is(err, shared.ErrValidation) {
		t.Fatalf("missing tenant: %v", err)
	}
	if _, err := reader.GetVulnerabilityAdvisory(ctx, id); !errors.Is(err, shared.ErrNotFound) {
		t.Fatalf("legacy record without a revision: %v", err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO advisory_revisions(advisory_id,revision,content_hash,data)
		VALUES($1,1,'mismatch',jsonb_build_object('ID',$2::text))`, id, id+"-OTHER"); err != nil {
		t.Fatal(err)
	}
	if item, err := reader.GetVulnerabilityAdvisory(ctx, id); err == nil || item.Canonical.Advisory.ID != "" || item.Revision != 0 {
		t.Fatalf("mismatched revision owner returned %+v, %v", item, err)
	}
}
