package postgres

import (
	"context"
	"os"
	"reflect"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/KKloudTarus/synapse-ce/internal/domain/advisory"
	"github.com/KKloudTarus/synapse-ce/internal/domain/sbom"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/tools/ownadvisory"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

func withheldTestPool(t *testing.T) (*pgxpool.Pool, string) {
	t.Helper()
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
	suffix := randHex(t)
	t.Cleanup(func() {
		cleanupBulkAdvisory(t, pool, suffix)
		// The catalog stores advisory ids upper-cased, so the suffix the ids end in is upper case there.
		if _, err := pool.Exec(context.Background(), `DELETE FROM advisories WHERE id LIKE '%' || upper($1)`, suffix); err != nil {
			t.Logf("cleanup advisories: %v", err)
		}
	})
	return pool, suffix
}

func npmAdvisory(id string, aliases []string, pkg, fixed string) advisory.Advisory {
	return advisory.Advisory{ID: id, Aliases: aliases, Affected: []advisory.AffectedPackage{{
		Ecosystem: "npm", Package: pkg, FixedVersion: fixed,
		Ranges: []advisory.Range{{Type: "SEMVER", Events: []advisory.Event{{Introduced: "0"}, {Fixed: fixed}}}},
	}}}
}

// A record the bulk writer withholds is kept by its source identity with its reason and the identities the
// conflict named, and is found under the package it names but not under another one. Re-importing it with
// a single CVE identity materializes it, and the withheld entry is gone.
func TestMaterializingAdvisoryWriterKeepsWithheldRecordUntilResolved(t *testing.T) {
	pool, suffix := withheldTestPool(t)
	ctx := context.Background()
	sourceID := "withheld-" + suffix
	writer, err := NewMaterializingAdvisoryWriter(ctx, pool, sourceID, "feed", "osv", nil)
	if err != nil {
		t.Fatal(err)
	}
	pkg := "path-to-regexp-" + suffix
	id := "GHSA-WITH-" + suffix
	if err := writer.Upsert(ctx, npmAdvisory(id, []string{"CVE-2099-31002", "CVE-2099-31001"}, pkg, "0.1.10")); err != nil {
		t.Fatalf("a conflicting record must be skipped, not fatal: %v", err)
	}
	repo := NewAdvisoryRepository(pool)
	got, err := repo.WithheldAdvisories(ctx, []ports.AdvisoryPackageKey{{Ecosystem: "npm", Package: pkg}})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 {
		t.Fatalf("withheld records = %+v, want one", got)
	}
	record := got[0]
	if record.SourceID != sourceID || record.RecordID != id || record.Reason != string(advisory.ConflictMultipleCVEs) {
		t.Fatalf("withheld record = %+v", record)
	}
	if want := []string{"CVE-2099-31001", "CVE-2099-31002", strings.ToUpper(id)}; !reflect.DeepEqual(record.Identities, want) {
		t.Fatalf("identities = %v, want %v", record.Identities, want)
	}
	if affected, _ := record.Advisory.Match("npm", pkg, "0.1.7", ""); !affected {
		t.Fatalf("the kept record lost its ranges: %+v", record.Advisory)
	}
	other, err := repo.WithheldAdvisories(ctx, []ports.AdvisoryPackageKey{{Ecosystem: "npm", Package: "left-pad-" + suffix}})
	if err != nil || len(other) != 0 {
		t.Fatalf("a package the record does not name returned %+v, err=%v", other, err)
	}
	if none, err := repo.WithheldAdvisories(ctx, nil); err != nil || none != nil {
		t.Fatalf("no keys returned %+v, err=%v", none, err)
	}

	if err := writer.Upsert(ctx, npmAdvisory(id, []string{"CVE-2099-31001"}, pkg, "0.1.10")); err != nil {
		t.Fatal(err)
	}
	cleared, err := repo.WithheldAdvisories(ctx, []ports.AdvisoryPackageKey{{Ecosystem: "npm", Package: pkg}})
	if err != nil || len(cleared) != 0 {
		t.Fatalf("after the resolving import the record is still withheld: %+v, err=%v", cleared, err)
	}
	advs, err := repo.ByPackage(ctx, "npm", pkg)
	if err != nil || len(advs) != 1 {
		t.Fatalf("the resolved record is not in the catalog: %+v, err=%v", advs, err)
	}
}

// The withheld set does not depend on import order: two records that each join two CVEs, imported in
// either order, give the same result, sorted by source identity.
func TestWithheldAdvisoriesIgnoreImportOrder(t *testing.T) {
	pool, suffix := withheldTestPool(t)
	ctx := context.Background()
	pkg := "serialize-javascript-" + suffix
	first := npmAdvisory("GHSA-ORDA-"+suffix, []string{"CVE-2099-32001", "CVE-2099-32002"}, pkg, "6.0.3")
	second := npmAdvisory("GHSA-ORDB-"+suffix, []string{"CVE-2099-33001", "CVE-2099-33002"}, pkg, "6.0.3")
	repo := NewAdvisoryRepository(pool)
	var results [][]string
	for run, order := range [][]advisory.Advisory{{first, second}, {second, first}} {
		sourceID := "order-" + string(rune('a'+run)) + "-" + suffix
		writer, err := NewMaterializingAdvisoryWriter(ctx, pool, sourceID, "feed", "osv", nil)
		if err != nil {
			t.Fatal(err)
		}
		for _, a := range order {
			if err := writer.Upsert(ctx, a); err != nil {
				t.Fatal(err)
			}
		}
		got, err := repo.WithheldAdvisories(ctx, []ports.AdvisoryPackageKey{{Ecosystem: "npm", Package: pkg}})
		if err != nil {
			t.Fatal(err)
		}
		var ids []string
		for _, record := range got {
			if record.SourceID == sourceID {
				ids = append(ids, record.RecordID)
			}
		}
		results = append(results, ids)
	}
	want := []string{first.ID, second.ID}
	if !reflect.DeepEqual(results[0], want) || !reflect.DeepEqual(results[1], want) {
		t.Fatalf("withheld records by import order = %v, want %v for both", results, want)
	}
}

// A stored copy of a record does not clear the notice of a withheld update that widens its range. A second
// source that delivers the withheld record unchanged except for the conflicting alias does.
func TestWithheldNoticeClearsOnlyForTheSameRanges(t *testing.T) {
	pool, suffix := withheldTestPool(t)
	ctx := context.Background()
	pkg := "widened-" + suffix
	id, cve, shared := "GHSA-WIDE-"+suffix, "CVE-2099-34001", "SHARED-"+suffix
	owner := "GHSA-OWNR-" + suffix
	t.Cleanup(func() {
		if _, err := pool.Exec(context.Background(), `DELETE FROM advisories WHERE id IN ('CVE-2099-34001','CVE-2099-34002')`); err != nil {
			t.Logf("cleanup advisories: %v", err)
		}
	})
	write := func(source string, records ...advisory.Advisory) {
		t.Helper()
		writer, err := NewMaterializingAdvisoryWriter(ctx, pool, source, "feed", "osv", nil)
		if err != nil {
			t.Fatal(err)
		}
		for _, a := range records {
			if err := writer.Upsert(ctx, a); err != nil {
				t.Fatal(err)
			}
		}
	}
	notices := func() []ports.WithheldAdvisoryNotice {
		t.Helper()
		got, err := ownadvisory.New(NewAdvisoryRepository(pool)).WithheldAdvisoryNotices(ctx, &sbom.SBOM{Components: []sbom.Component{
			{Name: pkg, Version: "1.0.0", PURL: "pkg:npm/" + pkg + "@1.0.0"}}})
		if err != nil {
			t.Fatal(err)
		}
		return got
	}
	write("wide-a-"+suffix,
		npmAdvisory(owner, []string{"CVE-2099-34002", shared}, pkg, "0.1.0"),
		npmAdvisory(id, []string{cve}, pkg, "2.0.0"),
		npmAdvisory(id, []string{cve, shared}, pkg, "3.0.0"))
	if got := notices(); len(got) != 1 || got[0].RecordID != id || got[0].Relationship != ports.WithheldAffects {
		t.Fatalf("after the withheld update: notices = %+v, want one includes_version", got)
	}
	write("wide-b-"+suffix, npmAdvisory(id, []string{cve}, pkg, "3.0.0"))
	if got := notices(); len(got) != 0 {
		t.Fatalf("after another source delivered the same range: notices = %+v, want none", got)
	}
}
