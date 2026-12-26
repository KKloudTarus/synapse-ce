package postgres

import (
	"context"
	"errors"
	"reflect"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/domain/advisory"
	"github.com/KKloudTarus/synapse-ce/internal/domain/sbom"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/tools/ownadvisory"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

func TestBulkSharedAliasImportOrder(t *testing.T) {
	var baselineCatalog []advisory.Advisory
	var baselineFindings []string
	var baselineNotices []ports.WithheldAdvisoryNotice
	for _, first := range []string{"A", "B"} {
		t.Run(first+" first", func(t *testing.T) {
			pool, suffix := withheldTestPool(t)
			ctx := context.Background()
			const cveA, cveB = "CVE-2099-35101", "CVE-2099-35102"
			t.Cleanup(func() {
				if _, err := pool.Exec(ctx, "DELETE FROM advisories WHERE id IN ($1,$2)", cveA, cveB); err != nil {
					t.Error(err)
				}
			})
			pkg := "path-to-regexp-" + suffix
			otherPkg := "minimist-" + suffix
			alias := "shared-" + suffix
			// Lowercase hex suffix exercises case preservation in onSkip across both import orders.
			a := npmAdvisory("GHSA-a-"+suffix, []string{alias, cveA}, pkg, "0.1.9")
			b := npmAdvisory("GHSA-b-"+suffix, []string{cveB, alias}, pkg, "0.1.10")
			var skipped []string
			writer, err := NewMaterializingAdvisoryWriter(ctx, pool, "order-"+suffix, "feed", "osv", func(record advisory.Advisory, _ error, _ *advisory.DisplacedObservation) {
				skipped = append(skipped, record.ID)
			})
			if err != nil {
				t.Fatal(err)
			}
			order := []advisory.Advisory{a, b}
			if first == "B" {
				order[0], order[1] = b, a
			}
			for _, record := range order {
				if err := writer.Upsert(ctx, record); err != nil {
					t.Fatal(err)
				}
			}
			if len(skipped) != 1 || skipped[0] != b.ID {
				t.Fatalf("skipped = %v, want exact %s", skipped, b.ID)
			}
			repo := NewAdvisoryRepository(pool)
			catalog, err := repo.ByPackage(ctx, "npm", pkg)
			if err != nil || len(catalog) != 1 || catalog[0].ID != cveA {
				t.Fatalf("catalog = %+v, err=%v, want only %s", catalog, err, cveA)
			}
			mat := NewAdvisoryMaterializer(pool)
			var currentIDs []string
			if err := mat.CurrentSourceRecordIDs(ctx, "order-"+suffix, func(id string) error {
				currentIDs = append(currentIDs, id)
				return nil
			}); err != nil || len(currentIDs) != 1 || currentIDs[0] != a.ID {
				t.Fatalf("current records = %v, err=%v, want only %s", currentIDs, err, a.ID)
			}
			if first == "B" {
				retired, err := mat.GetCanonical(ctx, cveB)
				if err != nil || retired.Status != advisory.StatusWithdrawn || retired.SupersededBy != "" || len(retired.Advisory.Affected) != 0 {
					t.Fatalf("retired loser = %+v, err=%v; want withdrawn with no successor or packages", retired, err)
				}
				rev1, err := mat.GetCanonicalAtRevision(ctx, cveB, 1)
				if err != nil || rev1.Status != advisory.StatusActive {
					t.Fatalf("retired loser rev 1 = %+v, err=%v; want active history preserved", rev1, err)
				}
			}
			// Idempotent rerun in the same order must not move the winner's revision.
			revBefore, err := mat.CurrentRevision(ctx, cveA)
			if err != nil {
				t.Fatal(err)
			}
			for _, record := range order {
				if err := writer.Upsert(ctx, record); err != nil {
					t.Fatal(err)
				}
			}
			if revAfter, err := mat.CurrentRevision(ctx, cveA); err != nil || revAfter != revBefore {
				t.Fatalf("rerun changed winner revision %d -> %d, err=%v", revBefore, revAfter, err)
			}

			source := ownadvisory.New(repo)
			doc := &sbom.SBOM{Components: []sbom.Component{
				{Name: pkg, Version: "0.1.7", PURL: "pkg:npm/" + pkg + "@0.1.7"},
				{Name: pkg, Version: "0.1.12", PURL: "pkg:npm/" + pkg + "@0.1.12"},
				{Name: otherPkg, Version: "1.2.6", PURL: "pkg:npm/" + otherPkg + "@1.2.6"},
			}}
			found, err := source.Scan(ctx, doc)
			if err != nil || len(found) != 1 || found[0].AdvisoryID != cveA {
				t.Fatalf("findings = %+v, err=%v", found, err)
			}
			notices, err := source.WithheldAdvisoryNotices(ctx, doc)
			if err != nil || len(notices) != 2 {
				t.Fatalf("notices = %+v, err=%v, want 2 (includes + excludes)", notices, err)
			}
			if notices[0].Version != "0.1.12" || notices[0].Relationship != ports.WithheldExcludes || notices[0].RecordID != b.ID ||
				notices[1].Version != "0.1.7" || notices[1].Relationship != ports.WithheldAffects || notices[1].RecordID != b.ID {
				t.Fatalf("notices = %+v", notices)
			}

			// Compare order-invariant shape (ignoring per-run random suffix).
			foundIDs := []string{found[0].AdvisoryID}
			normNotices := make([]ports.WithheldAdvisoryNotice, len(notices))
			for i, n := range notices {
				normNotices[i] = ports.WithheldAdvisoryNotice{
					Reason: n.Reason, Ecosystem: n.Ecosystem, Version: n.Version, Relationship: n.Relationship,
				}
			}
			if baselineCatalog == nil {
				baselineCatalog = []advisory.Advisory{{ID: catalog[0].ID}}
				baselineFindings = foundIDs
				baselineNotices = normNotices
			} else if catalog[0].ID != baselineCatalog[0].ID || !reflect.DeepEqual(foundIDs, baselineFindings) || !reflect.DeepEqual(normNotices, baselineNotices) {
				t.Fatalf("order changed result: catalog=%s vs %s, findings=%v vs %v, notices=%+v vs %+v",
					catalog[0].ID, baselineCatalog[0].ID, foundIDs, baselineFindings, normNotices, baselineNotices)
			}

			b.Aliases = []string{cveB}
			if err := writer.Upsert(ctx, b); err != nil {
				t.Fatal(err)
			}
			if notices, err := source.WithheldAdvisoryNotices(ctx, doc); err != nil || len(notices) != 0 {
				t.Fatalf("after correction: notices = %+v, err=%v", notices, err)
			}
			if found, err := source.Scan(ctx, doc); err != nil || len(found) != 2 {
				t.Fatalf("after correction: findings = %+v, err=%v", found, err)
			}
		})
	}
}

// Across two bulk sources, SourceID sorts before RecordID; fixing the winner to drop the shared alias
// lets the withheld loser merge on re-import and clears its notice.
func TestBulkSharedAliasCrossSourceAndWinnerFix(t *testing.T) {
	for _, reverse := range []bool{false, true} {
		name := "source-a first"
		if reverse {
			name = "source-b first"
		}
		t.Run(name, func(t *testing.T) {
			pool, suffix := withheldTestPool(t)
			ctx := context.Background()
			const cveA, cveB = "CVE-2099-35201", "CVE-2099-35202"
			t.Cleanup(func() {
				if _, err := pool.Exec(ctx, "DELETE FROM advisories WHERE id IN ($1,$2)", cveA, cveB); err != nil {
					t.Error(err)
				}
			})
			pkg := "serialize-javascript-" + suffix
			alias := "shared-xsrc-" + suffix
			// source-a has record Z (sorts after A), source-b has record A: source-a still wins.
			winAdv := npmAdvisory("GHSA-z-"+suffix, []string{alias, cveA}, pkg, "6.0.3")
			loseAdv := npmAdvisory("GHSA-a-"+suffix, []string{alias, cveB}, pkg, "6.0.3")
			writerA, err := NewMaterializingAdvisoryWriter(ctx, pool, "src-a-"+suffix, "feed A", "osv", nil)
			if err != nil {
				t.Fatal(err)
			}
			writerB, err := NewMaterializingAdvisoryWriter(ctx, pool, "src-b-"+suffix, "feed B", "osv", nil)
			if err != nil {
				t.Fatal(err)
			}
			if !reverse {
				if err := writerA.Upsert(ctx, winAdv); err != nil {
					t.Fatal(err)
				}
				if err := writerB.Upsert(ctx, loseAdv); err != nil {
					t.Fatal(err)
				}
			} else {
				if err := writerB.Upsert(ctx, loseAdv); err != nil {
					t.Fatal(err)
				}
				if err := writerA.Upsert(ctx, winAdv); err != nil {
					t.Fatal(err)
				}
			}
			repo := NewAdvisoryRepository(pool)
			source := ownadvisory.New(repo)
			doc := &sbom.SBOM{Components: []sbom.Component{
				{Name: pkg, Version: "6.0.2", PURL: "pkg:npm/" + pkg + "@6.0.2"},
			}}
			if found, err := source.Scan(ctx, doc); err != nil || len(found) != 1 || found[0].AdvisoryID != cveA {
				t.Fatalf("findings = %+v, err=%v, want only %s", found, err, cveA)
			}
			if notices, err := source.WithheldAdvisoryNotices(ctx, doc); err != nil || len(notices) != 1 ||
				notices[0].SourceID != "src-b-"+suffix || notices[0].RecordID != loseAdv.ID {
				t.Fatalf("notices = %+v, err=%v, want loser from src-b", notices, err)
			}
			// Fix winner (drop conflicting alias), then re-import loser unchanged.
			winAdv.Aliases = []string{cveA}
			if err := writerA.Upsert(ctx, winAdv); err != nil {
				t.Fatal(err)
			}
			if err := writerB.Upsert(ctx, loseAdv); err != nil {
				t.Fatal(err)
			}
			if notices, err := source.WithheldAdvisoryNotices(ctx, doc); err != nil || len(notices) != 0 {
				t.Fatalf("after winner fix + loser re-import: notices = %+v, err=%v", notices, err)
			}
			if found, err := source.Scan(ctx, doc); err != nil || len(found) != 2 {
				t.Fatalf("after winner fix + loser re-import: findings = %+v, err=%v", found, err)
			}
		})
	}
}

// Displacing a current observation whose canonical revision row is absent must fail closed with
// ErrNotFound rather than writing an empty-id canonical row.
func TestDisplaceMissingCanonicalFailsClosed(t *testing.T) {
	pool, suffix := withheldTestPool(t)
	ctx := context.Background()
	const cveA, cveB = "CVE-2099-35301", "CVE-2099-35302"
	t.Cleanup(func() {
		_, _ = pool.Exec(ctx, "DELETE FROM advisories WHERE id IN ($1,$2,'')", cveA, cveB)
	})
	sourceID := "missing-rev-" + suffix
	pkg := "missing-rev-pkg-" + suffix
	alias := "shared-missing-" + suffix
	writer, err := NewMaterializingAdvisoryWriter(ctx, pool, sourceID, "feed", "osv", nil)
	if err != nil {
		t.Fatal(err)
	}
	loser := npmAdvisory("GHSA-b-"+suffix, []string{cveB, alias}, pkg, "1.0.0")
	if err := writer.Upsert(ctx, loser); err != nil {
		t.Fatal(err)
	}
	// Simulate missing revision history for the loser canonical while its observation remains current.
	if _, err := pool.Exec(ctx, `DELETE FROM advisory_revisions WHERE advisory_id=$1`, cveB); err != nil {
		t.Fatal(err)
	}
	mat := NewAdvisoryMaterializer(pool)
	winner := advisory.ObservationRecord{Observation: advisory.Observation{
		SourceType: "osv", SourceID: sourceID, RecordID: "GHSA-a-" + suffix, Status: advisory.StatusActive,
		Advisory: npmAdvisory("GHSA-a-"+suffix, []string{cveA, alias}, pkg, "1.0.0"),
	}}
	if _, err := mat.Materialize(ctx, []advisory.ObservationRecord{winner}); !errors.Is(err, shared.ErrNotFound) {
		t.Fatalf("Materialize with missing displaced revision = %v, want ErrNotFound", err)
	}
	var emptyCount int
	if err := pool.QueryRow(ctx, `SELECT COUNT(*) FROM advisories WHERE id=''`).Scan(&emptyCount); err != nil || emptyCount != 0 {
		t.Fatalf("empty-id advisories = %d, err=%v; must be 0", emptyCount, err)
	}
}
