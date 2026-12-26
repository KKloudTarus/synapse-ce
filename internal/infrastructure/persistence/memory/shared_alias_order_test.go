package memory

import (
	"context"
	"errors"
	"reflect"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/domain/advisory"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

func sharedAliasRecord(id, recordID string, cves ...string) advisory.ObservationRecord {
	return advisory.ObservationRecord{Observation: advisory.Observation{
		SourceType: "osv", SourceID: "source-1", RecordID: recordID, Status: advisory.StatusActive,
		Advisory: advisory.Advisory{ID: id, Aliases: append([]string{"shared"}, cves...),
			Affected: []advisory.AffectedPackage{{Ecosystem: "Go", Package: "example.com/pkg", Versions: []string{"1.0.0"}}}},
	}}
}

func TestSharedAliasImportsAgreeInMemory(t *testing.T) {
	ctx := context.Background()
	a := sharedAliasRecord("GHSA-A", "A", "CVE-2099-0002")
	b := sharedAliasRecord("GHSA-B", "B", "CVE-2099-0001")
	var baseline []any
	for _, order := range [][]advisory.ObservationRecord{{a, b}, {b, a}} {
		t.Run(order[0].Observation.RecordID+" first", func(t *testing.T) {
			m := NewAdvisoryMaterializer()
			for _, record := range order {
				_, err := m.Materialize(ctx, []advisory.ObservationRecord{record})
				if errors.Is(err, advisory.ErrAliasConflict) {
					err = m.RecordWithheldAdvisory(ctx, ports.WithheldAdvisory{
						SourceID: record.Observation.SourceID, RecordID: record.Observation.RecordID,
						Reason: string(advisory.ConflictReasonOf(err)), Identities: advisory.ConflictIdentities(err),
						Advisory: record.Observation.Advisory,
					})
				}
				if err != nil {
					t.Fatal(err)
				}
			}
			catalog, err := m.ByPackage(ctx, "Go", "example.com/pkg")
			if err != nil || len(catalog) != 1 || catalog[0].ID != "CVE-2099-0002" {
				t.Errorf("catalog = %+v, err=%v", catalog, err)
			}
			var current []string
			if err := m.CurrentSourceRecordIDs(ctx, "source-1", func(id string) error {
				current = append(current, id)
				return nil
			}); err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(current, []string{"A"}) {
				t.Errorf("current records = %v, want [A]", current)
			}
			withheld, err := m.WithheldAdvisories(ctx, []ports.AdvisoryPackageKey{{Ecosystem: "Go", Package: "example.com/pkg"}})
			if err != nil || len(withheld) != 1 || withheld[0].RecordID != "B" || withheld[0].Reason != string(advisory.ConflictMultipleCVEs) {
				t.Errorf("withheld = %+v, err=%v", withheld, err)
			}
			if order[0].Observation.RecordID == "B" {
				retired, err := m.GetCanonical(ctx, "CVE-2099-0001")
				if err != nil || retired.Status != advisory.StatusWithdrawn || retired.SupersededBy != "" || len(retired.Advisory.Affected) != 0 {
					t.Errorf("retired loser = %+v, err=%v", retired, err)
				}
				rev1, err := m.GetCanonicalAtRevision(ctx, "CVE-2099-0001", 1)
				if err != nil || rev1.Status != advisory.StatusActive || len(rev1.Advisory.Affected) != 1 {
					t.Errorf("retired loser rev 1 must stay readable as active: %+v, err=%v", rev1, err)
				}
			}
			// Replaying the same conflicting pair creates no new revisions and leaves the catalog/withheld state intact.
			revBefore, err := m.CurrentRevision(ctx, "CVE-2099-0002")
			if err != nil {
				t.Fatal(err)
			}
			for _, record := range order {
				res, err := m.Materialize(ctx, []advisory.ObservationRecord{record})
				if errors.Is(err, advisory.ErrAliasConflict) {
					err = m.RecordWithheldAdvisory(ctx, ports.WithheldAdvisory{
						SourceID: record.Observation.SourceID, RecordID: record.Observation.RecordID,
						Reason: string(advisory.ConflictReasonOf(err)), Identities: advisory.ConflictIdentities(err),
						Advisory: record.Observation.Advisory,
					})
				} else if res.CreatedRevision {
					t.Errorf("replay of %s created unexpected revision %d", record.Observation.RecordID, res.Revision)
				}
				if err != nil {
					t.Fatal(err)
				}
			}
			if revAfter, err := m.CurrentRevision(ctx, "CVE-2099-0002"); err != nil || revAfter != revBefore {
				t.Errorf("replay moved winner revision %d -> %d, err=%v", revBefore, revAfter, err)
			}

			got := []any{catalog, current, withheld}
			if baseline == nil {
				baseline = got
			} else if !reflect.DeepEqual(got, baseline) {
				t.Errorf("order changed catalog or withheld records: %+v vs %+v", baseline, got)
			}

			fixed := b
			fixed.Observation.Advisory.Aliases = []string{"CVE-2099-0001"}
			if _, err := m.Materialize(ctx, []advisory.ObservationRecord{fixed}); err != nil {
				t.Fatal(err)
			}
			if held, err := m.WithheldAdvisories(ctx, []ports.AdvisoryPackageKey{{Ecosystem: "Go", Package: "example.com/pkg"}}); err != nil || len(held) != 0 {
				t.Errorf("after correction: withheld = %+v, err=%v", held, err)
			}
			if catalog, err := m.ByPackage(ctx, "Go", "example.com/pkg"); err != nil || len(catalog) != 2 {
				t.Errorf("after correction: catalog = %+v, err=%v, want both advisories", catalog, err)
			}
		})
	}
}

// Across two sources, SourceID sorts before RecordID, and clearing by fixing the winner to drop the
// conflicting alias lets the previously withheld loser merge and clears its notice.
func TestSharedAliasCrossSourceAndWinnerFixInMemory(t *testing.T) {
	ctx := context.Background()
	earlierSource := sharedAliasRecord("GHSA-Z", "Z", "CVE-2099-0011")
	earlierSource.Observation.SourceID = "source-a"
	laterSource := sharedAliasRecord("GHSA-A", "A", "CVE-2099-0012")
	laterSource.Observation.SourceID = "source-b"

	for _, order := range [][]advisory.ObservationRecord{{earlierSource, laterSource}, {laterSource, earlierSource}} {
		t.Run(order[0].Observation.SourceID+" first", func(t *testing.T) {
			m := NewAdvisoryMaterializer()
			for _, rec := range order {
				_, err := m.Materialize(ctx, []advisory.ObservationRecord{rec})
				if errors.Is(err, advisory.ErrAliasConflict) {
					err = m.RecordWithheldAdvisory(ctx, ports.WithheldAdvisory{
						SourceID: rec.Observation.SourceID, RecordID: rec.Observation.RecordID,
						Reason: string(advisory.ConflictReasonOf(err)), Identities: advisory.ConflictIdentities(err),
						Advisory: rec.Observation.Advisory,
					})
				}
				if err != nil {
					t.Fatal(err)
				}
			}
			catalog, err := m.ByPackage(ctx, "Go", "example.com/pkg")
			if err != nil || len(catalog) != 1 || catalog[0].ID != "CVE-2099-0011" {
				t.Fatalf("catalog = %+v, err=%v, want CVE-2099-0011 from source-a", catalog, err)
			}
			held, err := m.WithheldAdvisories(ctx, []ports.AdvisoryPackageKey{{Ecosystem: "Go", Package: "example.com/pkg"}})
			if err != nil || len(held) != 1 || held[0].SourceID != "source-b" || held[0].RecordID != "A" {
				t.Fatalf("withheld = %+v, err=%v, want (source-b, A)", held, err)
			}
			// Fix the winner (source-a drops the conflicting alias), then re-import the loser unchanged.
			fixedWinner := earlierSource
			fixedWinner.Observation.Advisory.Aliases = []string{"CVE-2099-0011"}
			if _, err := m.Materialize(ctx, []advisory.ObservationRecord{fixedWinner}); err != nil {
				t.Fatal(err)
			}
			if _, err := m.Materialize(ctx, []advisory.ObservationRecord{laterSource}); err != nil {
				t.Fatalf("loser must merge once winner drops conflicting alias: %v", err)
			}
			if held, err := m.WithheldAdvisories(ctx, []ports.AdvisoryPackageKey{{Ecosystem: "Go", Package: "example.com/pkg"}}); err != nil || len(held) != 0 {
				t.Fatalf("after winner fix + loser re-import: withheld = %+v, err=%v", held, err)
			}
			if catalog, err := m.ByPackage(ctx, "Go", "example.com/pkg"); err != nil || len(catalog) != 2 {
				t.Fatalf("after winner fix + loser re-import: catalog = %+v, err=%v, want 2", catalog, err)
			}
		})
	}
}
