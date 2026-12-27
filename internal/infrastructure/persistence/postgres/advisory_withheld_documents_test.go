package postgres

import (
	"context"
	"slices"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/domain/advisory"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

func TestWithheldDocumentConflictReplacedAndCleared(t *testing.T) {
	pool, suffix := withheldTestPool(t)
	ctx := context.Background()
	repo := NewAdvisoryRepository(pool)
	pkg, cve := "kernel-"+suffix, documentCVE(suffix)
	t.Cleanup(func() { _, _ = pool.Exec(context.Background(), `DELETE FROM advisories WHERE id=$1`, cve) })
	writer, err := NewMaterializingAdvisoryWriter(ctx, pool, "conflicts-"+suffix, "feed", "csaf", nil)
	if err != nil {
		t.Fatal(err)
	}
	const release = "Red Hat:9.9"
	withhold := func(doc, reason, other string) {
		t.Helper()
		err := writer.materializer.RecordWithheldAdvisory(ctx, ports.WithheldAdvisory{
			SourceID: writer.sourceID, RecordID: cve, Reason: reason, Identities: []string{cve, other},
			Advisory: documentAdvisory(doc, cve, release, pkg),
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	check := func(reason string, identities ...string) {
		t.Helper()
		got, err := repo.WithheldAdvisories(ctx, []ports.AdvisoryPackageKey{{Ecosystem: release, Package: pkg}})
		if err != nil || len(got) != 1 {
			t.Fatalf("withheld=%v err=%v", got, err)
		}
		if !slices.Equal(got[0].Identities, identities) || got[0].Reason != reason {
			t.Errorf("got %s %v, want %s %v", got[0].Reason, got[0].Identities, reason, identities)
		}
	}
	alias, multiple := string(advisory.ConflictAliasOwned), string(advisory.ConflictMultipleCVEs)
	withhold("RHSA-1", multiple, "CVE-2098-0001")
	withhold("RHSA-2", multiple, "CVE-2098-0002")
	withhold("RHSA-1", alias, "GHSA-2222-2222-2222")
	check(alias+", "+multiple, "CVE-2098-0002", cve, "GHSA-2222-2222-2222")
	if err := writer.Upsert(ctx, documentAdvisory("RHSA-1", cve, release, pkg)); err != nil {
		t.Fatal(err)
	}
	check(multiple, "CVE-2098-0002", cve)
}
