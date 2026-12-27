package postgres

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"strings"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/domain/advisory"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

// Skip one invalid record at a time without replacing current packages or aborting the import.
func TestImportGoesOnAfterAnUnstorableValue(t *testing.T) {
	pool, suffix := withheldTestPool(t)
	ctx := context.Background()
	cve, pkg := documentCVE(suffix), "kernel-"+suffix
	t.Cleanup(func() { _, _ = pool.Exec(context.Background(), `DELETE FROM advisories WHERE id=$1`, cve) })
	var skipped []error
	writer, err := NewMaterializingAdvisoryWriter(ctx, pool, "nul-"+suffix, "feed", "csaf",
		func(_ advisory.Advisory, cause error, _ *advisory.DisplacedObservation) {
			skipped = append(skipped, cause)
		})
	if err != nil {
		t.Fatal(err)
	}
	inSummary := documentAdvisory("RHSA-1", cve, "Red Hat:9.2", pkg)
	inSummary.Summary = "a\xffb"
	badTitle := documentAdvisory("RHSA-1", cve, "Red Hat:9.4", pkg)
	badTitle.Summary = "bad\x00title"
	random := make([]byte, 10_000) // it does not compress
	if _, err := rand.Read(random); err != nil {
		t.Fatal(err)
	}
	long := hex.EncodeToString(random)
	withheld := documentAdvisory("RHSA-1", cve, "Red Hat:9.4", pkg+"\xff", "CVE-2098-0002") // also in conflict
	for _, a := range []advisory.Advisory{
		inSummary, badTitle,
		documentAdvisory("RHSA-1", cve, "Red Hat:9.4", pkg, long),
		documentAdvisory("RHSA-1", cve+"\x00", "Red Hat:9.4", pkg),
		withheld,
		documentAdvisory("RHSA-1", cve, "Red Hat:9.4", long),
		documentAdvisory("RHSA-1", cve, long, pkg),
		documentAdvisory("RHSA-2", cve, "Red Hat:9.6", pkg),
	} {
		if err := writer.Upsert(ctx, a); err != nil {
			t.Fatal(err)
		}
	}
	if err := writer.RetractDocument(ctx, cve+"\x00", "RHSA-1"); err != nil { // a CVE without a usable package
		t.Fatal(err)
	}
	if len(skipped) != 6 {
		t.Errorf("skipped = %v", skipped)
	}
	for _, cause := range skipped {
		if !errors.Is(cause, shared.ErrValidation) || !errors.Is(cause, advisory.ErrUnstorableText) {
			t.Errorf("skipped for %v", cause)
		}
	}
	// The longest record that is accepted fits into every index, also when it is withheld.
	name := func(n int) string { return long[:n] }
	longest := documentAdvisory("RHSA-9", "CVE-"+strings.ToUpper(name(508)), name(512), name(1024))
	t.Cleanup(func() { _, _ = pool.Exec(context.Background(), `DELETE FROM advisories WHERE id=$1`, longest.ID) })
	longest.CPEs = []advisory.CPEMatch{{Criteria: "cpe:2.3:a:" + name(1000) + ":" + name(1000) + ":1:*:*:*:*:*:*:*", Vulnerable: true}}
	if err := writer.Upsert(ctx, longest); err != nil {
		t.Fatal(err)
	}
	if err := writer.materializer.RecordWithheldAdvisory(ctx, ports.WithheldAdvisory{SourceID: writer.sourceID, RecordID: longest.ID, Reason: string(advisory.ConflictAliasOwned), Identities: []string{longest.ID}, Advisory: longest}); err != nil {
		t.Fatal(err)
	}
	for ecosystem, want := range map[string]int{"Red Hat:9.2": 1, "Red Hat:9.4": 0, "Red Hat:9.6": 1} {
		got, err := NewAdvisoryRepository(pool).ByPackage(ctx, ecosystem, pkg)
		if err != nil || len(got) != want {
			t.Errorf("%s: %+v, err = %v", ecosystem, got, err)
		}
	}
}
