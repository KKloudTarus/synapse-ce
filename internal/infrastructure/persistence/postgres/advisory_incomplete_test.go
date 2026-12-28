package postgres

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/domain/advisory"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/tools/ownadvisory"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

// The feed can see an empty membership list before another writer stores
// the record. Legacy records also lack a document index entry.
func TestCSAFIncompleteReplacementChecksStoredRecord(t *testing.T) {
	const doc = `"n" "D"`
	for _, tc := range []struct {
		name, doc string
		held      bool
	}{
		{"current", doc, false}, {"legacy", "", false}, {"withheld", doc, true}, {"legacy withheld", "", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pool, suffix := withheldTestPool(t)
			ctx := t.Context()
			repo := NewAdvisoryRepository(pool)
			pkg, cve := "kernel-"+suffix, documentCVE(suffix)
			t.Cleanup(func() { _, _ = pool.Exec(context.Background(), `DELETE FROM advisories WHERE id=$1`, cve) })
			skipped := 0
			writer, err := NewMaterializingAdvisoryWriter(ctx, pool, "partial-"+suffix, "feed", "csaf", func(_ advisory.Advisory, cause error, _ *advisory.DisplacedObservation) {
				if errors.Is(cause, advisory.ErrUnstorableText) {
					skipped++
				}
			})
			if err != nil {
				t.Fatal(err)
			}
			next := documentAdvisory(doc, cve, "Red Hat:10.0", pkg)
			bad := documentAdvisory(doc, cve, "Red Hat:10.0", "\x00")
			data := fmt.Sprintf(`{"document":{"publisher":{"namespace":"n"},"tracking":{"id":"D"}},"vulnerabilities":[{"cve":%q},{"cve":%q}]}`, cve, cve)
			listed, _, _ := ownadvisory.NewCSAFRevisions(nil).Prepare([]byte(data), []advisory.Advisory{next, bad})
			if len(listed) != 2 {
				t.Fatalf("expected both deliveries, got %d", len(listed))
			}
			prev := documentAdvisory(tc.doc, cve, "Red Hat:9.9", pkg)
			if tc.held {
				prev.Aliases = []string{"CVE-2098-0002"}
			}
			if err := writer.Upsert(ctx, prev); err != nil {
				t.Fatal(err)
			}
			for index, item := range []advisory.Advisory{listed[0], next} {
				incomplete := index == 0
				if err := writer.Upsert(ctx, item); err != nil {
					t.Fatal(err)
				}
				if skipped != 1 {
					t.Errorf("skipped %d, want 1", skipped)
				}
				held, err := repo.WithheldAdvisories(ctx, []ports.AdvisoryPackageKey{{Ecosystem: "Red Hat:9.9", Package: pkg}})
				if err != nil || (len(held) == 1) != (tc.held && incomplete) {
					t.Errorf("withheld=%d incomplete=%v err=%v", len(held), incomplete, err)
				}
				for eco, want := range map[string]bool{"Red Hat:9.9": !tc.held && incomplete, "Red Hat:10.0": !incomplete} {
					got, err := repo.ByPackage(ctx, eco, pkg)
					if err != nil || (len(got) == 1) != want {
						t.Errorf("stored %s=%d incomplete=%v err=%v", eco, len(got), incomplete, err)
					}
				}
			}
		})
	}
}
