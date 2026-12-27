package postgres

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/advisory"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/tools/ownadvisory"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

// Pause one CLI import after it has read membership, then let a second import
// publish a newer contribution before the first delivers its omission.
func TestBulkOmissionRechecksCurrentRelease(t *testing.T) {
	pool, suffix := withheldTestPool(t)
	ctx := context.Background()
	source := "overlap-" + suffix
	newWriter := func() *MaterializingAdvisoryWriter {
		w, err := NewMaterializingAdvisoryWriter(ctx, pool, source, source, "csaf", nil)
		if err != nil {
			t.Fatal(err)
		}
		return w
	}
	first, second := newWriter(), newWriter()
	const document = `"https://vendor.example" "DOC-1"`
	id, pkg := documentCVE(suffix), "kernel-"+suffix
	t.Cleanup(func() { _, _ = pool.Exec(ctx, `DELETE FROM advisories WHERE id=$1`, id) })
	contribution := documentAdvisory(document, id, "Red Hat:9.9", pkg)
	contribution.DocumentReleased = time.Date(2019, 1, 1, 0, 0, 0, 0, time.UTC)
	if err := first.Upsert(ctx, contribution); err != nil {
		t.Fatal(err)
	}
	previous, err := first.DocumentRecords(ctx)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	data := []byte(`{"document":{"publisher":{"namespace":"https://vendor.example"},"tracking":{"id":"DOC-1","current_release_date":"2019-01-02T00:00:00Z"}},"vulnerabilities":[]}`)
	if err := os.WriteFile(filepath.Join(dir, "revision.json"), data, 0600); err != nil {
		t.Fatal(err)
	}
	feed := ownadvisory.NewCSAFDirFeed(dir)
	feed.SetDocumentRecords(previous)
	called := false
	feed.OnInertWithRelease(func(ctx context.Context, record, doc string, omittedAt time.Time) (bool, error) {
		called = true
		contribution.DocumentReleased = contribution.DocumentReleased.Add(48 * time.Hour)
		if err := second.Upsert(ctx, contribution); err != nil {
			t.Fatal(err)
		}
		return first.RetractDocumentAt(ctx, record, doc, omittedAt)
	})
	if _, err := feed.Each(ctx, func(advisory.Advisory) error { t.Fatal("unexpected listing"); return nil }); err != nil {
		t.Fatal(err)
	}
	got, err := NewAdvisoryRepository(pool).ByPackage(ctx, "Red Hat:9.9", pkg)
	if err != nil || !called || len(got) != 1 || feed.Delivery().Omitted != 0 {
		t.Fatalf("newest contribution: matches=%d called=%v omitted=%d err=%v", len(got), called, feed.Delivery().Omitted, err)
	}
}

// A concurrent withholding is checked after the canonical was tentatively
// updated. The old accepted package must survive the rollback too.
func TestBulkOmissionRechecksWithheldRelease(t *testing.T) {
	pool, suffix := withheldTestPool(t)
	ctx := context.Background()
	w, err := NewMaterializingAdvisoryWriter(ctx, pool, "overlap-"+suffix, "feed", "csaf", nil)
	if err != nil {
		t.Fatal(err)
	}
	id, pkg := documentCVE(suffix), "kernel-"+suffix
	t.Cleanup(func() { _, _ = pool.Exec(ctx, `DELETE FROM advisories WHERE id=$1`, id) })
	a := documentAdvisory("D", id, "Red Hat:9.9", pkg)
	first := time.Date(2019, 1, 1, 0, 0, 0, 0, time.UTC)
	a.DocumentReleased = first
	if err := w.Upsert(ctx, a); err != nil {
		t.Fatal(err)
	}
	a.DocumentReleased = first.Add(2 * time.Nanosecond)
	if err := w.materializer.RecordWithheldAdvisory(ctx, ports.WithheldAdvisory{SourceID: w.sourceID, RecordID: id, Reason: string(advisory.ConflictAliasOwned), Identities: []string{id, "GHSA-2222-2222-2222"}, Advisory: a}); err != nil {
		t.Fatal(err)
	}
	if applied, err := w.RetractDocumentAt(ctx, id, "D", first.Add(time.Nanosecond)); err != nil || applied {
		t.Fatalf("stale omission applied=%v err=%v", applied, err)
	}
	if got, err := NewAdvisoryRepository(pool).ByPackage(ctx, "Red Hat:9.9", pkg); err != nil || len(got) != 1 {
		t.Fatalf("accepted package lost: %+v %v", got, err)
	}
	if got, err := w.DocumentRecords(ctx); err != nil || len(got["D"]) != 1 || !got["D"][0].Released.Equal(a.DocumentReleased) {
		t.Fatalf("withheld contribution lost: %+v %v", got, err)
	}
	if applied, err := w.RetractDocumentAt(ctx, id, "D", first.Add(3*time.Nanosecond)); err != nil || !applied {
		t.Fatalf("newest omission applied=%v err=%v", applied, err)
	}
	if got, err := w.DocumentRecords(ctx); err != nil || len(got["D"]) != 0 {
		t.Fatalf("contribution not retracted: %+v %v", got, err)
	}
}

func TestBulkOmissionCountsOnlyLiveContributions(t *testing.T) {
	pool, suffix := withheldTestPool(t)
	ctx := context.Background()
	w, err := NewMaterializingAdvisoryWriter(ctx, pool, "overlap-"+suffix, "feed", "csaf", nil)
	if err != nil {
		t.Fatal(err)
	}
	id := documentCVE(suffix)
	t.Cleanup(func() { _, _ = pool.Exec(ctx, `DELETE FROM advisories WHERE id=$1`, id) })
	first := time.Date(2019, 1, 1, 0, 0, 0, 0, time.UTC)
	at := first.Add(2 * time.Hour)
	for _, doc := range []string{"inert", "duplicate", "withheld"} {
		t.Run(doc, func(t *testing.T) {
			a := documentAdvisory(doc, id, "Red Hat:9.9", "kernel-"+suffix)
			a.DocumentReleased = first
			if err := w.Upsert(ctx, a); err != nil {
				t.Fatal(err)
			}
			if doc == "duplicate" {
				if applied, err := w.RetractDocumentAt(ctx, id, doc, at); err != nil || !applied {
					t.Fatalf("first omission: applied=%v err=%v", applied, err)
				}
			} else if err := w.RetractDocument(ctx, id, doc); err != nil {
				t.Fatal(err)
			}
			if doc == "withheld" {
				if err := w.materializer.RecordWithheldAdvisory(ctx, ports.WithheldAdvisory{SourceID: w.sourceID, RecordID: id, Reason: string(advisory.ConflictAliasOwned), Identities: []string{id, "GHSA-2222-2222-2222"}, Advisory: a}); err != nil {
					t.Fatal(err)
				}
			}
			if applied, err := w.RetractDocumentAt(ctx, id, doc, at); err != nil || applied != (doc == "withheld") {
				t.Fatalf("omission applied=%v err=%v", applied, err)
			}
			if records, err := w.DocumentRecords(ctx); err != nil || len(records[doc]) != 0 {
				t.Fatalf("remaining records=%+v err=%v", records, err)
			}
		})
	}
}
