package postgres

import (
	"context"
	"reflect"
	"strings"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/domain/advisory"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

func TestAdvisoryDocumentRecords(t *testing.T) {
	pool, suffix := withheldTestPool(t)
	ctx := context.Background()
	second := documentCVE(suffix)
	first := strings.Replace(second, "2099-", "2098-", 1)
	t.Cleanup(func() {
		_, _ = pool.Exec(context.Background(), `DELETE FROM advisories WHERE id=ANY($1)`, []string{first, second})
	})
	writer, err := NewMaterializingAdvisoryWriter(ctx, pool, "membership-"+suffix, "feed", "csaf", nil)
	if err != nil {
		t.Fatal(err)
	}
	pkg := "kernel-" + suffix
	for _, a := range []advisory.Advisory{
		documentAdvisory("A", second, "Red Hat:9.9", pkg),
		documentAdvisory("A", first, "Red Hat:9.9", pkg),
		{ID: first, Document: "B", Summary: "metadata only"},
	} {
		if err := writer.Upsert(ctx, a); err != nil {
			t.Fatal(err)
		}
	}
	for _, doc := range []string{"A", "C"} {
		if err := writer.materializer.RecordWithheldAdvisory(ctx, ports.WithheldAdvisory{SourceID: writer.sourceID, RecordID: first, Reason: string(advisory.ConflictAliasOwned), Identities: []string{first, "GHSA-2222-2222-2222"}, Advisory: documentAdvisory(doc, first, "Red Hat:9.9", pkg)}); err != nil {
			t.Fatal(err)
		}
	}
	if got, err := writer.materializer.AdvisoryDocumentRecords(ctx, "other-"+suffix); err != nil || len(got) != 0 {
		t.Fatalf("other source %v, err=%v", got, err)
	}
	check := func(want map[string][]string) {
		t.Helper()
		got, err := writer.DocumentRecords(ctx)
		if err != nil || !reflect.DeepEqual(got, want) {
			t.Fatalf("membership %v, want %v, err=%v", got, want, err)
		}
	}
	check(map[string][]string{"A": {first, second}, "B": {first}, "C": {first}})
	for _, id := range []string{first, second} {
		if err := writer.RetractDocument(ctx, id, "A"); err != nil {
			t.Fatal(err)
		}
	}
	check(map[string][]string{"B": {first}, "C": {first}})
	if err := writer.Upsert(ctx, documentAdvisory("", first, "Red Hat:9.9", pkg)); err != nil {
		t.Fatal(err)
	}
	check(map[string][]string{})
}
