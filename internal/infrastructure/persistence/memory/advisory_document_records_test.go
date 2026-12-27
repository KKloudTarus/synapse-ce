package memory

import (
	"context"
	"reflect"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/domain/advisory"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

func TestAdvisoryDocumentRecords(t *testing.T) {
	ctx := context.Background()
	m := NewAdvisoryMaterializer()
	const first, second = "CVE-2099-0001", "CVE-2099-0002"
	save := func(record advisory.ObservationRecord) {
		t.Helper()
		if _, err := m.Materialize(ctx, []advisory.ObservationRecord{record}); err != nil {
			t.Fatal(err)
		}
	}
	save(csafDocumentRecord("A", second, "Red Hat:9.9"))
	save(csafDocumentRecord("A", first, "Red Hat:9.9"))
	meta := csafDocumentRecord("B", first, "Red Hat:9.9")
	meta.Observation.Advisory.Affected = nil
	meta.Observation.Advisory.Summary = "metadata only"
	save(meta)
	for _, doc := range []string{"A", "C"} {
		if err := m.RecordWithheldAdvisory(ctx, ports.WithheldAdvisory{SourceID: "source-1", RecordID: first, Reason: string(advisory.ConflictAliasOwned), Identities: []string{first, "GHSA-2222-2222-2222"}, Advisory: csafDocumentRecord(doc, first, "Red Hat:9.9").Observation.Advisory}); err != nil {
			t.Fatal(err)
		}
	}
	check := func(source string, want map[string][]string) {
		t.Helper()
		got, err := m.AdvisoryDocumentRecords(ctx, source)
		if err != nil || !reflect.DeepEqual(got, want) {
			t.Fatalf("membership %v, want %v, err=%v", got, want, err)
		}
	}
	check("source-2", map[string][]string{})
	check("source-1", map[string][]string{"A": {first, second}, "B": {first}, "C": {first}})
	for _, id := range []string{first, second} {
		empty := csafDocumentRecord("A", id, "Red Hat:9.9")
		empty.Observation.Advisory.Affected = nil
		save(empty)
	}
	check("source-1", map[string][]string{"B": {first}, "C": {first}})
	save(csafDocumentRecord("", first, "Red Hat:9.9"))
	check("source-1", map[string][]string{})
}
