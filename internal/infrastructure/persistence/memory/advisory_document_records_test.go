package memory

import (
	"context"
	"reflect"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/advisory"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

func TestAdvisoryDocumentRecords(t *testing.T) {
	ctx := context.Background()
	m := NewAdvisoryMaterializer()
	const first, second = "CVE-2099-0001", "CVE-2099-0002"
	day, later := time.Date(2019, 1, 1, 0, 0, 0, 0, time.UTC), time.Date(2019, 1, 2, 0, 0, 0, 0, time.UTC)
	released := func(record advisory.ObservationRecord, at time.Time) advisory.ObservationRecord {
		record.Observation.Advisory.DocumentReleased = at
		return record
	}
	save := func(record advisory.ObservationRecord) {
		t.Helper()
		if _, err := m.Materialize(ctx, []advisory.ObservationRecord{record}); err != nil {
			t.Fatal(err)
		}
	}
	save(released(csafDocumentRecord("A", second, "Red Hat:9.9"), later))
	save(released(csafDocumentRecord("A", second, "Red Hat:9.9"), day)) // the older revision is read again
	save(released(csafDocumentRecord("A", first, "Red Hat:9.9"), day))
	meta := csafDocumentRecord("B", first, "Red Hat:9.9")
	meta.Observation.Advisory.Affected = nil
	meta.Observation.Advisory.Summary = "metadata only"
	save(meta)
	for doc, at := range map[string]time.Time{"A": {}, "C": day} {
		if err := m.RecordWithheldAdvisory(ctx, ports.WithheldAdvisory{SourceID: "source-1", RecordID: first, Reason: string(advisory.ConflictAliasOwned), Identities: []string{first, "GHSA-2222-2222-2222"}, Advisory: released(csafDocumentRecord(doc, first, "Red Hat:9.9"), at).Observation.Advisory}); err != nil {
			t.Fatal(err)
		}
	}
	check := func(source string, want advisory.DocumentRecords) {
		t.Helper()
		got, err := m.AdvisoryDocumentRecords(ctx, source)
		if err != nil || !reflect.DeepEqual(got, want) {
			t.Fatalf("membership %v, want %v, err=%v", got, want, err)
		}
	}
	check("source-2", advisory.DocumentRecords{})
	check("source-1", advisory.DocumentRecords{"A": {{ID: first}, {ID: second, Released: later}}, "B": {{ID: first}}, "C": {{ID: first, Released: day}}})
	for _, id := range []string{first, second} {
		empty := csafDocumentRecord("A", id, "Red Hat:9.9")
		empty.Observation.Advisory.Affected = nil
		save(empty)
	}
	check("source-1", advisory.DocumentRecords{"B": {{ID: first}}, "C": {{ID: first, Released: day}}})
	// The refusal of an empty contribution can still be removed.
	if err := m.RecordWithheldAdvisory(ctx, ports.WithheldAdvisory{SourceID: "source-3", RecordID: first, Reason: string(advisory.ConflictAliasOwned), Identities: []string{first, "GHSA-2222-2222-2222"}, Advisory: advisory.Advisory{ID: first, Document: "D"}}); err != nil {
		t.Fatal(err)
	}
	check("source-3", advisory.DocumentRecords{"D": {{ID: first}}})
	save(csafDocumentRecord("", first, "Red Hat:9.9"))
	check("source-1", advisory.DocumentRecords{})
}
