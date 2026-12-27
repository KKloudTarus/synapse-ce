package memory

import (
	"errors"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/advisory"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

func TestOmissionRechecksCurrentRelease(t *testing.T) {
	ctx := t.Context()
	for _, withheld := range []bool{false, true} {
		m := NewAdvisoryMaterializer()
		const id = "CVE-2099-0001"
		current := csafDocumentRecord("A", id, "Red Hat:9.9")
		at := time.Date(2019, 1, 2, 0, 0, 0, 0, time.UTC)
		current.Observation.Advisory.DocumentReleased = at
		if withheld {
			if err := m.RecordWithheldAdvisory(ctx, ports.WithheldAdvisory{SourceID: "source-1", RecordID: id, Reason: string(advisory.ConflictAliasOwned), Identities: []string{id, "GHSA-2222-2222-2222"}, Advisory: current.Observation.Advisory}); err != nil {
				t.Fatal(err)
			}
		} else if _, err := m.Materialize(ctx, []advisory.ObservationRecord{current}); err != nil {
			t.Fatal(err)
		}
		omission := current
		for _, released := range []time.Time{{}, at.Add(-time.Hour), at} {
			omission.Observation.Advisory = advisory.Advisory{ID: id, Document: "A", DocumentReleased: released, DocumentOmission: true}
			if _, err := m.Materialize(ctx, []advisory.ObservationRecord{omission}); !errors.Is(err, advisory.ErrStaleDocument) {
				t.Fatalf("withheld=%t release=%v: got %v", withheld, released, err)
			}
		}
		if records, err := m.AdvisoryDocumentRecords(ctx, "source-1"); err != nil || len(records["A"]) != 1 || !records["A"][0].Released.Equal(at) {
			t.Fatalf("lost current contribution: %v err=%v", records, err)
		}
		omission.Observation.Advisory.DocumentReleased = at.Add(time.Hour)
		if _, err := m.Materialize(ctx, []advisory.ObservationRecord{omission}); err != nil {
			t.Fatal(err)
		}
		if records, err := m.AdvisoryDocumentRecords(ctx, "source-1"); err != nil || len(records["A"]) != 0 {
			t.Fatalf("newer omission left %v err=%v", records, err)
		}
	}
}
