package memory

import (
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/domain/advisory"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

func csafDocumentRecord(document, cve, ecosystem string, aliases ...string) advisory.ObservationRecord {
	return advisory.ObservationRecord{Observation: advisory.Observation{
		SourceType: "csaf", SourceID: "source-1", RecordID: cve, Status: advisory.StatusActive,
		Advisory: advisory.Advisory{ID: cve, Document: document, Aliases: aliases, Affected: []advisory.AffectedPackage{{
			Ecosystem: ecosystem, Package: "kernel",
			Ranges: []advisory.Range{{Type: "ECOSYSTEM", Events: []advisory.Event{{Introduced: "0"}, {Fixed: "2"}}}},
		}}},
	}}
}

func TestDocumentsOfOneAdvisoryAddUpInMemory(t *testing.T) {
	ctx := context.Background()
	m := NewAdvisoryMaterializer()
	for _, record := range []advisory.ObservationRecord{
		csafDocumentRecord("RHSA-1", "CVE-2099-0001", "Red Hat:9.9"),
		csafDocumentRecord("RHSA-2", "CVE-2099-0001", "Red Hat:10.3"),
		csafDocumentRecord("RHSA-1", "CVE-2099-0001", "Red Hat:9.8"), // a revision
	} {
		if _, err := m.Materialize(ctx, []advisory.ObservationRecord{record}); err != nil {
			t.Fatal(err)
		}
	}
	for ecosystem, want := range map[string]int{"Red Hat:9.8": 1, "Red Hat:9.9": 0, "Red Hat:10.3": 1} {
		if got, err := m.ByPackage(ctx, ecosystem, "kernel"); err != nil || len(got) != want {
			t.Errorf("%s has %d advisories, want %d (err=%v)", ecosystem, len(got), want, err)
		}
	}
	// The record holds a document whose signature nobody checked, whatever the last one had.
	verified := csafDocumentRecord("RHSA-2", "CVE-2099-0001", "Red Hat:10.3")
	verified.Observation.SignatureVerified = true
	if _, err := m.Materialize(ctx, []advisory.ObservationRecord{verified}); err != nil {
		t.Fatal(err)
	}
	if current := m.observations[recordKey("source-1", "CVE-2099-0001", m.current["source-1\x00CVE-2099-0001"])]; current.Observation.SignatureVerified {
		t.Error("the joined record counts as verified")
	}
	// A snapshot is the whole source, so nothing of the earlier documents stays.
	snapshot := csafDocumentRecord("", "CVE-2099-0001", "Red Hat:8.8")
	if _, err := m.MaterializeSourceSnapshot(ctx, []advisory.ObservationRecord{snapshot}); err != nil {
		t.Fatal(err)
	}
	if got, err := m.ByPackage(ctx, "Red Hat:10.3", "kernel"); err != nil || len(got) != 0 {
		t.Errorf("the snapshot kept %+v (err=%v)", got, err)
	}
}

func TestAcceptedDocumentLeavesOthersWithheldInMemory(t *testing.T) {
	ctx := context.Background()
	m := NewAdvisoryMaterializer()
	withhold := func(record advisory.ObservationRecord) {
		t.Helper()
		_, err := m.Materialize(ctx, []advisory.ObservationRecord{record})
		if !errors.Is(err, advisory.ErrAliasConflict) {
			t.Fatalf("err = %v, want an alias conflict", err)
		}
		if err := m.RecordWithheldAdvisory(ctx, ports.WithheldAdvisory{SourceID: "source-1", RecordID: "CVE-2099-0001",
			Reason: string(advisory.ConflictReasonOf(err)), Identities: advisory.ConflictIdentities(err), Advisory: record.Observation.Advisory}); err != nil {
			t.Fatal(err)
		}
	}
	accept := func(record advisory.ObservationRecord) {
		t.Helper()
		if _, err := m.Materialize(ctx, []advisory.ObservationRecord{record}); err != nil {
			t.Fatal(err)
		}
	}
	check := func(step string, want map[string]int) {
		t.Helper()
		for ecosystem, count := range want {
			got, err := m.WithheldAdvisories(ctx, []ports.AdvisoryPackageKey{{Ecosystem: ecosystem, Package: "kernel"}})
			if err != nil || len(got) != count {
				t.Errorf("%s: %s has %d withheld, want %d (err=%v)", step, ecosystem, len(got), count, err)
			}
		}
	}
	withhold(csafDocumentRecord("RHSA-1", "CVE-2099-0001", "Red Hat:9.9", "CVE-2099-0002"))
	withhold(csafDocumentRecord("RHSA-2", "CVE-2099-0001", "Red Hat:10.3", "CVE-2099-0003"))
	if got, err := m.WithheldAdvisories(ctx, []ports.AdvisoryPackageKey{{Ecosystem: "Red Hat:9.9", Package: "kernel"}}); err != nil || len(got) != 1 ||
		!slices.Equal(got[0].Identities, []string{"CVE-2099-0001", "CVE-2099-0002", "CVE-2099-0003"}) {
		t.Errorf("withheld = %+v (err=%v), want the identities of both conflicts", got, err)
	}
	check("two withheld", map[string]int{"Red Hat:9.9": 1, "Red Hat:10.3": 1})
	accept(csafDocumentRecord("RHSA-3", "CVE-2099-0001", "Red Hat:9.4"))
	check("another document accepted", map[string]int{"Red Hat:9.9": 1, "Red Hat:10.3": 1})
	accept(csafDocumentRecord("RHSA-1", "CVE-2099-0001", "Red Hat:9.9"))
	check("one of them accepted", map[string]int{"Red Hat:9.9": 0, "Red Hat:10.3": 1})
	if got, err := m.WithheldAdvisories(ctx, []ports.AdvisoryPackageKey{{Ecosystem: "Red Hat:10.3", Package: "kernel"}}); err != nil || len(got) != 1 || !slices.Equal(got[0].Identities, []string{"CVE-2099-0001", "CVE-2099-0003"}) {
		t.Errorf("after accepting RHSA-1: %+v, err=%v", got, err)
	}
	accept(csafDocumentRecord("RHSA-2", "CVE-2099-0001", "Red Hat:10.3"))
	check("both accepted", map[string]int{"Red Hat:9.9": 0, "Red Hat:10.3": 0})
}

func TestDisplacementKeepsNewerWithheldRevisionInMemory(t *testing.T) {
	ctx := context.Background()
	m := NewAdvisoryMaterializer()
	for _, record := range []advisory.ObservationRecord{
		csafDocumentRecord("RHSA-1", "CVE-2099-0002", "Red Hat:9.2", "shared"),
		csafDocumentRecord("RHSA-2", "CVE-2099-0002", "Red Hat:9.4"),
		csafDocumentRecord("RHSA-1", "CVE-2099-0002", "Red Hat:9.6", "shared", "CVE-2099-0003"), // refused
		csafDocumentRecord("RHSA-3", "CVE-2099-0001", "Red Hat:9.8", "shared"),                  // displaces the record
	} {
		_, err := m.Materialize(ctx, []advisory.ObservationRecord{record})
		if errors.Is(err, advisory.ErrAliasConflict) {
			err = m.RecordWithheldAdvisory(ctx, ports.WithheldAdvisory{SourceID: "source-1", RecordID: "CVE-2099-0002",
				Reason: string(advisory.ConflictReasonOf(err)), Identities: advisory.ConflictIdentities(err), Advisory: record.Observation.Advisory})
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	for ecosystem, want := range map[string]int{"Red Hat:9.2": 0, "Red Hat:9.4": 1, "Red Hat:9.6": 1, "Red Hat:9.8": 0} {
		if got, err := m.WithheldAdvisories(ctx, []ports.AdvisoryPackageKey{{Ecosystem: ecosystem, Package: "kernel"}}); err != nil || len(got) != want {
			t.Errorf("%s has %d withheld, want %d (err=%v)", ecosystem, len(got), want, err)
		}
	}
}

// Before the upgrade, the accepted observation had no document identity.
// Displacing it later must leave the newer refused document intact.
func TestLegacyDisplacementKeepsNewerWithheldDocumentInMemory(t *testing.T) {
	ctx := context.Background()
	m := NewAdvisoryMaterializer()
	const loser = "CVE-2099-0002"
	accept := func(record advisory.ObservationRecord) {
		t.Helper()
		if _, err := m.Materialize(ctx, []advisory.ObservationRecord{record}); err != nil {
			t.Fatal(err)
		}
	}
	accept(csafDocumentRecord("", loser, "Red Hat:9.2", "shared"))
	refused := ports.WithheldAdvisory{
		SourceID: "source-1", RecordID: loser, Reason: string(advisory.ConflictAliasOwned), Identities: []string{loser, "SHARED"},
		Advisory: csafDocumentRecord("RHSA-1", loser, "Red Hat:9.6", "shared").Observation.Advisory,
	}
	if err := m.RecordWithheldAdvisory(ctx, refused); err != nil {
		t.Fatal(err)
	}
	accept(csafDocumentRecord("RHSA-3", "CVE-2099-0001", "Red Hat:9.8", "shared"))
	check := func(release string) {
		t.Helper()
		got, err := m.WithheldAdvisories(ctx, []ports.AdvisoryPackageKey{{Ecosystem: release, Package: "kernel"}})
		if err != nil || len(got) != 1 || got[0].Reason != refused.Reason || !slices.Equal(got[0].Identities, refused.Identities) || len(got[0].Advisory.Affected) != 1 {
			t.Fatalf("withheld for %s = %+v, err=%v", release, got, err)
		}
	}
	check("Red Hat:9.6")
	// A new refusal of a whole record still replaces the entry.
	refused.Advisory = csafDocumentRecord("", loser, "Red Hat:9.9", "shared").Observation.Advisory
	if err := m.RecordWithheldAdvisory(ctx, refused); err != nil {
		t.Fatal(err)
	}
	check("Red Hat:9.9")
}

// The same holds for a source without documents.
func TestDisplacementKeepsNewerWithheldRecordInMemory(t *testing.T) {
	ctx := context.Background()
	m := NewAdvisoryMaterializer()
	for _, record := range []advisory.ObservationRecord{
		csafDocumentRecord("", "CVE-2099-0002", "Red Hat:9.2", "shared"),
		csafDocumentRecord("", "CVE-2099-0002", "Red Hat:9.6", "shared", "CVE-2099-0003"), // refused
		csafDocumentRecord("", "CVE-2099-0001", "Red Hat:9.8", "shared"),                  // displaces the first
	} {
		_, err := m.Materialize(ctx, []advisory.ObservationRecord{record})
		if errors.Is(err, advisory.ErrAliasConflict) {
			err = m.RecordWithheldAdvisory(ctx, ports.WithheldAdvisory{SourceID: "source-1", RecordID: "CVE-2099-0002",
				Reason: string(advisory.ConflictReasonOf(err)), Identities: advisory.ConflictIdentities(err), Advisory: record.Observation.Advisory})
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	for ecosystem, want := range map[string]int{"Red Hat:9.2": 0, "Red Hat:9.6": 1, "Red Hat:9.8": 0} {
		if got, err := m.WithheldAdvisories(ctx, []ports.AdvisoryPackageKey{{Ecosystem: ecosystem, Package: "kernel"}}); err != nil || len(got) != want {
			t.Errorf("%s has %d withheld, want %d (err=%v)", ecosystem, len(got), want, err)
		}
	}
}

// The caller skips a record that cannot be stored, so it must recognize the reason.
func TestUnstorableWithheldRecordNamesTheReason(t *testing.T) {
	err := NewAdvisoryMaterializer().RecordWithheldAdvisory(context.Background(), ports.WithheldAdvisory{SourceID: "source-1", RecordID: "CVE-2099-0001",
		Advisory: csafDocumentRecord("", "CVE-2099-0001", "Red Hat:9.2\x00", "shared").Observation.Advisory})
	if !errors.Is(err, advisory.ErrUnstorableText) || !errors.Is(err, shared.ErrValidation) {
		t.Errorf("err = %v", err)
	}
}

func TestSnapshotRejectsNULInContributingTitle(t *testing.T) {
	m := NewAdvisoryMaterializer()
	good := csafDocumentRecord("", "CVE-2099-0001", "Red Hat:9.2")
	bad := csafDocumentRecord("", "CVE-2099-0002", "Red Hat:9.2")
	first, second := bad.Observation.Advisory, bad.Observation.Advisory
	first.Document, second.Document = "D1", "D2"
	first.Summary, second.Summary = "ordinary title", "bad\x00title"
	bad.Observation.Advisory = advisory.JoinAll([]advisory.Advisory{first, second})
	if _, err := m.MaterializeSourceSnapshot(t.Context(), []advisory.ObservationRecord{good, bad}); !errors.Is(err, advisory.ErrUnstorableText) {
		t.Fatalf("snapshot: %v", err)
	}
	if _, err := m.GetCanonical(t.Context(), good.Observation.RecordID); !errors.Is(err, shared.ErrNotFound) {
		t.Fatalf("partial snapshot: %v", err)
	}
}
