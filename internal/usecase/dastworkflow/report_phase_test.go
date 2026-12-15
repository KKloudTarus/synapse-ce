package dastworkflow

import (
	"encoding/json"
	"fmt"
	"reflect"
	"testing"

	evdom "github.com/KKloudTarus/synapse-ce/internal/domain/evidence"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

func sealedJSON(t *testing.T, value any) []byte {
	t.Helper()
	raw, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestReportPhasesReadsStoredRecords(t *testing.T) {
	// Payloads are marshalled from the types the workflow seals, so a change to the stored shape
	// fails here instead of silently reading as complete.
	activeComplete := sealedJSON(t, ActiveScanResult{Requests: 40, InsertionPoints: 6, Proofs: []ports.DASTActiveProof{{}, {}}, Findings: []ActiveFinding{}})
	activeBudget := sealedJSON(t, ActiveScanResult{Requests: 137, InsertionPoints: 9, Skipped: 4, Incomplete: true, Reason: "request_budget", Proofs: []ports.DASTActiveProof{}})
	passive := sealedJSON(t, []ports.DASTProof{{}, {}, {}})
	for _, tc := range []struct {
		name    string
		kind    string
		content []byte
		want    ports.ReportDASTPhase
	}{
		{"passive proof set", EvidenceKindScanProofs, passive, ports.ReportDASTPhase{Phase: "passive", State: "complete", Proofs: 3}},
		{"passive empty proof set", EvidenceKindScanProofs, []byte(`[]`), ports.ReportDASTPhase{Phase: "passive", State: "complete"}},
		{"passive null", EvidenceKindScanProofs, []byte(`null`), ports.ReportDASTPhase{Phase: "passive", State: "unreadable", Reason: "unknown"}},
		{"passive not json", EvidenceKindScanProofs, []byte(`{`), ports.ReportDASTPhase{Phase: "passive", State: "unreadable", Reason: "unknown"}},
		{"active complete", EvidenceKindActiveSet, activeComplete, ports.ReportDASTPhase{Phase: "active", State: "complete", HasRequestCounts: true, Requests: 40, InsertionPoints: 6, Proofs: 2}},
		{"active request budget", EvidenceKindActiveSet, activeBudget, ports.ReportDASTPhase{Phase: "active", State: "incomplete", Reason: "request_budget", HasRequestCounts: true, Requests: 137, InsertionPoints: 9, Skipped: 4}},
		{"active incomplete without reason", EvidenceKindActiveSet, []byte(`{"requests":3,"incomplete":true}`), ports.ReportDASTPhase{Phase: "active", State: "incomplete", Reason: "unknown", HasRequestCounts: true, Requests: 3}},
		{"active reason outside closed set", EvidenceKindActiveSet, []byte(`{"incomplete":true,"reason":"<b>dial 10.0.0.5 refused</b>"}`), ports.ReportDASTPhase{Phase: "active", State: "incomplete", Reason: "unrecognized", HasRequestCounts: true}},
		{"active missing incomplete flag", EvidenceKindActiveSet, []byte(`{"requests":5,"proofs":[]}`), ports.ReportDASTPhase{Phase: "active", State: "unreadable", Reason: "unknown"}},
		{"active complete with a reason", EvidenceKindActiveSet, []byte(`{"incomplete":false,"reason":"wall_clock"}`), ports.ReportDASTPhase{Phase: "active", State: "unreadable", Reason: "unknown"}},
		{"active negative count", EvidenceKindActiveSet, []byte(`{"incomplete":false,"requests":-1}`), ports.ReportDASTPhase{Phase: "active", State: "unreadable", Reason: "unknown"}},
		{"active array", EvidenceKindActiveSet, []byte(`[]`), ports.ReportDASTPhase{Phase: "active", State: "unreadable", Reason: "unknown"}},
		{"active null", EvidenceKindActiveSet, []byte(`null`), ports.ReportDASTPhase{Phase: "active", State: "unreadable", Reason: "unknown"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			phases, omitted := ReportPhases([]evdom.Evidence{{ID: "ev-1", Kind: tc.kind, Content: tc.content}})
			tc.want.EvidenceID = "ev-1"
			if omitted != 0 || len(phases) != 1 || !reflect.DeepEqual(phases[0], tc.want) {
				t.Fatalf("ReportPhases = %+v omitted=%d, want %+v", phases, omitted, tc.want)
			}
		})
	}
}

func TestReportPhasesIgnoresOtherRecords(t *testing.T) {
	items := []evdom.Evidence{
		{ID: "scan", Kind: "scan", Content: []byte(`{"incomplete":false}`)},
		{ID: "proof", Kind: evidenceKindScanProof, Content: []byte(`{}`)},
		{ID: "active-proof", Kind: evidenceKindActiveProof, Content: []byte(`{}`)},
		{ID: "consumed", Kind: "agent_approval_consumed", Content: []byte(`{}`)},
	}
	if phases, omitted := ReportPhases(items); len(phases) != 0 || omitted != 0 {
		t.Fatalf("unrelated records produced phases %+v omitted=%d", phases, omitted)
	}
	if phases, omitted := ReportPhases(nil); phases != nil || omitted != 0 {
		t.Fatalf("empty chain produced phases %+v omitted=%d", phases, omitted)
	}
}

func TestReportPhasesKeepsNewestRecordsInChainOrder(t *testing.T) {
	var items []evdom.Evidence
	for i := range MaxReportPhases + 3 {
		items = append(items, evdom.Evidence{ID: shared.ID(fmt.Sprintf("ev-%02d", i)), Kind: EvidenceKindScanProofs, Content: []byte(`[]`)})
	}
	phases, omitted := ReportPhases(items)
	if omitted != 3 || len(phases) != MaxReportPhases {
		t.Fatalf("rows=%d omitted=%d, want %d and 3", len(phases), omitted, MaxReportPhases)
	}
	if phases[0].EvidenceID != "ev-03" || phases[len(phases)-1].EvidenceID != fmt.Sprintf("ev-%02d", MaxReportPhases+2) {
		t.Fatalf("kept rows %s..%s, want the newest records in chain order", phases[0].EvidenceID, phases[len(phases)-1].EvidenceID)
	}
}
