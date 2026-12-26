package dastworkflow

import (
	"encoding/json"
	"fmt"
	"reflect"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/domain/dastcheck"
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
	activeProof := ports.DASTActiveProof{CheckID: "reflected-xss", Hash: "sha256-active"}
	activeComplete := sealedJSON(t, ActiveScanResult{Requests: 40, InsertionPoints: 6, Proofs: []ports.DASTActiveProof{activeProof, activeProof}, Findings: []ActiveFinding{}})
	activeBudget := sealedJSON(t, ActiveScanResult{Requests: 137, InsertionPoints: 9, Skipped: 4, Incomplete: true, Reason: "request_budget", Proofs: []ports.DASTActiveProof{}})
	passiveProof := ports.DASTProof{CheckID: "missing-hsts", Hash: "sha256-passive"}
	passive := sealedJSON(t, []ports.DASTProof{passiveProof, passiveProof, passiveProof})
	for _, tc := range []struct {
		name    string
		kind    string
		content []byte
		want    ports.ReportDASTPhase
	}{
		{"passive proof set", EvidenceKindScanProofs, passive, ports.ReportDASTPhase{Phase: "passive", State: "complete", HasProofs: true, Proofs: 3}},
		{"passive empty proof set", EvidenceKindScanProofs, []byte(`[]`), ports.ReportDASTPhase{Phase: "passive", State: "complete", HasProofs: true}},
		{"passive null", EvidenceKindScanProofs, []byte(`null`), ports.ReportDASTPhase{Phase: "passive", State: "unreadable", Reason: "unknown"}},
		{"passive not json", EvidenceKindScanProofs, []byte(`{`), ports.ReportDASTPhase{Phase: "passive", State: "unreadable", Reason: "unknown"}},
		{"passive null element", EvidenceKindScanProofs, []byte(`[null]`), ports.ReportDASTPhase{Phase: "passive", State: "unreadable", Reason: "unknown"}},
		{"passive number element", EvidenceKindScanProofs, []byte(`[42]`), ports.ReportDASTPhase{Phase: "passive", State: "unreadable", Reason: "unknown"}},
		{"passive empty object element", EvidenceKindScanProofs, []byte(`[{}]`), ports.ReportDASTPhase{Phase: "passive", State: "unreadable", Reason: "unknown"}},
		{"passive element without hash", EvidenceKindScanProofs, []byte(`[{"check_id":"missing-hsts"}]`), ports.ReportDASTPhase{Phase: "passive", State: "unreadable", Reason: "unknown"}},
		{"passive blank check id", EvidenceKindScanProofs, []byte(`[{"check_id":" ","hash":"sha256-passive"}]`), ports.ReportDASTPhase{Phase: "passive", State: "unreadable", Reason: "unknown"}},
		{"passive blank fields", EvidenceKindScanProofs, []byte(`[{"check_id":" ","hash":" "}]`), ports.ReportDASTPhase{Phase: "passive", State: "unreadable", Reason: "unknown"}},
		{"passive tab hash", EvidenceKindScanProofs, []byte(`[{"check_id":"missing-hsts","hash":"\t"}]`), ports.ReportDASTPhase{Phase: "passive", State: "unreadable", Reason: "unknown"}},
		{"passive proof beside a null element", EvidenceKindScanProofs, []byte(`[{"check_id":"missing-hsts","hash":"sha256-passive"},null]`), ports.ReportDASTPhase{Phase: "passive", State: "unreadable", Reason: "unknown"}},
		{"active complete", EvidenceKindActiveSet, activeComplete, ports.ReportDASTPhase{Phase: "active", State: "complete", HasRequestCounts: true, HasInsertionPoints: true, HasProofs: true, Requests: 40, InsertionPoints: 6, Proofs: 2, Activity: dastcheck.ClassifyActiveActivity(40, 6, nil)}},
		{"active request budget", EvidenceKindActiveSet, activeBudget, ports.ReportDASTPhase{Phase: "active", State: "incomplete", Reason: "request_budget", HasRequestCounts: true, HasInsertionPoints: true, HasProofs: true, Requests: 137, InsertionPoints: 9, Skipped: 4, Activity: dastcheck.ClassifyActiveActivity(137, 9, nil)}},
		{"active incomplete without reason", EvidenceKindActiveSet, []byte(`{"requests":3,"insertion_points":0,"skipped":0,"incomplete":true,"proofs":[]}`), ports.ReportDASTPhase{Phase: "active", State: "incomplete", Reason: "unknown", HasRequestCounts: true, HasInsertionPoints: true, HasProofs: true, Requests: 3, Activity: dastcheck.ClassifyActiveActivity(3, 0, nil)}},
		{"active reason outside closed set", EvidenceKindActiveSet, []byte(`{"requests":0,"insertion_points":0,"skipped":0,"incomplete":true,"reason":"<b>dial 10.0.0.5 refused</b>","proofs":[]}`), ports.ReportDASTPhase{Phase: "active", State: "incomplete", Reason: "unrecognized", HasRequestCounts: true, HasInsertionPoints: true, HasProofs: true, Activity: dastcheck.ClassifyActiveActivity(0, 0, nil)}},
		{"active missing incomplete flag", EvidenceKindActiveSet, []byte(`{"requests":5,"proofs":[]}`), ports.ReportDASTPhase{Phase: "active", State: "unreadable", Reason: "unknown"}},
		{"active complete with a reason", EvidenceKindActiveSet, []byte(`{"incomplete":false,"reason":"wall_clock"}`), ports.ReportDASTPhase{Phase: "active", State: "unreadable", Reason: "unknown"}},
		{"active negative count", EvidenceKindActiveSet, []byte(`{"incomplete":false,"requests":-1,"insertion_points":0,"skipped":0}`), ports.ReportDASTPhase{Phase: "active", State: "unreadable", Reason: "unknown"}},
		{"active explicit zero counts", EvidenceKindActiveSet, []byte(`{"incomplete":false,"requests":0,"insertion_points":0,"skipped":0,"proofs":[]}`), ports.ReportDASTPhase{Phase: "active", State: "complete", HasRequestCounts: true, HasInsertionPoints: true, HasProofs: true, Activity: dastcheck.ClassifyActiveActivity(0, 0, nil)}},
		{"active null request count", EvidenceKindActiveSet, []byte(`{"incomplete":false,"requests":null,"insertion_points":0,"skipped":0}`), ports.ReportDASTPhase{Phase: "active", State: "unreadable", Reason: "unknown"}},
		{"active missing request count", EvidenceKindActiveSet, []byte(`{"incomplete":true,"insertion_points":2,"skipped":0,"reason":"wall_clock"}`), ports.ReportDASTPhase{Phase: "active", State: "unreadable", Reason: "unknown"}},
		{"active missing insertion points", EvidenceKindActiveSet, []byte(`{"incomplete":false,"requests":4,"skipped":0}`), ports.ReportDASTPhase{Phase: "active", State: "unreadable", Reason: "unknown"}},
		{"active null skipped count", EvidenceKindActiveSet, []byte(`{"incomplete":false,"requests":4,"insertion_points":1,"skipped":null}`), ports.ReportDASTPhase{Phase: "active", State: "unreadable", Reason: "unknown"}},
		{"active array", EvidenceKindActiveSet, []byte(`[]`), ports.ReportDASTPhase{Phase: "active", State: "unreadable", Reason: "unknown"}},
		{"active null", EvidenceKindActiveSet, []byte(`null`), ports.ReportDASTPhase{Phase: "active", State: "unreadable", Reason: "unknown"}},
		{"active null proof element", EvidenceKindActiveSet, []byte(`{"requests":4,"insertion_points":1,"skipped":0,"incomplete":false,"proofs":[null]}`), ports.ReportDASTPhase{Phase: "active", State: "unreadable", Reason: "unknown"}},
		{"active number proof element", EvidenceKindActiveSet, []byte(`{"requests":4,"insertion_points":1,"skipped":0,"incomplete":false,"proofs":[42]}`), ports.ReportDASTPhase{Phase: "active", State: "unreadable", Reason: "unknown"}},
		{"active proof element without check", EvidenceKindActiveSet, []byte(`{"requests":4,"insertion_points":1,"skipped":0,"incomplete":true,"reason":"wall_clock","proofs":[{"hash":"sha256-active"}]}`), ports.ReportDASTPhase{Phase: "active", State: "unreadable", Reason: "unknown"}},
		{"active missing proof list", EvidenceKindActiveSet, []byte(`{"requests":4,"insertion_points":1,"skipped":0,"incomplete":false}`), ports.ReportDASTPhase{Phase: "active", State: "unreadable", Reason: "unknown"}},
		{"active null proof list", EvidenceKindActiveSet, []byte(`{"requests":4,"insertion_points":1,"skipped":0,"incomplete":false,"proofs":null}`), ports.ReportDASTPhase{Phase: "active", State: "unreadable", Reason: "unknown"}},
		{"active incomplete with null proof list", EvidenceKindActiveSet, []byte(`{"requests":4,"insertion_points":1,"skipped":0,"incomplete":true,"reason":"wall_clock","proofs":null}`), ports.ReportDASTPhase{Phase: "active", State: "unreadable", Reason: "unknown"}},
		{"active blank proof fields", EvidenceKindActiveSet, []byte(`{"requests":4,"insertion_points":1,"skipped":0,"incomplete":false,"proofs":[{"check_id":" ","hash":" "}]}`), ports.ReportDASTPhase{Phase: "active", State: "unreadable", Reason: "unknown"}},
		{"active multi-space check id", EvidenceKindActiveSet, []byte(`{"requests":4,"insertion_points":1,"skipped":0,"incomplete":false,"proofs":[{"check_id":"   ","hash":"sha256-active"}]}`), ports.ReportDASTPhase{Phase: "active", State: "unreadable", Reason: "unknown"}},
		{"active empty proof list", EvidenceKindActiveSet, []byte(`{"requests":4,"insertion_points":1,"skipped":0,"incomplete":false,"proofs":[]}`), ports.ReportDASTPhase{Phase: "active", State: "complete", HasRequestCounts: true, HasInsertionPoints: true, HasProofs: true, Requests: 4, InsertionPoints: 1, Activity: dastcheck.ClassifyActiveActivity(4, 1, nil)}},
		{"active preparation only", EvidenceKindActiveSet, []byte(`{"requests":1,"insertion_points":1,"skipped":0,"incomplete":false,"proofs":[],"accounting":{"preparation_requests":1,"check_requests":0,"points_checked":0,"points_not_applicable":1,"points_already_confirmed":0,"points_not_reached":0}}`), ports.ReportDASTPhase{Phase: "active", State: "complete", HasRequestCounts: true, HasInsertionPoints: true, HasProofs: true, Requests: 1, InsertionPoints: 1, Activity: dastcheck.ClassifyActiveActivity(1, 1, &dastcheck.ActiveAccounting{PreparationRequests: 1, PointsNotApplicable: 1})}},
		{"active split that does not add up", EvidenceKindActiveSet, []byte(`{"requests":2,"insertion_points":1,"skipped":0,"incomplete":false,"proofs":[],"accounting":{"preparation_requests":1,"check_requests":0,"points_checked":0,"points_not_applicable":1,"points_already_confirmed":0,"points_not_reached":0}}`), ports.ReportDASTPhase{Phase: "active", State: "complete", HasRequestCounts: true, HasInsertionPoints: true, HasProofs: true, Requests: 2, InsertionPoints: 1, Activity: dastcheck.ActiveActivity{Status: dastcheck.ActivityUnknown, Reason: "inconsistent", Requests: 2, InsertionPoints: 1}}},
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

func TestReportPhasesSkipsAttachments(t *testing.T) {
	// The capture route seals an uploaded artifact with a StorageRef and accepts any kind, so an
	// attachment can carry a phase kind. It is neither a row nor a reason to drop a real record.
	attachment := func(id, kind string) evdom.Evidence {
		return evdom.Evidence{ID: shared.ID(id), Kind: kind, Content: []byte(`{"sha256":"ab","size":3}`), StorageRef: "ab"}
	}
	for _, kind := range []string{EvidenceKindScanProofs, EvidenceKindActiveSet, EvidenceKindStoppedCrawl} {
		t.Run(kind+" alone", func(t *testing.T) {
			if phases, omitted := ReportPhases([]evdom.Evidence{attachment("att", kind)}); len(phases) != 0 || omitted != 0 {
				t.Fatalf("attachment produced phases %+v omitted=%d", phases, omitted)
			}
		})
		t.Run(kind+" beside a full list", func(t *testing.T) {
			var items []evdom.Evidence
			for i := range MaxReportPhases {
				items = append(items, evdom.Evidence{ID: shared.ID(fmt.Sprintf("ev-%02d", i)), Kind: EvidenceKindScanProofs, Content: []byte(`[]`)})
			}
			items = append(items, attachment("att", kind))
			phases, omitted := ReportPhases(items)
			if omitted != 0 || len(phases) != MaxReportPhases {
				t.Fatalf("rows=%d omitted=%d, want %d and 0", len(phases), omitted, MaxReportPhases)
			}
			if phases[0].EvidenceID != "ev-00" || phases[len(phases)-1].EvidenceID != fmt.Sprintf("ev-%02d", MaxReportPhases-1) {
				t.Fatalf("kept rows %s..%s, want every real record", phases[0].EvidenceID, phases[len(phases)-1].EvidenceID)
			}
		})
	}
}
