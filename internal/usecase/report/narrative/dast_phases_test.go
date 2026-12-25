package narrative

import (
	"reflect"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/domain/dastcheck"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

func TestDASTPhases(t *testing.T) {
	complete := ports.ReportDASTPhase{EvidenceID: "ev-1", Phase: "active", State: "complete", HasRequestCounts: true, HasInsertionPoints: true, HasProofs: true, Requests: 40, InsertionPoints: 6, Proofs: 2}
	budget := ports.ReportDASTPhase{EvidenceID: "ev-2", Phase: "active", State: "incomplete", Reason: "request_budget", HasRequestCounts: true, HasInsertionPoints: true, HasProofs: true, Requests: 137, InsertionPoints: 9, Skipped: 4}
	passive := ports.ReportDASTPhase{EvidenceID: "ev-3", Phase: "passive", State: "complete", HasProofs: true, Proofs: 1}
	unreadable := ports.ReportDASTPhase{EvidenceID: "ev-4", Phase: "active", State: "unreadable", Reason: "unknown"}
	stopped := ports.ReportDASTPhase{EvidenceID: "ev-5", Phase: "passive", State: "incomplete", Reason: "wall_clock", HasRequestCounts: true, Requests: 12, Skipped: 5}
	zeros := ports.ReportDASTPhase{EvidenceID: "ev-6", Phase: "active", State: "complete", HasRequestCounts: true, HasInsertionPoints: true, HasProofs: true}
	emptyPassive := ports.ReportDASTPhase{EvidenceID: "ev-7", Phase: "passive", State: "complete", HasProofs: true}
	activeRow := func(id string, requests int, accounting *dastcheck.ActiveAccounting) ports.ReportDASTPhase {
		return ports.ReportDASTPhase{EvidenceID: id, Phase: "active", State: "complete", HasRequestCounts: true, HasInsertionPoints: true, HasProofs: true, Requests: requests, InsertionPoints: 1, Activity: dastcheck.ClassifyActiveActivity(requests, 1, accounting)}
	}
	preparationOnly := activeRow("ev-8", 1, &dastcheck.ActiveAccounting{PreparationRequests: 1, PointsNotApplicable: 1})
	checked := activeRow("ev-9", 3, &dastcheck.ActiveAccounting{PreparationRequests: 1, CheckRequests: 2, PointsChecked: 1})
	unknownSplit := activeRow("ev-10", 1, nil)
	notReached := activeRow("ev-11", 1, &dastcheck.ActiveAccounting{PreparationRequests: 1, PointsNotReached: 1})
	notReached.State, notReached.Reason = "incomplete", "request_budget"
	for _, tc := range []struct {
		name      string
		insight   ports.ReportInsight
		wantLines []string
		wantRows  [][]string
	}{
		{name: "absent", insight: ports.ReportInsight{}},
		{
			name:      "complete",
			insight:   ports.ReportInsight{DASTPhases: []ports.ReportDASTPhase{passive, complete}},
			wantLines: []string{"Recorded DAST phases: 2, read from sealed evidence."},
			wantRows:  [][]string{{"ev-3", "passive", "complete", "-", "-", "-", "-", "-", "1"}, {"ev-1", "active", "complete", "-", "40", "-", "6", "0", "2"}},
		},
		{
			name:    "incomplete and unreadable",
			insight: ports.ReportInsight{DASTPhases: []ports.ReportDASTPhase{budget, unreadable}, DASTPhasesOmitted: 7},
			wantLines: []string{
				"Recorded DAST phases: 2, read from sealed evidence.",
				"2 recorded DAST phase(s) are incomplete or unreadable. Their results do not establish full coverage of the target.",
				"7 older DAST phase record(s) are not listed.",
			},
			wantRows: [][]string{{"ev-2", "active", "incomplete", "request_budget", "137", "-", "9", "4", "0"}, {"ev-4", "active", "unreadable", "unknown", "-", "-", "-", "-", "-"}},
		},
		{
			// A stopped passive crawl stores requests and skipped only. Its insertion points and
			// proofs print as unknown, while explicit zeros on the active record and a measured
			// empty passive proof set still print as 0.
			name:    "stopped passive crawl beside measured zeros",
			insight: ports.ReportInsight{DASTPhases: []ports.ReportDASTPhase{stopped, zeros, emptyPassive}},
			wantLines: []string{
				"Recorded DAST phases: 3, read from sealed evidence.",
				"1 recorded DAST phase(s) are incomplete or unreadable. Their results do not establish full coverage of the target.",
			},
			wantRows: [][]string{
				{"ev-5", "passive", "incomplete", "wall_clock", "12", "-", "-", "5", "-"},
				{"ev-6", "active", "complete", "-", "0", "-", "0", "0", "0"},
				{"ev-7", "passive", "complete", "-", "-", "-", "-", "-", "0"},
			},
		},
		{
			name:    "preparation only, checked and unknown",
			insight: ports.ReportInsight{DASTPhases: []ports.ReportDASTPhase{preparationOnly, checked, unknownSplit}},
			wantLines: []string{
				"Recorded DAST phases: 3, read from sealed evidence.",
				"1 recorded active phase(s) sent no check request. Any request they record is shared preparation, not a completed check. In 1 of them, no selected check applied to any insertion point found.",
				"1 recorded active phase(s) have no usable split between preparation and check requests, so their check activity is unknown.",
			},
			wantRows: [][]string{
				{"ev-8", "active", "complete", "-", "1", "1 / 0", "1", "0", "0"},
				{"ev-9", "active", "complete", "-", "3", "1 / 2", "1", "0", "0"},
				{"ev-10", "active", "complete", "-", "1", "unknown", "1", "0", "0"},
			},
		},
		{
			name:    "points not reached",
			insight: ports.ReportInsight{DASTPhases: []ports.ReportDASTPhase{notReached}},
			wantLines: []string{
				"Recorded DAST phases: 1, read from sealed evidence.",
				"1 recorded DAST phase(s) are incomplete or unreadable. Their results do not establish full coverage of the target.",
				"1 recorded active phase(s) sent no check request. Any request they record is shared preparation, not a completed check.",
			},
			wantRows: [][]string{{"ev-11", "active", "incomplete", "request_budget", "1", "1 / 0", "1", "0", "0"}},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			lines, rows := DASTPhases(tc.insight)
			if !reflect.DeepEqual(lines, tc.wantLines) || !reflect.DeepEqual(rows, tc.wantRows) {
				t.Fatalf("DASTPhases lines=%q rows=%q\nwant lines=%q rows=%q", lines, rows, tc.wantLines, tc.wantRows)
			}
			for _, row := range rows {
				if len(row) != len(DASTPhaseHeaders) {
					t.Fatalf("row %q has %d cells, headers have %d", row, len(row), len(DASTPhaseHeaders))
				}
			}
		})
	}
}
