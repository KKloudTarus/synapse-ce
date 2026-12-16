package narrative

import (
	"reflect"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

func TestDASTPhases(t *testing.T) {
	complete := ports.ReportDASTPhase{EvidenceID: "ev-1", Phase: "active", State: "complete", HasRequestCounts: true, Requests: 40, InsertionPoints: 6, Proofs: 2}
	budget := ports.ReportDASTPhase{EvidenceID: "ev-2", Phase: "active", State: "incomplete", Reason: "request_budget", HasRequestCounts: true, Requests: 137, InsertionPoints: 9, Skipped: 4}
	passive := ports.ReportDASTPhase{EvidenceID: "ev-3", Phase: "passive", State: "complete", Proofs: 1}
	unreadable := ports.ReportDASTPhase{EvidenceID: "ev-4", Phase: "active", State: "unreadable", Reason: "unknown"}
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
			wantRows:  [][]string{{"ev-3", "passive", "complete", "-", "-", "-", "-", "1"}, {"ev-1", "active", "complete", "-", "40", "6", "0", "2"}},
		},
		{
			name:    "incomplete and unreadable",
			insight: ports.ReportInsight{DASTPhases: []ports.ReportDASTPhase{budget, unreadable}, DASTPhasesOmitted: 7},
			wantLines: []string{
				"Recorded DAST phases: 2, read from sealed evidence.",
				"2 recorded DAST phase(s) are incomplete or unreadable. Their results do not establish full coverage of the target.",
				"7 older DAST phase record(s) are not listed.",
			},
			wantRows: [][]string{{"ev-2", "active", "incomplete", "request_budget", "137", "9", "4", "0"}, {"ev-4", "active", "unreadable", "unknown", "-", "-", "-", "-"}},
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
