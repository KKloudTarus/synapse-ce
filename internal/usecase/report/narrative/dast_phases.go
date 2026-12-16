package narrative

import (
	"fmt"
	"strconv"

	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

// DASTPhaseHeaders are the columns of the recorded DAST phase table in every format.
var DASTPhaseHeaders = []string{"Record", "Phase", "State", "Reason", "Requests", "Insertion points", "Skipped", "Proofs"}

// DASTPhases projects the recorded DAST phases into the summary lines and table rows every report
// format prints. It returns nothing when no phase record is stored, so reports without DAST stay
// unchanged.
func DASTPhases(insight ports.ReportInsight) (lines []string, rows [][]string) {
	if len(insight.DASTPhases) == 0 {
		return nil, nil
	}
	notClean := 0
	for _, phase := range insight.DASTPhases {
		if phase.State != ports.ReportDASTPhaseComplete {
			notClean++
		}
		rows = append(rows, dastPhaseRow(phase))
	}
	lines = append(lines, fmt.Sprintf("Recorded DAST phases: %d, read from sealed evidence.", len(insight.DASTPhases)))
	if notClean > 0 {
		lines = append(lines, fmt.Sprintf("%d recorded DAST phase(s) are incomplete or unreadable. Their results do not establish full coverage of the target.", notClean))
	}
	if insight.DASTPhasesOmitted > 0 {
		lines = append(lines, fmt.Sprintf("%d older DAST phase record(s) are not listed.", insight.DASTPhasesOmitted))
	}
	return lines, rows
}

func dastPhaseRow(phase ports.ReportDASTPhase) []string {
	reason := phase.Reason
	if reason == "" {
		reason = "-"
	}
	requests, points, skipped := "-", "-", "-"
	if phase.HasRequestCounts {
		requests, points, skipped = strconv.Itoa(phase.Requests), strconv.Itoa(phase.InsertionPoints), strconv.Itoa(phase.Skipped)
	}
	proofs := "-"
	if phase.State != ports.ReportDASTPhaseUnreadable {
		proofs = strconv.Itoa(phase.Proofs)
	}
	return []string{phase.EvidenceID, phase.Phase, phase.State, reason, requests, points, skipped, proofs}
}
