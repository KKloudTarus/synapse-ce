package narrative

import (
	"fmt"
	"strconv"

	"github.com/KKloudTarus/synapse-ce/internal/domain/dastcheck"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

// DASTPhaseHeaders are the columns of the recorded DAST phase table in every format.
var DASTPhaseHeaders = []string{"Record", "Phase", "State", "Reason", "Requests", "Preparation / check requests", "Insertion points", "Skipped", "Proofs"}

// DASTPhases projects the recorded DAST phases into the summary lines and table rows every report
// format prints. It returns nothing when no phase record is stored, so reports without DAST stay
// unchanged.
func DASTPhases(insight ports.ReportInsight) (lines []string, rows [][]string) {
	if len(insight.DASTPhases) == 0 {
		return nil, nil
	}
	notClean, noChecks, notApplicable, unknownSplit := 0, 0, 0, 0
	for _, phase := range insight.DASTPhases {
		if phase.State != ports.ReportDASTPhaseComplete {
			notClean++
		}
		switch split := phase.Activity.Accounting; {
		case split != nil && split.CheckRequests == 0:
			noChecks++
			if split.PointsNotApplicable > 0 && split.PointsNotApplicable == phase.InsertionPoints {
				notApplicable++
			}
		case phase.Activity.Status == dastcheck.ActivityUnknown:
			unknownSplit++
		}
		rows = append(rows, dastPhaseRow(phase))
	}
	lines = append(lines, fmt.Sprintf("Recorded DAST phases: %d, read from sealed evidence.", len(insight.DASTPhases)))
	if notClean > 0 {
		lines = append(lines, fmt.Sprintf("%d recorded DAST phase(s) are incomplete or unreadable. Their results do not establish full coverage of the target.", notClean))
	}
	if noChecks > 0 {
		line := fmt.Sprintf("%d recorded active phase(s) sent no check request. Any request they record is shared preparation, not a completed check.", noChecks)
		if notApplicable > 0 {
			line += fmt.Sprintf(" In %d of them, no selected check applied to any insertion point found.", notApplicable)
		}
		lines = append(lines, line)
	}
	if unknownSplit > 0 {
		lines = append(lines, fmt.Sprintf("%d recorded active phase(s) have no usable split between preparation and check requests, so their check activity is unknown.", unknownSplit))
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
	requests, skipped := measuredCell(phase.HasRequestCounts, phase.Requests), measuredCell(phase.HasRequestCounts, phase.Skipped)
	points := measuredCell(phase.HasInsertionPoints, phase.InsertionPoints)
	proofs := measuredCell(phase.HasProofs, phase.Proofs)
	return []string{phase.EvidenceID, phase.Phase, phase.State, reason, requests, splitCell(phase.Activity), points, skipped, proofs}
}

// splitCell prints the preparation and check requests of an active phase, "unknown" when its record
// has no usable split, and "-" for a record that is not a readable active phase.
func splitCell(activity dastcheck.ActiveActivity) string {
	switch {
	case activity.Accounting != nil:
		return fmt.Sprintf("%d / %d", activity.Accounting.PreparationRequests, activity.Accounting.CheckRequests)
	case activity.Status == dastcheck.ActivityUnknown:
		return "unknown"
	default:
		return "-"
	}
}

// measuredCell prints a count the record stores, and "-" for one it does not, so an unrecorded
// count never reads as a measured zero.
func measuredCell(measured bool, count int) string {
	if !measured {
		return "-"
	}
	return strconv.Itoa(count)
}
