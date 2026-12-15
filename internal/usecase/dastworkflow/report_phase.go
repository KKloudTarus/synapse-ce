package dastworkflow

import (
	"encoding/json"

	evdom "github.com/KKloudTarus/synapse-ce/internal/domain/evidence"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

// Evidence kinds of the sealed DAST scan phase records. A completed passive phase seals its proof
// set; the active phase always seals its outcome, complete or not.
const (
	EvidenceKindScanProofs = "dast_scan_proofs"
	EvidenceKindActiveSet  = "dast_active_proofs"
)

// MaxReportPhases bounds the phase rows one report carries. Older records beyond it are counted,
// not listed.
const MaxReportPhases = 50

// reportActiveReasons is the closed set of stored active-phase reasons a report may print.
var reportActiveReasons = map[string]bool{
	"request_budget":         true,
	"request_not_authorized": true,
	"request_failed":         true,
	"wall_clock":             true,
	"context_cancelled":      true,
	"crawl_incomplete":       true,
	"active_phase_missing":   true,
}

// storedActivePhase is the sealed active outcome as ActiveScanResult writes it. Incomplete is a
// pointer so a record that omits it is unreadable rather than complete.
type storedActivePhase struct {
	Requests        int               `json:"requests"`
	InsertionPoints int               `json:"insertion_points"`
	Skipped         int               `json:"skipped"`
	Incomplete      *bool             `json:"incomplete"`
	Reason          string            `json:"reason"`
	Proofs          []json.RawMessage `json:"proofs"`
}

// ReportPhases projects the DAST phase records in a verified evidence chain into report rows,
// oldest first. It reads only what the records store: it runs nothing and never infers a clean
// outcome from a record it cannot decode. omitted counts the oldest records dropped to keep at most
// MaxReportPhases rows.
func ReportPhases(items []evdom.Evidence) (phases []ports.ReportDASTPhase, omitted int) {
	for _, item := range items {
		switch item.Kind {
		case EvidenceKindScanProofs:
			phases = append(phases, passivePhase(item))
		case EvidenceKindActiveSet:
			phases = append(phases, activePhase(item))
		}
	}
	if len(phases) > MaxReportPhases {
		omitted = len(phases) - MaxReportPhases
		phases = phases[omitted:]
	}
	return phases, omitted
}

// passivePhase reads a sealed passive proof set. The workflow seals it only after a complete crawl,
// so a decodable record is a complete phase.
func passivePhase(item evdom.Evidence) ports.ReportDASTPhase {
	row := ports.ReportDASTPhase{EvidenceID: item.ID.String(), Phase: ports.ReportDASTPhasePassive}
	var proofs []json.RawMessage
	if err := json.Unmarshal(item.Content, &proofs); err != nil || proofs == nil {
		row.State, row.Reason = ports.ReportDASTPhaseUnreadable, ports.ReportDASTReasonUnknown
		return row
	}
	row.State, row.Proofs = ports.ReportDASTPhaseComplete, len(proofs)
	return row
}

func activePhase(item evdom.Evidence) ports.ReportDASTPhase {
	row := ports.ReportDASTPhase{EvidenceID: item.ID.String(), Phase: ports.ReportDASTPhaseActive}
	var stored storedActivePhase
	if err := json.Unmarshal(item.Content, &stored); err != nil ||
		stored.Incomplete == nil || stored.Requests < 0 || stored.InsertionPoints < 0 || stored.Skipped < 0 ||
		(!*stored.Incomplete && stored.Reason != "") {
		row.State, row.Reason = ports.ReportDASTPhaseUnreadable, ports.ReportDASTReasonUnknown
		return row
	}
	row.HasRequestCounts = true
	row.Requests, row.InsertionPoints, row.Skipped, row.Proofs = stored.Requests, stored.InsertionPoints, stored.Skipped, len(stored.Proofs)
	if !*stored.Incomplete {
		row.State = ports.ReportDASTPhaseComplete
		return row
	}
	row.State = ports.ReportDASTPhaseIncomplete
	switch {
	case stored.Reason == "":
		row.Reason = ports.ReportDASTReasonUnknown
	case reportActiveReasons[stored.Reason]:
		row.Reason = stored.Reason
	default:
		row.Reason = ports.ReportDASTReasonUnrecognized
	}
	return row
}
