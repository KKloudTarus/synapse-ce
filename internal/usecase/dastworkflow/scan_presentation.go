package dastworkflow

import "github.com/KKloudTarus/synapse-ce/internal/usecase/ports"

type scanPhaseStatus struct {
	State  string `json:"state"`
	Reason string `json:"reason,omitempty"`
}

type scanPhaseStatuses struct {
	Passive scanPhaseStatus `json:"passive"`
	Active  scanPhaseStatus `json:"active"`
}

// ScanPresentation preserves the result payload and summarizes both recorded phases.
type ScanPresentation struct {
	ScanResult
	Incomplete  bool              `json:"incomplete"`
	Reason      string            `json:"reason,omitempty"`
	PhaseStatus scanPhaseStatuses `json:"phase_status"`
}

func (result ScanResult) Presentation() ScanPresentation {
	out := ScanPresentation{ScanResult: result}
	out.PhaseStatus.Passive.State = "complete"
	// RunScan returns an active outcome whenever active checks were requested.
	out.PhaseStatus.Active.State = "not_requested"
	if result.Incomplete {
		reason := passiveStopReason(result.Reason)
		out.PhaseStatus.Passive = scanPhaseStatus{State: "incomplete", Reason: reason}
		out.Incomplete, out.Reason = true, reason
	}
	if result.Active != nil {
		out.PhaseStatus.Active.State = "complete"
		if result.Active.Incomplete {
			reason := activePresentationReason(result.Active.Reason)
			active := *result.Active
			active.Reason = reason
			out.ScanResult.Active = &active
			out.PhaseStatus.Active = scanPhaseStatus{State: "incomplete", Reason: reason}
			if !out.Incomplete {
				out.Incomplete, out.Reason = true, reason
			}
		}
	}
	return out
}

func activePresentationReason(reason string) string {
	switch {
	case reason == "" || reason == ports.ReportDASTReasonUnknown:
		return ports.ReportDASTReasonUnknown
	case reportActiveReasons[reason]:
		return reason
	default:
		return ports.ReportDASTReasonUnrecognized
	}
}
