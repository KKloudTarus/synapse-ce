package recon

import (
	"context"
	"errors"
	"fmt"

	"github.com/KKloudTarus/synapse-ce/internal/domain/recon"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
)

// Reasons a run's results cannot be read back from its sealed output.
const (
	ResultsReasonNoSealedOutput  = "no_sealed_output" // the run sealed no tool output (still running, or the seal failed)
	ResultsReasonEvidenceMissing = "evidence_missing" // the run names an evidence link the chain does not hold
	ResultsReasonUnexpectedKind  = "unexpected_kind"  // the linked evidence is not recon tool output
	ResultsReasonToolUnavailable = "tool_unavailable" // this build no longer registers the run's tool
	ResultsReasonNotObserved     = "not_observed"     // no source the tool asks answered, so the run observed nothing
)

// RunResults is a run's in-scope results, re-read from the tool output sealed into the evidence
// chain. Available is false when no sealed output could be read, with Reason saying why; it is never
// confused with a run that found nothing (Available true, empty Results).
type RunResults struct {
	RunID      shared.ID      `json:"runId"`
	EvidenceID shared.ID      `json:"evidenceId,omitempty"`
	Available  bool           `json:"available"`
	Reason     string         `json:"reason,omitempty"`
	Results    []recon.Result `json:"results"`
}

// Results re-reads a finished run's results from its sealed tool output. Nothing is re-executed and
// no network operation happens: the sealed bytes are parsed again, so a historical record keeps its
// recorded HTTP status and gains only the certificate verdict that record supports. Results outside
// the engagement's current scope are left out, as at run time.
func (s *Service) Results(ctx context.Context, engagementID, runID shared.ID) (RunResults, error) {
	run, err := s.runs.Get(ctx, runID)
	if err != nil {
		return RunResults{}, fmt.Errorf("get recon run: %w", err)
	}
	if run.EngagementID != engagementID {
		return RunResults{}, fmt.Errorf("recon run %s: %w", runID, shared.ErrNotFound)
	}
	out := RunResults{RunID: run.ID, EvidenceID: run.EvidenceID, Results: []recon.Result{}}
	if run.Status == recon.StatusFailed && run.Stage == StageNoSourceAnswered {
		out.Reason = ResultsReasonNotObserved
		return out, nil
	}
	if run.EvidenceID == "" {
		out.Reason = ResultsReasonNoSealedOutput
		return out, nil
	}
	tool, ok := s.tools[run.Tool]
	if !ok {
		out.Reason = ResultsReasonToolUnavailable
		return out, nil
	}
	ev, err := s.evidence.Get(ctx, engagementID, run.EvidenceID)
	if errors.Is(err, shared.ErrNotFound) {
		out.Reason = ResultsReasonEvidenceMissing
		return out, nil
	}
	if err != nil {
		return RunResults{}, fmt.Errorf("read recon evidence: %w", err)
	}
	if ev.Kind != evidenceKindTerminalLog {
		out.Reason = ResultsReasonUnexpectedKind
		return out, nil
	}
	eng, err := s.engagements.GetByID(ctx, engagementID)
	if err != nil {
		return RunResults{}, fmt.Errorf("get engagement: %w", err)
	}
	parsed, err := tool.Parse(ev.Content)
	if err != nil {
		return RunResults{}, fmt.Errorf("parse sealed recon output: %w", err)
	}
	for _, r := range parsed {
		if eng.Scope.Allows(r.Value) {
			out.Results = append(out.Results, r)
		}
	}
	out.Available = true
	return out, nil
}
