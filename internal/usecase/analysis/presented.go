package analysis

import (
	"context"
	"fmt"

	"github.com/KKloudTarus/synapse-ce/internal/domain/judgment"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
)

// PresentedUnsupported is the presented state of a confirmed judgment whose sealed source no
// longer supports the confirmation. The stored state stays confirmed; only the read changes.
const PresentedUnsupported = "unsupported"

// confirmedProofReviewer re-reads the sealed source behind a confirmed judgment when it is read and
// before it is confirmed. It returns a closed reason when that source does not support the
// confirmation, "" otherwise.
// *dastworkflow.ProofReviewer satisfies it.
type confirmedProofReviewer interface {
	ReviewConfirmed(ctx context.Context, engagementID shared.ID, claim judgment.Claim) (string, error)
}

// SetProofReviewer wires the review of confirmed DAST judgments. It governs both the
// read-time presentation in ListPresented and the confirmation/emission gating in Verify and
// VerifyRuntime. Without it, ListPresented presents every judgment in its stored state and
// confirming a DAST judgment fails.
func (s *Service) SetProofReviewer(r confirmedProofReviewer) { s.proofReviewer = r }

// JudgmentView is a stored judgment as the read path presents it. The embedded judgment is the
// stored record, unchanged. PresentedState is what a reader should show: the stored state, or
// PresentedUnsupported with a closed PresentationReason when the sealed proof behind a confirmed
// DAST judgment fails review.
type JudgmentView struct {
	judgment.Judgment
	PresentedState     string `json:"presented_state"`
	PresentationReason string `json:"presentation_reason,omitempty"`
}

// ListPresented returns the engagement's judgments with their presented state. Each confirmed DAST
// judgment costs one sealed-record lookup and one proof re-verification, so the read is O(n) in
// confirmed DAST judgments on a store with an indexed lookup. A review error fails the whole read
// rather than presenting an unreviewed confirmation.
func (s *Service) ListPresented(ctx context.Context, engagementID shared.ID) ([]JudgmentView, error) {
	js, err := s.List(ctx, engagementID)
	if err != nil {
		return nil, err
	}
	views := make([]JudgmentView, 0, len(js))
	for _, j := range js {
		view := JudgmentView{Judgment: j, PresentedState: string(j.State)}
		if s.proofReviewer != nil && j.State == judgment.StateConfirmed && j.Capability == judgment.CapDAST {
			reason, err := s.proofReviewer.ReviewConfirmed(ctx, engagementID, j.Claim)
			if err != nil {
				return nil, fmt.Errorf("review confirmed judgment %s: %w", j.ID, err)
			}
			if reason != "" {
				view.PresentedState, view.PresentationReason = PresentedUnsupported, reason
			}
		}
		views = append(views, view)
	}
	return views, nil
}
