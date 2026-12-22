package dastworkflow

import (
	"context"
	"fmt"
	"slices"
	"strings"

	"github.com/KKloudTarus/synapse-ce/internal/domain/finding"
	"github.com/KKloudTarus/synapse-ce/internal/domain/judgment"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
)

// judgmentLister reads an engagement's judgments. ports.JudgmentStore satisfies it.
type judgmentLister interface {
	ListByEngagement(ctx context.Context, engagementID shared.ID) ([]judgment.Judgment, error)
}

// FindingPresenter holds DAST findings to the sealed proof behind them each time they are shown. A
// finding stays stored as it was created; only the copy handed to the reader changes.
type FindingPresenter struct {
	judgments judgmentLister
	reviewer  *ProofReviewer
}

// NewFindingPresenter validates its dependencies.
func NewFindingPresenter(judgments judgmentLister, reviewer *ProofReviewer) (*FindingPresenter, error) {
	if judgments == nil || reviewer == nil {
		return nil, fmt.Errorf("%w: DAST finding presenter needs judgments and a proof reviewer", shared.ErrValidation)
	}
	return &FindingPresenter{judgments: judgments, reviewer: reviewer}, nil
}

// PresentFindings returns findings in the same order. A finding created from a DAST scan proof no
// longer reads as runtime-confirmed when none of its confirmed judgments has a proof that passes
// review. Findings confirmed by a runtime probe of a code judgment carry no scan proof and are
// returned as stored. A read error fails the call rather than presenting an unreviewed confirmation.
func (p *FindingPresenter) PresentFindings(ctx context.Context, engagementID shared.ID, findings []finding.Finding) ([]finding.Finding, error) {
	// An empty reason means one proof passed review.
	reasons := map[string]string{}
	for _, f := range findings {
		if f.FromDASTScan() {
			reasons[f.DedupKey] = ProofReviewUnavailable
		}
	}
	if len(reasons) == 0 {
		return findings, nil
	}
	js, err := p.judgments.ListByEngagement(ctx, engagementID)
	if err != nil {
		return nil, fmt.Errorf("list judgments behind DAST findings: %w", err)
	}
	for _, j := range js {
		c, ok := j.Claim.(judgment.DASTClaim)
		if !ok || j.State != judgment.StateConfirmed {
			continue
		}
		key := finding.DASTDedupKey(j.ID.String(), strings.TrimSpace(c.Source), strings.TrimSpace(c.Fingerprint))
		if reason, wanted := reasons[key]; !wanted || reason == "" {
			continue
		}
		reason, err := p.reviewer.ReviewConfirmed(ctx, engagementID, c)
		if err != nil {
			return nil, fmt.Errorf("review proof behind DAST finding: %w", err)
		}
		reasons[key] = reason
	}
	out := slices.Clone(findings)
	for i := range out {
		if reason := reasons[out[i].DedupKey]; out[i].FromDASTScan() && reason != "" {
			out[i] = out[i].WithUnsupportedProof(proofReviewExplanation(reason))
		}
	}
	return out, nil
}

func proofReviewExplanation(reason string) string {
	switch reason {
	case ProofReviewInconsistent:
		return "The stored proof contradicts itself or the claim it was used for."
	case ProofReviewUnreadable:
		return "The stored proof cannot be read."
	default:
		return "No stored proof for it was found."
	}
}
