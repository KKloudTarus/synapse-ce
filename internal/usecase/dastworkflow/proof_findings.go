package dastworkflow

import (
	"context"
	"fmt"
	"slices"
	"strings"

	"github.com/KKloudTarus/synapse-ce/internal/domain/finding"
	"github.com/KKloudTarus/synapse-ce/internal/domain/judgment"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

// scanClaimSource is the source token of every claim a DAST scan proposes.
const scanClaimSource = "first_party"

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
// review. An imported engagement carries findings and proofs but no judgments, so a finding without a
// confirmed judgment is held to the proofs that no judgment names. Findings confirmed by a runtime
// probe of a code judgment carry no scan proof and are returned as stored. A read error fails the call
// rather than presenting an unreviewed confirmation.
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
		return nil, proofReadError(ctx, "list judgments behind DAST findings", err)
	}
	unjudged := map[string]bool{}
	for key := range reasons {
		unjudged[key] = true
	}
	claimed := map[string]bool{}
	for _, j := range js {
		c, ok := j.Claim.(judgment.DASTClaim)
		if !ok {
			continue
		}
		claimed[strings.TrimSpace(c.ProofEvidenceID)] = true
		if j.State != judgment.StateConfirmed {
			continue
		}
		key := finding.DASTDedupKey(j.ID.String(), strings.TrimSpace(c.Source), strings.TrimSpace(c.Fingerprint))
		delete(unjudged, key)
		if reason, wanted := reasons[key]; !wanted || reason == "" {
			continue
		}
		reason, err := p.reviewer.ReviewConfirmed(ctx, engagementID, c)
		if err != nil {
			return nil, proofReadError(ctx, "review proof behind DAST finding", err)
		}
		reasons[key] = reason
	}
	if len(unjudged) > 0 {
		proofs, err := p.reviewer.reviewUnclaimed(ctx, engagementID, claimed)
		if err != nil {
			return nil, proofReadError(ctx, "review proofs without a judgment", err)
		}
		for fingerprint, reason := range proofs {
			if key := finding.DASTDedupKey("", scanClaimSource, fingerprint); unjudged[key] {
				reasons[key] = reason
			}
		}
	}
	out := slices.Clone(findings)
	for i := range out {
		if !out[i].FromDASTScan() {
			continue
		}
		switch reasons[out[i].DedupKey] {
		case "":
		case ProofReviewInconsistent:
			out[i] = out[i].WithInvalidProof()
		case ProofReviewUnreadable:
			out[i] = out[i].WithUncheckedProof("The stored proof cannot be read.")
		default:
			out[i] = out[i].WithUncheckedProof("No stored proof for it was found.")
		}
	}
	return out, nil
}

// proofReadError drops the class of a storage error, so that an undecodable stored record is reported
// as a server fault and not as a mistake in the caller's request. A cancelled call stays recognizable.
func proofReadError(ctx context.Context, operation string, err error) error {
	if ctx.Err() != nil {
		return fmt.Errorf("%s: %w", operation, err)
	}
	return fmt.Errorf("%s: %v", operation, err)
}

// Reviewed returns repo with DAST findings presented by p on the reads that show findings to a person
// or an agent. Writes and the other reads pass through. Use it only for consumers that never store
// what they read.
func (p *FindingPresenter) Reviewed(repo ports.FindingRepository) ports.FindingRepository {
	return reviewedFindings{FindingRepository: repo, presenter: p}
}

type reviewedFindings struct {
	ports.FindingRepository
	presenter *FindingPresenter
}

func (r reviewedFindings) ListByEngagement(ctx context.Context, engagementID shared.ID) ([]finding.Finding, error) {
	list, err := r.FindingRepository.ListByEngagement(ctx, engagementID)
	if err != nil {
		return nil, err
	}
	return r.presenter.PresentFindings(ctx, engagementID, list)
}

func (r reviewedFindings) ListPublishableByEngagement(ctx context.Context, engagementID shared.ID) ([]finding.Finding, error) {
	list, err := r.FindingRepository.ListPublishableByEngagement(ctx, engagementID)
	if err != nil {
		return nil, err
	}
	return r.presenter.PresentFindings(ctx, engagementID, list)
}

func (r reviewedFindings) GetByEngagementAndID(ctx context.Context, engagementID, findingID shared.ID) (finding.Finding, error) {
	f, err := r.FindingRepository.GetByEngagementAndID(ctx, engagementID, findingID)
	if err != nil {
		return finding.Finding{}, err
	}
	shown, err := r.presenter.PresentFindings(ctx, engagementID, []finding.Finding{f})
	if err != nil {
		return finding.Finding{}, err
	}
	return shown[0], nil
}
