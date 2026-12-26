package dastworkflow

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/KKloudTarus/synapse-ce/internal/domain/dastcheck"
	evdom "github.com/KKloudTarus/synapse-ce/internal/domain/evidence"
	"github.com/KKloudTarus/synapse-ce/internal/domain/judgment"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

// Reasons a confirmed DAST judgment is presented as unsupported. Each is a closed token, so the
// read path never repeats text from the sealed record.
const (
	// ProofReviewUnavailable: the claim names a sealed proof that is not in the engagement's chain.
	ProofReviewUnavailable = "proof_unavailable"
	// ProofReviewUnreadable: the named record is not a proof record, or its content does not decode.
	ProofReviewUnreadable = "proof_unreadable"
	// ProofReviewInconsistent: the sealed proof fails re-verification, for example because its own
	// metadata contradicts the claim it carries, or its hash differs from the claim fingerprint.
	ProofReviewInconsistent = "proof_inconsistent"
)

// sealedProofLookup reads sealed evidence links. *evidence.Service satisfies it.
type sealedProofLookup interface {
	LookupSealedByID(ctx context.Context, engagementID, evidenceID shared.ID) (evdom.Evidence, bool, error)
	List(ctx context.Context, engagementID shared.ID) ([]evdom.Evidence, error)
}

// ProofReviewer re-reads the sealed passive or active proof behind a confirmed DAST judgment each time the
// judgment is read, and before it is confirmed. It only reads: the stored judgment and the signed
// proof stay byte-for-byte as sealed, and a failed review changes how the judgment is presented or
// refuses its confirmation, never what is stored. A judgment confirmed before the verifier gained a
// check is therefore held to that check on read.
type ProofReviewer struct {
	evidence sealedProofLookup
	passive  ports.DASTProofVerifier
	active   ports.DASTActiveProofVerifier
}

// NewProofReviewer validates its dependencies.
func NewProofReviewer(evidence sealedProofLookup, passive ports.DASTProofVerifier, active ports.DASTActiveProofVerifier) (*ProofReviewer, error) {
	if evidence == nil || passive == nil || active == nil {
		return nil, fmt.Errorf("%w: DAST proof reviewer needs evidence and both proof verifiers", shared.ErrValidation)
	}
	return &ProofReviewer{evidence: evidence, passive: passive, active: active}, nil
}

// ReviewConfirmed returns a closed reason when the sealed proof behind claim no longer supports a
// confirmation, and "" when it does or when the claim is outside this review. A claim that is not a
// DAST claim, or that names no proof, is outside it. A lookup failure is returned as an error so the
// read fails closed instead of presenting the stored state.
func (r *ProofReviewer) ReviewConfirmed(ctx context.Context, engagementID shared.ID, claim judgment.Claim) (string, error) {
	c, ok := claim.(judgment.DASTClaim)
	if !ok || strings.TrimSpace(c.ProofEvidenceID) == "" {
		return "", nil
	}
	item, found, err := r.evidence.LookupSealedByID(ctx, engagementID, shared.ID(c.ProofEvidenceID))
	if err != nil {
		return "", fmt.Errorf("load sealed DAST proof: %w", err)
	}
	if !found {
		return ProofReviewUnavailable, nil
	}
	fingerprint, reason := r.review(item)
	if reason == "" && c.Fingerprint != fingerprint {
		return ProofReviewInconsistent, nil
	}
	return reason, nil
}

// reviewUnclaimed reviews the sealed proofs whose id is not in claimed and returns the reason for
// each proof fingerprint, "" when one proof with that fingerprint passes.
func (r *ProofReviewer) reviewUnclaimed(ctx context.Context, engagementID shared.ID, claimed map[string]bool) (map[string]string, error) {
	items, err := r.evidence.List(ctx, engagementID)
	if err != nil {
		return nil, fmt.Errorf("list sealed DAST proofs: %w", err)
	}
	reasons := map[string]string{}
	for _, item := range items {
		if claimed[item.ID.String()] || item.Kind != evidenceKindActiveProof && item.Kind != evidenceKindScanProof {
			continue
		}
		fingerprint, reason := r.review(item)
		if previous, seen := reasons[fingerprint]; !seen || previous != "" {
			reasons[fingerprint] = reason
		}
	}
	return reasons, nil
}

// review verifies one sealed record and returns the fingerprint a claim about it carries.
func (r *ProofReviewer) review(item evdom.Evidence) (fingerprint, reason string) {
	var err error
	switch item.Kind {
	case evidenceKindActiveProof:
		var proof ports.DASTActiveProof
		if json.Unmarshal(item.Content, &proof) != nil {
			return "", ProofReviewUnreadable
		}
		err = r.active.VerifyActiveProof(proof)
		fingerprint = dastcheck.ActiveFingerprint(proof.CheckID, proof.Method, proof.Endpoint, proof.Location, proof.Parameter)
	case evidenceKindScanProof:
		var proof ports.DASTProof
		if json.Unmarshal(item.Content, &proof) != nil {
			return "", ProofReviewUnreadable
		}
		err = r.passive.VerifyProof(proof)
		fingerprint = "sha256_" + proof.Hash
	default:
		return "", ProofReviewUnreadable
	}
	if err != nil {
		return fingerprint, ProofReviewInconsistent
	}
	return fingerprint, ""
}
