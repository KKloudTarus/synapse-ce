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

// sealedProofLookup reads one sealed evidence link by id. *evidence.Service satisfies it.
type sealedProofLookup interface {
	LookupSealedByID(ctx context.Context, engagementID, evidenceID shared.ID) (evdom.Evidence, bool, error)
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
	var fingerprint string
	switch item.Kind {
	case evidenceKindActiveProof:
		var proof ports.DASTActiveProof
		if err := json.Unmarshal(item.Content, &proof); err != nil {
			return ProofReviewUnreadable, nil
		}
		err = r.active.VerifyActiveProof(proof)
		fingerprint = dastcheck.ActiveFingerprint(proof.CheckID, proof.Method, proof.Endpoint, proof.Location, proof.Parameter)
	case evidenceKindScanProof:
		var proof ports.DASTProof
		if err := json.Unmarshal(item.Content, &proof); err != nil {
			return ProofReviewUnreadable, nil
		}
		err = r.passive.VerifyProof(proof)
		fingerprint = "sha256_" + proof.Hash
	default:
		return ProofReviewUnreadable, nil
	}
	if err != nil || c.Fingerprint != fingerprint {
		return ProofReviewInconsistent, nil
	}
	return "", nil
}
