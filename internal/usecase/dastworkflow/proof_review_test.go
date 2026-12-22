package dastworkflow

import (
	"context"
	"errors"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/domain/dastcheck"
	evdom "github.com/KKloudTarus/synapse-ce/internal/domain/evidence"
	"github.com/KKloudTarus/synapse-ce/internal/domain/judgment"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/dastactive"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

type reviewLookup struct {
	list  []evdom.Evidence
	items map[shared.ID]evdom.Evidence
	err   error
}

func (l reviewLookup) List(context.Context, shared.ID) ([]evdom.Evidence, error) {
	return l.list, l.err
}

func (l reviewLookup) LookupSealedByID(_ context.Context, _, id shared.ID) (evdom.Evidence, bool, error) {
	if l.err != nil {
		return evdom.Evidence{}, false, l.err
	}
	item, ok := l.items[id]
	return item, ok, nil
}

type reviewVerifier struct{ err error }

func (v reviewVerifier) VerifyProof(ports.DASTProof) error { return v.err }

func TestProofReviewerReviewConfirmed(t *testing.T) {
	proof := []byte(`{"check_id":"security-headers","version":1,"hash":"abc"}`)
	active := xssProof("https://app.test/search")
	empty := xssProof("https://app.test/search")
	empty.Exchanges[0].BodyBytes = 0
	empty.Hash = dastactive.ProofHash(empty)
	activeFingerprint := dastcheck.ActiveFingerprint(active.CheckID, active.Method, active.Endpoint, active.Location, active.Parameter)
	items := map[shared.ID]evdom.Evidence{
		"passive":    {ID: "passive", Kind: evidenceKindScanProof, Content: proof},
		"active":     {ID: "active", Kind: evidenceKindActiveProof, Content: sealedJSON(t, active)},
		"empty":      {ID: "empty", Kind: evidenceKindActiveProof, Content: sealedJSON(t, empty)},
		"broken":     {ID: "broken", Kind: evidenceKindActiveProof, Content: []byte(`{`)},
		"other":      {ID: "other", Kind: "agent_approval_consumed", Content: proof},
		"undecoded":  {ID: "undecoded", Kind: evidenceKindScanProof, Content: []byte(`{`)},
		"attachment": {ID: "attachment", Kind: evidenceKindScanProof, Content: []byte(`["sha256"]`), StorageRef: "ab"},
	}
	claim := func(proofID, fingerprint string) judgment.Claim {
		return judgment.DASTClaim{CWE: "CWE-319", Location: "https://app.test/", Rule: "security-headers", Source: "first_party", Fingerprint: fingerprint, ProofEvidenceID: proofID}
	}
	for _, tc := range []struct {
		name     string
		claim    judgment.Claim
		verifier error
		want     string
	}{
		{"consistent passive proof", claim("passive", "sha256_abc"), nil, ""},
		{"verifier rejects the proof", claim("passive", "sha256_abc"), errors.New("contradiction"), ProofReviewInconsistent},
		{"fingerprint differs from the proof hash", claim("passive", "sha256_def"), nil, ProofReviewInconsistent},
		{"proof not in the chain", claim("missing", "sha256_abc"), nil, ProofReviewUnavailable},
		{"consistent active proof uses its own verifier", claim("active", activeFingerprint), errors.New("never called"), ""},
		{"active proof with an excerpt from an empty body", claim("empty", activeFingerprint), nil, ProofReviewInconsistent},
		{"fingerprint differs from the active proof", claim("active", "sha256_"+active.Hash), nil, ProofReviewInconsistent},
		{"undecodable active proof", claim("broken", activeFingerprint), nil, ProofReviewUnreadable},
		{"record of another kind", claim("other", "sha256_abc"), nil, ProofReviewUnreadable},
		{"undecodable proof", claim("undecoded", "sha256_abc"), nil, ProofReviewUnreadable},
		{"attachment under the proof kind", claim("attachment", "sha256_abc"), nil, ProofReviewUnreadable},
		{"claim without a proof id", judgment.DASTClaim{CWE: "CWE-319", Location: "x", Rule: "r", Source: "first_party", Fingerprint: "sha256_abc"}, nil, ""},
		{"not a DAST claim", judgment.CritiqueClaim{Verdict: judgment.CritiqueRefuted, Driver: "x", Confidence: 90}, nil, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			reviewer, err := NewProofReviewer(reviewLookup{items: items}, reviewVerifier{err: tc.verifier}, dastactive.Verifier{})
			if err != nil {
				t.Fatal(err)
			}
			got, err := reviewer.ReviewConfirmed(t.Context(), "eng", tc.claim)
			if err != nil || got != tc.want {
				t.Fatalf("ReviewConfirmed = %q, %v; want %q", got, err, tc.want)
			}
		})
	}

	t.Run("lookup failure fails the read", func(t *testing.T) {
		reviewer, err := NewProofReviewer(reviewLookup{err: errors.New("store down")}, reviewVerifier{}, dastactive.Verifier{})
		if err != nil {
			t.Fatal(err)
		}
		if got, err := reviewer.ReviewConfirmed(t.Context(), "eng", claim("passive", "sha256_abc")); err == nil || got != "" {
			t.Fatalf("ReviewConfirmed = %q, %v; want an error", got, err)
		}
	})

	t.Run("dependencies are required", func(t *testing.T) {
		if _, err := NewProofReviewer(nil, reviewVerifier{}, dastactive.Verifier{}); !errors.Is(err, shared.ErrValidation) {
			t.Fatalf("nil lookup: %v", err)
		}
		if _, err := NewProofReviewer(reviewLookup{}, nil, dastactive.Verifier{}); !errors.Is(err, shared.ErrValidation) {
			t.Fatalf("nil passive verifier: %v", err)
		}
		if _, err := NewProofReviewer(reviewLookup{}, reviewVerifier{}, nil); !errors.Is(err, shared.ErrValidation) {
			t.Fatalf("nil active verifier: %v", err)
		}
	})
}
