package httpapi

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/judgment"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/persistence/memory"
	analysisuc "github.com/KKloudTarus/synapse-ce/internal/usecase/analysis"
	evidenceuc "github.com/KKloudTarus/synapse-ce/internal/usecase/evidence"
)

type stubProofReview struct {
	reason string
	err    error
}

func (s stubProofReview) ReviewConfirmed(context.Context, shared.ID, judgment.Claim) (string, error) {
	return s.reason, s.err
}

// The verify route answers a rejected proof with 400 and the closed reason, and a failed proof
// lookup with 500 and no detail from the store.
func TestVerifyJudgmentSeparatesRejectedProofFromLookupFailure(t *testing.T) {
	const eng = shared.ID("eng-verify")
	for _, tc := range []struct {
		name   string
		review stubProofReview
		status int
		body   string
	}{
		{"rejected proof", stubProofReview{reason: "proof_inconsistent"}, http.StatusBadRequest, "proof_inconsistent"},
		{"lookup failure", stubProofReview{err: errors.New("store detail")}, http.StatusInternalServerError, "internal error"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := shared.WithTenant(t.Context(), shared.DefaultTenant)
			clock := fixedClock{t: time.Unix(1, 0)}
			vault, err := evidenceuc.NewService(memory.NewEvidenceStore(), nil, &harnessAudit{}, clock, &presentationIDs{})
			if err != nil {
				t.Fatal(err)
			}
			store := memory.NewJudgmentStore()
			svc, err := analysisuc.NewService(store, vault, &harnessAudit{}, clock, &presentationIDs{})
			if err != nil {
				t.Fatal(err)
			}
			svc.SetProofReviewer(tc.review)
			j, err := svc.Propose(ctx, "system:dast-engine", eng, judgment.CapDAST, judgment.SubjectEngagement, eng, judgment.DASTClaim{
				CWE: "CWE-79", Location: "/search", Rule: "reflected-xss", Source: "first_party", Fingerprint: "sha256_abc", ProofEvidenceID: "proof-1",
			})
			if err != nil {
				t.Fatal(err)
			}
			req := httptest.NewRequest(http.MethodPost, "/verify", strings.NewReader(`{"score":85,"rationale":"reviewed","version":1}`))
			req = req.WithContext(context.WithValue(ctx, principalKey, testPrincipal("human:bob", "reviewer", "")))
			req.SetPathValue("id", eng.String())
			req.SetPathValue("jid", j.ID.String())
			rec := httptest.NewRecorder()
			(&Router{judgments: svc, log: discardLog()}).verifyJudgment(rec, req)
			if rec.Code != tc.status || !strings.Contains(rec.Body.String(), tc.body) || strings.Contains(rec.Body.String(), "store detail") {
				t.Fatalf("status %d body %s, want %d containing %q", rec.Code, rec.Body.String(), tc.status, tc.body)
			}
		})
	}
}
