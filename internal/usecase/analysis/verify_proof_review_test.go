package analysis

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/domain/dastcheck"
	evdom "github.com/KKloudTarus/synapse-ce/internal/domain/evidence"
	"github.com/KKloudTarus/synapse-ce/internal/domain/judgment"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/dastactive"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/dastchecks"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/persistence/memory"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/dastworkflow"
	evsvc "github.com/KKloudTarus/synapse-ce/internal/usecase/evidence"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

func dastProofClaim(proofID, fingerprint string) judgment.DASTClaim {
	return judgment.DASTClaim{CWE: "CWE-79", Location: "/search", Rule: "reflected-xss", Source: "first_party", Fingerprint: fingerprint, ProofEvidenceID: proofID}
}

func proposeDAST(t *testing.T, svc *Service, claim judgment.DASTClaim) judgment.Judgment {
	t.Helper()
	j, err := svc.Propose(context.Background(), "system:dast", "e1", judgment.CapDAST, judgment.SubjectEngagement, "e1", claim)
	if err != nil {
		t.Fatalf("propose: %v", err)
	}
	return j
}

var proofVerifiers = []struct {
	name string
	run  func(*Service, judgment.Judgment, int, int) (judgment.Judgment, error)
}{
	{"Verify", func(s *Service, j judgment.Judgment, score, version int) (judgment.Judgment, error) {
		return s.Verify(context.Background(), "human:bob", "e1", j.ID, score, "verdict rationale", version)
	}},
	{"VerifyRuntime", func(s *Service, j judgment.Judgment, score, version int) (judgment.Judgment, error) {
		return s.VerifyRuntime(context.Background(), "human:bob", "e1", j.ID, score, "verdict rationale", version)
	}},
}

// Confirming a proposed CapDAST judgment whose sealed proof review returns a closed
// reason fails with shared.ErrValidation naming that reason, seals no verdict link,
// leaves the stored judgment proposed at Version 1 and emits no DAST finding.
func TestVerifyConfirmationRejectsUnsupportedProof(t *testing.T) {
	for _, reason := range []string{
		dastworkflow.ProofReviewInconsistent,
		dastworkflow.ProofReviewUnreadable,
		dastworkflow.ProofReviewUnavailable,
	} {
		for _, vf := range proofVerifiers {
			t.Run(reason+"/"+vf.name, func(t *testing.T) {
				svc, store, sealer, _ := newSvc()
				dast := &fakeDASTRecorder{}
				reviewer := &fakeProofReviewer{reason: reason}
				svc.SetDASTRecorder(dast)
				svc.SetProofReviewer(reviewer)
				j := proposeDAST(t, svc, dastProofClaim("proof-1", "search_reflection"))
				beforeSeals := len(sealer.kinds)

				_, err := vf.run(svc, j, 85, j.Version)
				if !errors.Is(err, shared.ErrValidation) {
					t.Fatalf("error = %v; want shared.ErrValidation", err)
				}
				if !strings.Contains(err.Error(), reason) {
					t.Fatalf("error %q does not name reason %q", err, reason)
				}
				if len(sealer.kinds) != beforeSeals {
					t.Fatalf("sealed %v; want no verdict link (proposal only)", sealer.kinds[beforeSeals:])
				}
				if len(store.saved) != 1 || store.saved[0].State != judgment.StateProposed || store.saved[0].Version != 1 {
					t.Fatalf("stored judgment = %+v; want proposed at Version 1", store.saved)
				}
				if len(dast.calls) != 0 {
					t.Fatalf("RecordConfirmedDAST calls = %d; want 0", len(dast.calls))
				}
				if len(reviewer.reviewed) != 1 {
					t.Fatalf("reviewer calls = %d; want 1", len(reviewer.reviewed))
				}
			})
		}
	}
}

// A proof-store lookup error fails closed as a non-validation error, seals nothing,
// leaves the stored state proposed and emits no finding.
func TestVerifyConfirmationProofLookupErrorFailsClosed(t *testing.T) {
	for _, vf := range proofVerifiers {
		t.Run(vf.name, func(t *testing.T) {
			svc, store, sealer, _ := newSvc()
			dast := &fakeDASTRecorder{}
			svc.SetDASTRecorder(dast)
			svc.SetProofReviewer(&fakeProofReviewer{err: errors.New("proof store down")})
			j := proposeDAST(t, svc, dastProofClaim("proof-1", "search_reflection"))
			beforeSeals := len(sealer.kinds)

			_, err := vf.run(svc, j, 85, j.Version)
			if err == nil {
				t.Fatal("want an error from the proof lookup failure")
			}
			if errors.Is(err, shared.ErrValidation) {
				t.Fatalf("lookup error = %v; must not be shared.ErrValidation", err)
			}
			if len(sealer.kinds) != beforeSeals {
				t.Fatalf("sealed %v; want no verdict link", sealer.kinds[beforeSeals:])
			}
			if store.saved[0].State != judgment.StateProposed || store.saved[0].Version != 1 {
				t.Fatalf("stored = %+v; want proposed at Version 1", store.saved[0])
			}
			if len(dast.calls) != 0 {
				t.Fatalf("RecordConfirmedDAST calls = %d; want 0", len(dast.calls))
			}
		})
	}
}

// A refuting verdict on a proposed CapDAST judgment is still allowed when the proof
// is inconsistent, and emits no finding.
func TestVerifyRefutationAllowedWithInconsistentProof(t *testing.T) {
	for _, vf := range proofVerifiers {
		t.Run(vf.name, func(t *testing.T) {
			svc, store, _, _ := newSvc()
			dast := &fakeDASTRecorder{}
			svc.SetDASTRecorder(dast)
			svc.SetProofReviewer(&fakeProofReviewer{reason: dastworkflow.ProofReviewInconsistent})
			j := proposeDAST(t, svc, dastProofClaim("proof-1", "search_reflection"))

			got, err := vf.run(svc, j, 20, j.Version)
			if err != nil {
				t.Fatalf("refute: %v", err)
			}
			if got.State != judgment.StateRefuted || store.saved[0].State != judgment.StateRefuted {
				t.Fatalf("state = %s stored = %s; want refuted", got.State, store.saved[0].State)
			}
			if len(dast.calls) != 0 {
				t.Fatalf("RecordConfirmedDAST calls = %d; want 0", len(dast.calls))
			}
		})
	}
}

// Confirming with a consistent proof (empty reason) succeeds and emits one DAST finding.
func TestVerifyConfirmationAllowedWithConsistentProof(t *testing.T) {
	for _, vf := range proofVerifiers {
		t.Run(vf.name, func(t *testing.T) {
			svc, _, sealer, _ := newSvc()
			dast := &fakeDASTRecorder{}
			svc.SetDASTRecorder(dast)
			svc.SetProofReviewer(&fakeProofReviewer{})
			j := proposeDAST(t, svc, dastProofClaim("proof-1", "search_reflection"))

			got, err := vf.run(svc, j, 85, j.Version)
			if err != nil {
				t.Fatalf("confirm: %v", err)
			}
			if got.State != judgment.StateConfirmed {
				t.Fatalf("state = %s; want confirmed", got.State)
			}
			if len(dast.calls) != 1 {
				t.Fatalf("RecordConfirmedDAST calls = %d; want 1", len(dast.calls))
			}
			if len(sealer.kinds) < 2 || sealer.kinds[1] != VerdictEvidenceKind {
				t.Fatalf("sealed %v; want a verdict link", sealer.kinds)
			}
		})
	}
}

// Re-verifying an already-confirmed legacy CapDAST judgment whose proof is now
// inconsistent or errors fails closed with zero new RecordConfirmedDAST calls, while
// a version mismatch still returns shared.ErrConflict.
func TestReVerifyConfirmedLegacyDASTReviewsProof(t *testing.T) {
	for _, vf := range proofVerifiers {
		t.Run(vf.name, func(t *testing.T) {
			svc, _, _, _ := newSvc()
			dast := &fakeDASTRecorder{}
			reviewer := &fakeProofReviewer{}
			svc.SetDASTRecorder(dast)
			svc.SetProofReviewer(reviewer)
			j := proposeDAST(t, svc, dastProofClaim("proof-1", "search_reflection"))
			confirmed, err := vf.run(svc, j, 85, j.Version)
			if err != nil {
				t.Fatalf("initial confirm: %v", err)
			}
			if len(dast.calls) != 1 {
				t.Fatalf("initial RecordConfirmedDAST calls = %d; want 1", len(dast.calls))
			}

			reviewer.reason = dastworkflow.ProofReviewInconsistent
			if _, err := vf.run(svc, confirmed, 85, confirmed.Version); !errors.Is(err, shared.ErrValidation) {
				t.Fatalf("re-verify inconsistent proof error = %v; want shared.ErrValidation", err)
			}
			if len(dast.calls) != 1 {
				t.Fatalf("RecordConfirmedDAST calls = %d after inconsistent re-verify; want 1", len(dast.calls))
			}

			reviewer.reason = ""
			reviewer.err = errors.New("proof store down")
			if _, err := vf.run(svc, confirmed, 85, confirmed.Version); err == nil || errors.Is(err, shared.ErrValidation) {
				t.Fatalf("re-verify lookup error = %v; want a non-validation error", err)
			}
			if len(dast.calls) != 1 {
				t.Fatalf("RecordConfirmedDAST calls = %d after lookup error; want 1", len(dast.calls))
			}

			reviewer.err = nil
			reviewer.reason = dastworkflow.ProofReviewInconsistent
			if _, err := vf.run(svc, confirmed, 85, confirmed.Version+1); !errors.Is(err, shared.ErrConflict) {
				t.Fatalf("version mismatch error = %v; want shared.ErrConflict", err)
			}
			if len(dast.calls) != 1 {
				t.Fatalf("RecordConfirmedDAST calls = %d after conflict; want 1", len(dast.calls))
			}
		})
	}
}

// End-to-end: a contradictory sealed passive proof is rejected before confirmation
// and remains byte-for-byte unchanged, while an internally consistent passive proof
// and a consistent active proof confirm cleanly. A contradictory active proof is rejected too.
func TestVerifyProofReviewWithRealEvidenceChain(t *testing.T) {
	ctx := context.Background()
	evStore := memory.NewEvidenceStore()
	evAudit := &fakeAudit{}
	evidenceSvc, err := evsvc.NewService(evStore, nil, evAudit, fakeClock{}, &fakeIDs{})
	if err != nil {
		t.Fatalf("evidence service: %v", err)
	}
	evaluator := dastchecks.NewEvaluator()
	reviewer, err := dastworkflow.NewProofReviewer(evidenceSvc, evaluator, dastactive.Verifier{})
	if err != nil {
		t.Fatalf("proof reviewer: %v", err)
	}
	judgmentStore, _, audit := &fakeStore{}, &fakeSealer{}, &fakeAudit{}
	svc, err := NewService(judgmentStore, evidenceSvc, audit, fakeClock{}, &fakeIDs{})
	if err != nil {
		t.Fatalf("analysis service: %v", err)
	}
	dast := &fakeDASTRecorder{}
	svc.SetDASTRecorder(dast)
	svc.SetProofReviewer(reviewer)

	sealProof := func(kind string, content []byte) shared.ID {
		t.Helper()
		ev, err := evidenceSvc.Seal(ctx, "e1", kind, content, "system:dast")
		if err != nil {
			t.Fatalf("seal proof: %v", err)
		}
		return ev.ID
	}
	ledger := func() []evdom.Evidence {
		t.Helper()
		items, err := evStore.ListByEngagement(ctx, "e1")
		if err != nil {
			t.Fatalf("list evidence: %v", err)
		}
		return items
	}

	t.Run("contradictory passive proof is rejected and stays unchanged", func(t *testing.T) {
		contradictory := ports.DASTProof{
			CheckID:            "auth-configured-weakness",
			Version:            2,
			NormalizedEndpoint: "https://app.test/login",
			Observation: ports.DASTClosedObservation{
				Method:          "GET",
				Status:          204,
				BodySHA256:      strings.Repeat("a", 64),
				HeadersCaptured: true,
				Signature:       "configured_auth_weakness",
				PredicateTokens: []string{"body:synapse-auth-weakness"},
			},
			Hash: strings.Repeat("b", 64),
		}
		raw, err := json.Marshal(contradictory)
		if err != nil {
			t.Fatal(err)
		}
		proofID := sealProof("dast_scan_proof", raw)
		claim := dastProofClaim(proofID.String(), "sha256_"+contradictory.Hash)
		j := proposeDAST(t, svc, claim)
		before := ledger()
		beforeCalls := len(dast.calls)

		_, err = svc.Verify(ctx, "human:bob", "e1", j.ID, 85, "proposed confirmation", j.Version)
		if !errors.Is(err, shared.ErrValidation) {
			t.Fatalf("verify error = %v; want shared.ErrValidation", err)
		}
		if !strings.Contains(err.Error(), dastworkflow.ProofReviewInconsistent) {
			t.Fatalf("verify error %q does not name %s", err, dastworkflow.ProofReviewInconsistent)
		}
		if len(dast.calls) != beforeCalls {
			t.Fatalf("RecordConfirmedDAST calls = %d; want unchanged at %d", len(dast.calls), beforeCalls)
		}
		if stored := judgmentStore.saved[0]; stored.State != judgment.StateProposed || stored.Version != 1 {
			t.Fatalf("stored = %+v; want proposed at Version 1", stored)
		}
		after := ledger()
		if len(after) != len(before) {
			t.Fatalf("ledger grew from %d to %d links on rejection", len(before), len(after))
		}
		var sealedProof *evdom.Evidence
		for i := range after {
			if after[i].ID == proofID {
				sealedProof = &after[i]
			}
		}
		if sealedProof == nil {
			t.Fatalf("sealed proof %s vanished", proofID)
		}
		if !bytes.Equal(sealedProof.Content, raw) {
			t.Fatalf("sealed proof bytes changed: got %q want %q", sealedProof.Content, raw)
		}
	})

	t.Run("consistent passive proof confirms", func(t *testing.T) {
		findings, err := evaluator.Evaluate([]ports.DASTObservation{{
			Method: "GET", URL: "https://app.test/", Status: 200,
			BodySHA256: strings.Repeat("a", 64), HeadersCaptured: true,
		}}, []string{"security-headers"})
		if err != nil || len(findings) != 1 {
			t.Fatalf("evaluate: findings=%d err=%v", len(findings), err)
		}
		finding := findings[0]
		raw, err := json.Marshal(finding.Proof)
		if err != nil {
			t.Fatal(err)
		}
		proofID := sealProof("dast_scan_proof", raw)
		claim := judgment.DASTClaim{
			CWE: finding.CWE, Location: finding.Endpoint, Rule: finding.CheckID,
			Source: "first_party", Fingerprint: "sha256_" + finding.Proof.Hash, ProofEvidenceID: proofID.String(),
		}
		j := proposeDAST(t, svc, claim)
		beforeCalls := len(dast.calls)

		got, err := svc.Verify(ctx, "human:bob", "e1", j.ID, 85, "consistent proof", j.Version)
		if err != nil {
			t.Fatalf("verify consistent passive proof: %v", err)
		}
		if got.State != judgment.StateConfirmed {
			t.Fatalf("state = %s; want confirmed", got.State)
		}
		if len(dast.calls) != beforeCalls+1 {
			t.Fatalf("RecordConfirmedDAST calls = %d; want %d", len(dast.calls), beforeCalls+1)
		}
	})

	t.Run("active proof confirms", func(t *testing.T) {
		base := &url.URL{Scheme: "https", Host: "app.test"}
		outcome, err := dastactive.Run(ctx, ports.DASTActivePlan{CheckIDs: []string{dastcheck.ActiveXSSReflected}},
			dastactive.Discovery{Points: []dastactive.Point{{Method: "GET", Endpoint: "https://app.test/search", Location: dastactive.LocationQuery, Param: "q", Values: url.Values{"q": {"tea"}}}}},
			func(_ context.Context, r dastactive.Request) (dastactive.Response, error) {
				u, err := url.Parse(r.URL)
				if err != nil {
					return dastactive.Response{}, err
				}
				return dastactive.Response{Status: 200, Header: http.Header{"Content-Type": {"text/html"}}, Body: []byte("<p>" + u.Query().Get("q") + "</p>")}, nil
			}, dastactive.Options{Base: base, Redact: func(s string) string { return s }})
		if err != nil || len(outcome.Proofs) != 1 {
			t.Fatalf("active run: proofs=%d err=%v", len(outcome.Proofs), err)
		}
		proof := outcome.Proofs[0]
		propose := func(proof ports.DASTActiveProof) judgment.Judgment {
			raw, err := json.Marshal(proof)
			if err != nil {
				t.Fatal(err)
			}
			return proposeDAST(t, svc, dastProofClaim(sealProof("dast_active_proof", raw).String(),
				dastcheck.ActiveFingerprint(proof.CheckID, proof.Method, proof.Endpoint, proof.Location, proof.Parameter)))
		}
		contradictory := proof
		contradictory.Exchanges = slices.Clone(proof.Exchanges)
		contradictory.Exchanges[0].BodyBytes = 0
		contradictory.Hash = dastactive.ProofHash(contradictory)
		refused := propose(contradictory)
		beforeCalls := len(dast.calls)
		if _, err := svc.Verify(ctx, "human:bob", "e1", refused.ID, 85, "looks real", refused.Version); !errors.Is(err, shared.ErrValidation) || !strings.Contains(err.Error(), dastworkflow.ProofReviewInconsistent) {
			t.Fatalf("contradictory active proof: err = %v; want %s", err, dastworkflow.ProofReviewInconsistent)
		}
		if len(dast.calls) != beforeCalls {
			t.Fatal("contradictory active proof emitted a finding")
		}
		j := propose(proof)

		got, err := svc.Verify(ctx, "human:bob", "e1", j.ID, 85, "active proof observed", j.Version)
		if err != nil {
			t.Fatalf("verify active proof: %v", err)
		}
		if got.State != judgment.StateConfirmed {
			t.Fatalf("state = %s; want confirmed", got.State)
		}
		if len(dast.calls) != beforeCalls+1 {
			t.Fatalf("RecordConfirmedDAST calls = %d; want %d", len(dast.calls), beforeCalls+1)
		}
	})
}

// The proof review covers DAST judgments only: a runtime-confirmed CapSAST judgment is confirmed and
// emitted without consulting it.
func TestVerifyDoesNotReviewProofForOtherCapabilities(t *testing.T) {
	svc, _, _, _ := newSvc()
	dast := &fakeDASTRecorder{}
	reviewer := &fakeProofReviewer{reason: dastworkflow.ProofReviewInconsistent}
	svc.SetDASTRecorder(dast)
	svc.SetProofReviewer(reviewer)
	j, err := svc.Propose(context.Background(), "system:taint-scan", "e1", judgment.CapSAST, judgment.SubjectDataFlow, "flow1", sastClaim())
	if err != nil {
		t.Fatal(err)
	}
	got, err := svc.VerifyRuntime(context.Background(), "human:bob", "e1", j.ID, 85, "runtime proof", j.Version)
	if err != nil || got.State != judgment.StateConfirmed || len(dast.calls) != 1 || len(reviewer.reviewed) != 0 {
		t.Fatalf("state=%s findings=%d reviews=%d err=%v; want confirmed, 1, 0, nil", got.State, len(dast.calls), len(reviewer.reviewed), err)
	}
}

// Without a proof reviewer a DAST judgment is not confirmed: nothing is sealed, stored or emitted.
func TestVerifyConfirmationNeedsAProofReviewer(t *testing.T) {
	for _, vf := range proofVerifiers {
		t.Run(vf.name, func(t *testing.T) {
			svc, store, sealer, _ := newSvc()
			dast := &fakeDASTRecorder{}
			svc.SetDASTRecorder(dast)
			j := proposeDAST(t, svc, dastProofClaim("proof-1", "search_reflection"))
			beforeSeals := len(sealer.kinds)

			_, err := vf.run(svc, j, 85, j.Version)
			if err == nil || errors.Is(err, shared.ErrValidation) {
				t.Fatalf("error = %v; want a non-validation error", err)
			}
			if len(sealer.kinds) != beforeSeals || store.saved[0].State != judgment.StateProposed || len(dast.calls) != 0 {
				t.Fatalf("seals=%v stored=%+v findings=%d; want no change", sealer.kinds, store.saved[0], len(dast.calls))
			}
		})
	}
}

// A stale version is a conflict even when the proof would be rejected, and seals no verdict.
func TestVerifyStaleVersionConflictsBeforeProofReview(t *testing.T) {
	for _, vf := range proofVerifiers {
		t.Run(vf.name, func(t *testing.T) {
			svc, _, sealer, _ := newSvc()
			reviewer := &fakeProofReviewer{reason: dastworkflow.ProofReviewInconsistent}
			svc.SetProofReviewer(reviewer)
			j := proposeDAST(t, svc, dastProofClaim("proof-1", "search_reflection"))
			beforeSeals := len(sealer.kinds)

			if _, err := vf.run(svc, j, 85, j.Version+1); !errors.Is(err, shared.ErrConflict) {
				t.Fatalf("error = %v; want shared.ErrConflict", err)
			}
			if len(sealer.kinds) != beforeSeals || len(reviewer.reviewed) != 0 {
				t.Fatalf("seals=%v reviews=%d; want none", sealer.kinds[beforeSeals:], len(reviewer.reviewed))
			}
		})
	}
}
