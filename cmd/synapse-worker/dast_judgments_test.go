package main

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/domain/judgment"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/dastchecks"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/persistence/memory"
	"github.com/KKloudTarus/synapse-ce/internal/platform/idgen"
	"github.com/KKloudTarus/synapse-ce/internal/testutil/gobinbenchmark"
	dastverifieruc "github.com/KKloudTarus/synapse-ce/internal/usecase/dastverifier"
	evidenceuc "github.com/KKloudTarus/synapse-ce/internal/usecase/evidence"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

type nopOnceAudit struct{ nopAudit }

func (nopOnceAudit) RecordOnce(context.Context, ports.AuditEntry) error { return nil }

type noDASTFindings struct{}

func (noDASTFindings) RecordConfirmedDAST(context.Context, string, judgment.Judgment) error {
	return nil
}

func TestWorkerShowsReviewedDASTFindings(t *testing.T) {
	gobinbenchmark.AssertMainCalls(t, "documentReportService.SetDASTProofs", "dastFindings")
	gobinbenchmark.AssertMainCalls(t, "workflow.SetDASTProofs", "dastFindings")
	gobinbenchmark.AssertMainCalls(t, "ticketuc.NewWorkflow", "postgres.NewFindingRepository(pool)")
	gobinbenchmark.AssertMainCalls(t, "agenttools.New", "shownFindings")
}

// A runtime confirmation on the worker is refused when the sealed passive proof behind the judgment
// contradicts itself, and still applies when that proof is consistent.
func TestWorkerDASTConfirmationReviewsSealedProof(t *testing.T) {
	gobinbenchmark.AssertMainCalls(t, "newDASTJudgmentService", "dastRecorder")
	const eng = shared.ID("eng-1")
	ctx := shared.WithTenant(t.Context(), shared.DefaultTenant)
	audit, clock, ids := nopOnceAudit{}, idgen.SystemClock{}, idgen.RandomID{}
	vault, err := evidenceuc.NewService(memory.NewEvidenceStore(), nil, audit, clock, ids)
	if err != nil {
		t.Fatal(err)
	}
	store := memory.NewJudgmentStore()
	svc, err := newDASTJudgmentService(store, vault, noDASTFindings{}, audit, clock, ids)
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := dastverifieruc.NewService(svc)
	if err != nil {
		t.Fatal(err)
	}
	// Both proofs carry a valid hash. The auth proof claims a header but records no captured headers.
	findings, err := dastchecks.NewEvaluator().Evaluate([]ports.DASTObservation{
		{Method: "GET", URL: "https://app.test/", Status: 200, BodySHA256: strings.Repeat("a", 64), HeadersCaptured: true},
		{Method: "GET", URL: "https://app.test/login", Status: 200, BodySHA256: strings.Repeat("a", 64), Headers: []string{"x-synapse-auth-weakness"}},
	}, []string{"security-headers", "auth-configured-weakness"})
	if err != nil || len(findings) != 2 {
		t.Fatalf("fixture findings=%d err=%v", len(findings), err)
	}
	want := map[string]judgment.State{"security-headers": judgment.StateConfirmed, "auth-configured-weakness": judgment.StateProposed}
	for _, f := range findings {
		raw, err := json.Marshal(f.Proof)
		if err != nil {
			t.Fatal(err)
		}
		proof, err := vault.Seal(ctx, eng, "dast_scan_proof", raw, "system:dast-engine")
		if err != nil {
			t.Fatal(err)
		}
		j, err := svc.Propose(ctx, "system:dast-engine", eng, judgment.CapDAST, judgment.SubjectEngagement, eng, judgment.DASTClaim{
			CWE: f.CWE, Location: f.Endpoint, Rule: f.CheckID, Source: "first_party",
			Fingerprint: "sha256_" + f.Proof.Hash, ProofEvidenceID: proof.ID.String(),
		})
		if err != nil {
			t.Fatal(err)
		}
		_, err = verifier.Apply(ctx, eng, dastverifieruc.Result{
			JudgmentID: j.ID, Verifier: "human:bob", Score: 85, ProofClass: dastverifieruc.ProofClassRuntimeConfirmed,
			Rationale: "safe HTTP verifier probe completed", ExpectedVersion: j.Version,
		})
		if refused := errors.Is(err, shared.ErrValidation); refused != (want[f.CheckID] == judgment.StateProposed) || (err != nil && !refused) {
			t.Fatalf("%s: apply error = %v", f.CheckID, err)
		}
		stored, err := store.ListByEngagement(ctx, eng)
		if err != nil {
			t.Fatal(err)
		}
		if got := stored[len(stored)-1]; got.ID != j.ID || got.State != want[f.CheckID] {
			t.Errorf("%s: stored judgment = %s %s, want %s %s", f.CheckID, got.ID, got.State, j.ID, want[f.CheckID])
		}
	}
}
