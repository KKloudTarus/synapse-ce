package dastworkflow

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/agent"
	"github.com/KKloudTarus/synapse-ce/internal/domain/dastcheck"
	"github.com/KKloudTarus/synapse-ce/internal/domain/judgment"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/dastchecks"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/dastcrawl"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

// The panel mirrors the archived document fixture: one labeled source map and three ordinary public
// documents whose bodies happen to contain "source" or "private". Bodies are sanitized stand-ins.
func TestRunScanConfirmsOnlyArtifactClaimsWithStructuralEvidence(t *testing.T) {
	type label struct {
		path      string
		body      string
		support   dastcheck.ClaimSupport
		structure string
		confirmed bool
	}
	panel := []label{
		{"/assets/app.js.map", `{"version":3,"sources":["src/app.ts"],"mappings":"AAAA"}`, dastcheck.SupportStructural, dastcheck.StructureSourceMapDocument, true},
		{"/.well-known/security.txt", "Contact: mailto:security@example.test\nPolicy: https://example.test/open-source-policy", dastcheck.SupportUnverified, "", false},
		{"/.well-known/openid-configuration", `{"issuer":"https://example.test","token_endpoint_auth_methods_supported":["private_key_jwt"]}`, dastcheck.SupportUnverified, "", false},
		{"/.well-known/assetlinks.json", `[{"target":{"namespace":"web","site":"https://example.test/source"}}]`, dastcheck.SupportUnverified, "", false},
	}
	wf, store := workflowForTest(t, &fakeRunner{}, &fakeApplier{})
	ctx := context.Background()
	config := validScanConfig()
	config.SelectedCheckIDs = []string{"sensitive-public-artifact"}
	var observations []ports.DASTObservation
	for _, l := range panel {
		observations = append(observations, ports.DASTObservation{
			Method: "GET", URL: config.Target + l.path, Status: 200,
			BodyExcerpt: l.body, BodySHA256: fmt.Sprintf("%x", sha256.Sum256([]byte(l.body))),
		})
	}
	session := &fakeScanSession{result: dastcrawl.Result{Observations: observations}}
	evaluator := dastchecks.NewEvaluator()
	judgments := &fakeScanJudgments{}
	verifier := &fakeScanVerifier{}
	if err := wf.SetScan(session, "synapse-dast-helper", wf.evidence, evaluator, evaluator, judgments, verifier, DefaultScanCeilings()); err != nil {
		t.Fatal(err)
	}
	proposal, err := wf.ProposeScan(ctx, "alice", "eng-1", config)
	if err != nil {
		t.Fatalf("propose: %v", err)
	}
	if err := store.Decide(ctx, agent.ApprovalDecision{ActionID: proposal.Action.ID, State: agent.ApprovalApproved, DecidedBy: "bob", DecidedAt: time.Unix(1_700_100_000, 0)}); err != nil {
		t.Fatal(err)
	}
	result, err := wf.RunScan(ctx, "alice", "eng-1", proposal.Action.ID, config)
	if err != nil {
		t.Fatalf("RunScan: %v", err)
	}

	// Every original record survives: one sealed proof and one judgment per observation.
	if len(result.Proofs) != len(panel) || len(judgments.proposed) != len(panel) || len(result.Claims) != len(panel) {
		t.Fatalf("proofs=%d judgments=%d claims=%d, want %d each", len(result.Proofs), len(judgments.proposed), len(result.Claims), len(panel))
	}
	// Only the structurally supported claim reaches the verifier.
	if len(verifier.results) != 1 {
		t.Fatalf("verdicts=%d, want 1 (the source map only)", len(verifier.results))
	}
	if !strings.Contains(verifier.results[0].Rationale, "structural_evidence="+dastcheck.StructureSourceMapDocument) {
		t.Fatalf("confirmed rationale does not name its structural evidence: %q", verifier.results[0].Rationale)
	}
	byEndpoint := map[string]ScanClaim{}
	for _, c := range result.Claims {
		byEndpoint[c.Endpoint] = c
	}
	confirmed := 0
	for _, l := range panel {
		c, ok := byEndpoint[config.Target+l.path]
		if !ok {
			t.Fatalf("no claim for %s", l.path)
		}
		if c.Support != l.support || c.StructuralEvidence != l.structure || c.Confirmed != l.confirmed {
			t.Fatalf("%s: support=%q structure=%q confirmed=%v, want %q %q %v", l.path, c.Support, c.StructuralEvidence, c.Confirmed, l.support, l.structure, l.confirmed)
		}
		if c.ProofEvidenceID == "" || c.JudgmentID == "" || c.ProofHash == "" {
			t.Fatalf("%s: claim lost its evidence reference: %+v", l.path, c)
		}
		if c.Confirmed {
			confirmed++
			if verifier.results[0].JudgmentID.String() != c.JudgmentID {
				t.Fatalf("verdict judgment %s, confirmed claim judgment %s", verifier.results[0].JudgmentID, c.JudgmentID)
			}
		}
	}
	if confirmed != 1 {
		t.Fatalf("confirmed claims=%d, want 1", confirmed)
	}
	// Each proposed judgment keeps a pointer to its sealed proof, so the unverified claims remain
	// reviewable.
	for _, j := range judgments.proposed {
		claim, ok := j.Claim.(judgment.DASTClaim)
		if !ok || claim.ProofEvidenceID == "" {
			t.Fatalf("judgment %s lost its proof reference: %+v", j.ID, j.Claim)
		}
	}
	// The eligibility record carries no response content.
	raw, err := json.Marshal(result.Claims)
	if err != nil {
		t.Fatal(err)
	}
	for _, l := range panel {
		for _, fragment := range []string{"private_key_jwt", "mailto:", "open-source-policy", "src/app.ts", "namespace"} {
			if strings.Contains(l.body, fragment) && strings.Contains(string(raw), fragment) {
				t.Fatalf("claims expose response content %q: %s", fragment, raw)
			}
		}
	}
}
