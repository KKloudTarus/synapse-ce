package dastworkflow

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/agent"
	"github.com/KKloudTarus/synapse-ce/internal/domain/dastcheck"
	"github.com/KKloudTarus/synapse-ce/internal/domain/dastsession"
	"github.com/KKloudTarus/synapse-ce/internal/domain/dastsurface"
	"github.com/KKloudTarus/synapse-ce/internal/domain/judgment"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/dastchecks"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/dastcrawl"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/safety"
)

func validScanConfig() ScanConfig {
	return ScanConfig{Target: "https://scan.example.test", Crawler: dastcrawl.Input{Target: "https://scan.example.test"}, Session: dastsession.Config{Scheme: dastsession.SchemeBearer, Credentials: []dastsession.CredentialBinding{{Name: "token", Reference: "token"}}, LoginRequest: dastsession.Request{Method: "GET", Path: "/"}, CheckRequest: dastsession.Request{Method: "GET", Path: "/"}, Success: dastsession.SuccessSignal{StatusCode: 200}}}
}

func TestScanConfigCanonicalizesDefaultsAndRejectsSecrets(t *testing.T) {
	canonical, err := validScanConfig().canonical(DefaultScanCeilings())
	if err != nil || len(canonical) == 0 {
		t.Fatalf("canonical=%q err=%v", canonical, err)
	}
	bad := validScanConfig()
	bad.Session.Credentials[0].Reference = "{{secret:token}}"
	if _, err := bad.canonical(DefaultScanCeilings()); !errors.Is(err, shared.ErrValidation) {
		t.Fatalf("secret placeholder err=%v", err)
	}
	for name, mutate := range map[string]func(*ScanConfig){
		"reauth":      func(c *ScanConfig) { c.Session.MaxReauth = DefaultScanCeilings().MaxReauth + 1 },
		"rate":        func(c *ScanConfig) { c.RatePerSec = DefaultScanCeilings().RatePerSec + 1 },
		"concurrency": func(c *ScanConfig) { c.Concurrency = DefaultScanCeilings().Concurrency + 1 },
		"depth":       func(c *ScanConfig) { c.Limits.Depth = DefaultScanCeilings().Limits.Depth + 1 },
		"pages":       func(c *ScanConfig) { c.Limits.Pages = DefaultScanCeilings().Limits.Pages + 1 },
		"requests":    func(c *ScanConfig) { c.Limits.Requests = DefaultScanCeilings().Limits.Requests + 1 },
		"wall clock":  func(c *ScanConfig) { c.Limits.WallClock = DefaultScanCeilings().Limits.WallClock + time.Second },
	} {
		t.Run(name, func(t *testing.T) {
			bad := validScanConfig()
			mutate(&bad)
			if _, err := bad.canonical(DefaultScanCeilings()); !errors.Is(err, shared.ErrValidation) {
				t.Fatalf("canonical err=%v", err)
			}
		})
	}
}

func TestRunScanRequiresMatchingDigest(t *testing.T) {
	wf, _ := workflowForTest(t, &fakeRunner{}, &fakeApplier{})
	if err := wf.SetScan(nil, "", nil, nil, nil, nil, nil, DefaultScanCeilings()); !errors.Is(err, shared.ErrValidation) {
		t.Fatalf("SetScan err=%v", err)
	}
	if _, err := wf.RunScan(context.Background(), "alice", "eng-1", "missing", validScanConfig()); !errors.Is(err, shared.ErrNotFound) {
		t.Fatalf("RunScan err=%v", err)
	}
}

func TestRunScanPromotesOnlyAfterDistinctProofVerification(t *testing.T) {
	wf, store := workflowForTest(t, &fakeRunner{}, &fakeApplier{})
	config := validScanConfig()
	config.Crawler.Seeds = []dastsurface.Request{{Method: "GET", URL: config.Target + "/"}}
	proof := ports.DASTProof{
		CheckID: "security-headers", Version: 1, NormalizedEndpoint: config.Target + "/",
		Observation: ports.DASTClosedObservation{Method: "GET", Status: 200, BodySHA256: strings.Repeat("a", 64), Signature: "missing:strict-transport-security"},
		Hash:        strings.Repeat("b", 64),
	}
	session := &fakeScanSession{result: dastcrawl.Result{Observations: []ports.DASTObservation{{Method: "GET", URL: config.Target + "/", Status: 200}}}}
	evaluator := &fakeScanEvaluator{findings: []ports.DASTFinding{{CheckID: proof.CheckID, CWE: "CWE-693", Version: 1, Endpoint: proof.NormalizedEndpoint, Proof: proof}}}
	judgments := &fakeScanJudgments{}
	verifier := &fakeScanVerifier{}
	if err := wf.SetScan(session, "synapse-dast-helper", wf.evidence, evaluator, evaluator, judgments, verifier, DefaultScanCeilings()); err != nil {
		t.Fatal(err)
	}
	proposal, err := wf.ProposeScan(context.Background(), "alice", "eng-1", config)
	if err != nil && !errors.Is(err, safety.ErrPendingApproval) {
		t.Fatalf("propose: %v", err)
	}
	if err := store.Decide(context.Background(), agent.ApprovalDecision{ActionID: proposal.Action.ID, State: agent.ApprovalApproved, DecidedBy: "bob", DecidedAt: time.Unix(1_700_100_000, 0)}); err != nil {
		t.Fatal(err)
	}
	result, err := wf.RunScan(context.Background(), "alice", "eng-1", proposal.Action.ID, config)
	if err != nil {
		t.Fatalf("RunScan: %v", err)
	}
	if session.calls != 1 || evaluator.calls != 1 || len(judgments.proposed) != 1 || len(verifier.results) != 1 || len(result.Proofs) != 1 {
		t.Fatalf("session=%d proof_checks=%d judgments=%d verdicts=%d proofs=%d", session.calls, evaluator.calls, len(judgments.proposed), len(verifier.results), len(result.Proofs))
	}
	claim, ok := judgments.proposed[0].Claim.(judgment.DASTClaim)
	if !ok || claim.ProofEvidenceID == "" || judgments.proposed[0].ProposedBy == scanVerifierIdentity || verifier.results[0].Verifier != scanVerifierIdentity {
		t.Fatalf("distinct verifier custody failed: judgment=%+v result=%+v", judgments.proposed[0], verifier.results[0])
	}
}

func TestRunScanRejectsProofBeforeJudgmentPromotion(t *testing.T) {
	wf, store := workflowForTest(t, &fakeRunner{}, &fakeApplier{})
	config := validScanConfig()
	proof := ports.DASTProof{CheckID: "security-headers", Version: 1, NormalizedEndpoint: config.Target, Observation: ports.DASTClosedObservation{Method: "GET", Status: 200, BodySHA256: strings.Repeat("a", 64)}, Hash: "bad"}
	session := &fakeScanSession{}
	evaluator := &fakeScanEvaluator{findings: []ports.DASTFinding{{CheckID: proof.CheckID, CWE: "CWE-693", Endpoint: config.Target, Proof: proof}}, verify: shared.ErrValidation}
	judgments := &fakeScanJudgments{}
	verifier := &fakeScanVerifier{}
	if err := wf.SetScan(session, "synapse-dast-helper", wf.evidence, evaluator, evaluator, judgments, verifier, DefaultScanCeilings()); err != nil {
		t.Fatal(err)
	}
	proposal, err := wf.ProposeScan(context.Background(), "alice", "eng-1", config)
	if err != nil && !errors.Is(err, safety.ErrPendingApproval) {
		t.Fatalf("propose: %v", err)
	}
	if err := store.Decide(context.Background(), agent.ApprovalDecision{ActionID: proposal.Action.ID, State: agent.ApprovalApproved, DecidedBy: "bob", DecidedAt: time.Unix(1_700_100_000, 0)}); err != nil {
		t.Fatal(err)
	}
	if _, err := wf.RunScan(context.Background(), "alice", "eng-1", proposal.Action.ID, config); err == nil {
		t.Fatal("invalid proof was accepted")
	}
	if len(judgments.proposed) != 0 || len(verifier.results) != 0 {
		t.Fatalf("invalid proof reached promotion: judgments=%d verdicts=%d", len(judgments.proposed), len(verifier.results))
	}
}

func TestRunScanDoesNotPromoteIncompleteObservations(t *testing.T) {
	wf, store := workflowForTest(t, &fakeRunner{}, &fakeApplier{})
	config := validScanConfig()
	proof := ports.DASTProof{CheckID: "security-headers", Version: 1, NormalizedEndpoint: config.Target, Observation: ports.DASTClosedObservation{Method: "GET", Status: 200, BodySHA256: strings.Repeat("a", 64), Signature: "missing:strict-transport-security"}, Hash: strings.Repeat("b", 64)}
	session := &fakeScanSession{result: dastcrawl.Result{Incomplete: true, Reason: "session_lost", Observations: []ports.DASTObservation{{Method: "GET", URL: config.Target, Status: 200}}}}
	evaluator := &fakeScanEvaluator{findings: []ports.DASTFinding{{CheckID: proof.CheckID, CWE: "CWE-693", Endpoint: config.Target, Proof: proof}}}
	judgments := &fakeScanJudgments{}
	verifier := &fakeScanVerifier{}
	if err := wf.SetScan(session, "synapse-dast-helper", wf.evidence, evaluator, evaluator, judgments, verifier, DefaultScanCeilings()); err != nil {
		t.Fatal(err)
	}
	proposal, err := wf.ProposeScan(context.Background(), "alice", "eng-1", config)
	if err != nil && !errors.Is(err, safety.ErrPendingApproval) {
		t.Fatal(err)
	}
	if proposal.Action.Argv[1] != "run" {
		t.Fatalf("approved argv=%v", proposal.Action.Argv)
	}
	if err := store.Decide(context.Background(), agent.ApprovalDecision{ActionID: proposal.Action.ID, State: agent.ApprovalApproved, DecidedBy: "bob", DecidedAt: time.Unix(1_700_100_000, 0)}); err != nil {
		t.Fatal(err)
	}
	result, err := wf.RunScan(context.Background(), "alice", "eng-1", proposal.Action.ID, config)
	if err != nil || !result.Incomplete || result.Reason != "session_lost" || evaluator.calls != 0 || len(judgments.proposed) != 0 || len(verifier.results) != 0 {
		t.Fatalf("result=%+v evaluator=%d judgments=%d verifier=%d err=%v", result, evaluator.calls, len(judgments.proposed), len(verifier.results), err)
	}
}

func TestRunScanOnlyPromotesServedArtifacts(t *testing.T) {
	const sourceMap = `{"version":3,"sources":["src.js"],"mappings":"AAAA"}`
	for _, tc := range []struct {
		name   string
		status int
		body   string
		proofs int
	}{
		{"empty response", 200, "", 0},
		{"not served", 404, sourceMap, 0},
		{"served source map", 200, sourceMap, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			wf, store := workflowForTest(t, &fakeRunner{}, &fakeApplier{})
			ctx := context.Background()
			config := validScanConfig()
			config.SelectedCheckIDs = []string{"sensitive-public-artifact"}
			session := &fakeScanSession{result: dastcrawl.Result{Observations: []ports.DASTObservation{{
				Method: "GET", URL: config.Target + "/app.js.map", Status: tc.status,
				BodyExcerpt: tc.body, BodySHA256: fmt.Sprintf("%x", sha256.Sum256([]byte(tc.body))),
			}}}}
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
			if err != nil || len(result.Proofs) != tc.proofs || len(judgments.proposed) != tc.proofs || len(verifier.results) != tc.proofs {
				t.Fatalf("result=%+v judgments=%d verdicts=%d err=%v", result, len(judgments.proposed), len(verifier.results), err)
			}
			if tc.proofs == 1 && result.Proofs[0].Version != 3 {
				t.Fatalf("new artifact proof version = %d, want 3", result.Proofs[0].Version)
			}
		})
	}
}

func TestRunScanSealsApprovalConsumption(t *testing.T) {
	wf, store := workflowForTest(t, &fakeRunner{}, &fakeApplier{})
	config := validScanConfig()
	evaluator := &fakeScanEvaluator{}
	if err := wf.SetScan(&fakeScanSession{}, "synapse-dast-helper", wf.evidence, evaluator, evaluator, &fakeScanJudgments{}, &fakeScanVerifier{}, DefaultScanCeilings()); err != nil {
		t.Fatal(err)
	}
	proposal, err := wf.ProposeScan(context.Background(), "alice", "eng-1", config)
	if err != nil && !errors.Is(err, safety.ErrPendingApproval) {
		t.Fatal(err)
	}
	if err := store.Decide(context.Background(), agent.ApprovalDecision{ActionID: proposal.Action.ID, State: agent.ApprovalApproved, DecidedBy: "bob", DecidedAt: time.Unix(1_700_100_000, 0)}); err != nil {
		t.Fatal(err)
	}
	if _, err := wf.RunScan(context.Background(), "alice", "eng-1", proposal.Action.ID, config); err != nil {
		t.Fatal(err)
	}
	items, err := wf.evidence.List(context.Background(), "eng-1")
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, item := range items {
		if item.Kind == "agent_approval_consumed" && item.CreatedBy == "alice" && strings.Contains(string(item.Content), proposal.Action.ID.String()) {
			found = true
		}
	}
	if !found {
		t.Fatalf("approval consumption evidence missing: %+v", items)
	}
	if _, err := wf.RunScan(context.Background(), "alice", "eng-1", proposal.Action.ID, config); !errors.Is(err, shared.ErrForbidden) {
		t.Fatalf("second run err=%v", err)
	}
	items, err = wf.evidence.List(context.Background(), "eng-1")
	if err != nil {
		t.Fatal(err)
	}
	records := 0
	for _, item := range items {
		if item.Kind == "agent_approval_consumed" && strings.Contains(string(item.Content), proposal.Action.ID.String()) {
			records++
		}
	}
	if records != 1 {
		t.Fatalf("consumption records=%d want=1", records)
	}
}

// TestRunScanSealsPolicyStatusWithoutHeaderValues records /b twice, once weak and once supported, in
// both orders: the sealed entry for /b must be weak either way.
func TestRunScanSealsPolicyStatusWithoutHeaderValues(t *testing.T) {
	for _, weakFirst := range []bool{true, false} {
		t.Run(fmt.Sprintf("weak first %v", weakFirst), func(t *testing.T) {
			runScanSealsPolicyStatus(t, weakFirst)
		})
	}
}

func runScanSealsPolicyStatus(t *testing.T, weakFirst bool) {
	wf, store := workflowForTest(t, &fakeRunner{}, &fakeApplier{})
	ctx := context.Background()
	config := validScanConfig()
	weak := ports.DASTObservation{Method: "GET", URL: config.Target + "/b?token=inert-query", Status: 200, HeadersCaptured: true,
		Headers: []string{"Strict-Transport-Security: disabled", "Set-Cookie: secure;httponly;samesite=none"}}
	supported := ports.DASTObservation{Method: "GET", URL: config.Target + "/b", Status: 200, HeadersCaptured: true,
		Headers: []string{"Strict-Transport-Security: valid", "Set-Cookie: secure;httponly;samesite=lax"}}
	pair := []ports.DASTObservation{supported, weak}
	if weakFirst {
		pair = []ports.DASTObservation{weak, supported}
	}
	session := &fakeScanSession{result: dastcrawl.Result{Observations: append(pair,
		ports.DASTObservation{Method: "GET", URL: config.Target + "/a", Status: 200})}}
	evaluator := &fakeScanEvaluator{}
	if err := wf.SetScan(session, "synapse-dast-helper", wf.evidence, evaluator, evaluator, &fakeScanJudgments{}, &fakeScanVerifier{}, DefaultScanCeilings()); err != nil {
		t.Fatal(err)
	}
	proposal, err := wf.ProposeScan(ctx, "alice", "eng-1", config)
	if err != nil && !errors.Is(err, safety.ErrPendingApproval) {
		t.Fatal(err)
	}
	if err := store.Decide(ctx, agent.ApprovalDecision{ActionID: proposal.Action.ID, State: agent.ApprovalApproved, DecidedBy: "bob", DecidedAt: time.Unix(1_700_100_000, 0)}); err != nil {
		t.Fatal(err)
	}
	result, err := wf.RunScan(ctx, "alice", "eng-1", proposal.Action.ID, config)
	if err != nil {
		t.Fatal(err)
	}
	want := []dastcheck.PolicyStatus{
		{Endpoint: config.Target + "/a", HSTS: dastcheck.PolicyNotCaptured, Cookies: dastcheck.PolicyNotCaptured},
		{Endpoint: config.Target + "/b", HSTS: dastcheck.PolicyWeak, Cookies: dastcheck.PolicyWeak, CookieStates: map[dastcheck.PolicyState]int{dastcheck.PolicyWeak: 1, dastcheck.PolicySupported: 1}},
	}
	if !reflect.DeepEqual(result.PolicyStatus, want) {
		t.Fatalf("policy status = %+v, want %+v", result.PolicyStatus, want)
	}
	items, err := wf.evidence.List(ctx, "eng-1")
	if err != nil {
		t.Fatal(err)
	}
	sealed := 0
	for _, item := range items {
		if item.Kind != "dast_policy_status" {
			continue
		}
		sealed++
		var stored []dastcheck.PolicyStatus
		if err := json.Unmarshal(item.Content, &stored); err != nil || !reflect.DeepEqual(stored, want) {
			t.Fatalf("sealed policy status = %s err=%v", item.Content, err)
		}
		if strings.Contains(string(item.Content), "inert-query") {
			t.Fatalf("sealed policy status kept a query value: %s", item.Content)
		}
	}
	if sealed != 1 {
		t.Fatalf("sealed policy status records = %d, want 1", sealed)
	}
}
