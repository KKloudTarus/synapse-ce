package dastworkflow

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/agent"
	"github.com/KKloudTarus/synapse-ce/internal/domain/dastcheck"
	"github.com/KKloudTarus/synapse-ce/internal/domain/dastsession"
	"github.com/KKloudTarus/synapse-ce/internal/domain/engagement"
	evdom "github.com/KKloudTarus/synapse-ce/internal/domain/evidence"
	"github.com/KKloudTarus/synapse-ce/internal/domain/judgment"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/dastactive"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/persistence/memory"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/approval"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/dastcrawl"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/dastrunner"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/evidence"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/execution"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/safety"
)

type movingClock struct{ now atomic.Pointer[time.Time] }

func (c *movingClock) Now() time.Time          { return *c.now.Load() }
func (c *movingClock) set(t time.Time)         { c.now.Store(&t) }
func (c *movingClock) advance(d time.Duration) { c.set(c.Now().Add(d)) }

type fakeActiveSession struct {
	crawl   dastcrawl.Result
	outcome ports.DASTActiveOutcome
	calls   int
	plan    ports.DASTActivePlan
	admit   safety.AdmittedAction
}

func (f *fakeActiveSession) CrawlAndProbe(_ context.Context, admitted safety.AdmittedAction, _, _ string, _ dastsession.Config, _ dastcrawl.Input, _ dastcrawl.Limits, _, _ int, plan ports.DASTActivePlan) (dastcrawl.Result, ports.DASTActiveOutcome, error) {
	f.calls++
	f.plan, f.admit = plan, admitted
	return f.crawl, f.outcome, nil
}

type activeHarness struct {
	wf        *Service
	store     *memory.ApprovalStore
	clock     *movingClock
	session   *fakeActiveSession
	passive   *fakeScanSession
	judgments *fakeScanJudgments
	verifier  *fakeScanVerifier
	ev        *evidence.Service
}

func newActiveHarness(t *testing.T, enable bool) *activeHarness {
	t.Helper()
	return newActiveHarnessWith(t, enable, engagement.RoE{})
}

func newActiveHarnessWith(t *testing.T, enable bool, roe engagement.RoE) *activeHarness {
	t.Helper()
	now := time.Unix(1_700_100_000, 0).UTC()
	clock := &movingClock{}
	clock.set(now)
	eng, _ := engagement.New("eng-1", "", "Acme", "Acme", now)
	eng.Status = engagement.StatusActive
	from, to := now.Add(-time.Hour), now.Add(time.Hour)
	_ = eng.SetAuthorizationWindow(&from, &to, "UTC", now)
	eng.Scope = engagement.Scope{InScope: []engagement.Target{{Kind: engagement.TargetURL, Value: "https://scan.example.test/"}}}
	eng.RoE = roe
	repo := memory.NewEngagementRepository()
	if err := repo.Create(context.Background(), eng); err != nil {
		t.Fatal(err)
	}
	ids := &seqIDs{}
	guard, err := execution.NewGuard(repo, clock, fakeAudit{})
	if err != nil {
		t.Fatal(err)
	}
	store := memory.NewApprovalStore()
	// ModeAuto approves everything it may; RiskIntrusive is never among them.
	approvals, err := approval.NewService(store, fakeAudit{}, clock, agent.ModeAuto, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	ev, err := evidence.NewService(memory.NewEvidenceStore(), nil, fakeAudit{}, clock, ids)
	if err != nil {
		t.Fatal(err)
	}
	gate, err := safety.NewGate(guard, approvals, ev)
	if err != nil {
		t.Fatal(err)
	}
	dr, err := dastrunner.NewService(&fakeRunner{}, ev, &fakeApplier{}, "curl", time.Second, 4096)
	if err != nil {
		t.Fatal(err)
	}
	wf, err := NewService(gate, approvals, store, dr, ev, clock, ids)
	if err != nil {
		t.Fatal(err)
	}
	h := &activeHarness{wf: wf, store: store, clock: clock, session: &fakeActiveSession{}, passive: &fakeScanSession{}, judgments: &fakeScanJudgments{}, verifier: &fakeScanVerifier{}, ev: ev}
	evaluator := &fakeScanEvaluator{}
	if err := wf.SetScan(h.passive, "synapse-dast-helper", ev, evaluator, evaluator, h.judgments, h.verifier, DefaultScanCeilings()); err != nil {
		t.Fatal(err)
	}
	if enable {
		if err := wf.SetActiveChecks(h.session, dastactive.Verifier{}); err != nil {
			t.Fatal(err)
		}
	}
	return h
}

func activeScanConfig() ScanConfig {
	c := validScanConfig()
	c.Active = &ports.DASTActivePlan{CheckIDs: []string{dastcheck.ActiveXSSReflected, dastcheck.ActiveSQLiError}, MaxRequests: 50, MaxRequestsPerParameter: 8}
	return c
}

// xssProof is a well-formed proof for the in-scope target, hashed with the production hash.
func xssProof(endpoint string) ports.DASTActiveProof {
	marker := "syn0badc0de0001"
	payload := `'"><sx` + marker + `>`
	p := ports.DASTActiveProof{CheckID: dastcheck.ActiveXSSReflected, Version: dastactive.ProofVersion, Method: "GET", Endpoint: endpoint,
		Location: dastactive.LocationQuery, Parameter: "q", Marker: marker, Signature: "html_element",
		Exchanges: []ports.DASTActiveExchange{{Role: dastactive.RolePayload, Payload: payload, Method: "GET",
			URL: endpoint + "?" + url.Values{"q": {payload}, "page": {"[REDACTED]"}}.Encode(), Status: 200, ContentType: "text/html",
			BodySHA256: strings.Repeat("a", 64), BodyBytes: 120, Excerpt: "<p>Results for '\"><sx" + marker + "></p>"}}}
	p.Hash = dastactive.ProofHash(p)
	return p
}

func (h *activeHarness) approve(t *testing.T, config ScanConfig) shared.ID {
	t.Helper()
	proposal, err := h.wf.ProposeScan(context.Background(), "alice", "eng-1", config)
	if err != nil {
		t.Fatalf("propose: %v", err)
	}
	if _, err := h.wf.Decide(context.Background(), "bob", "eng-1", proposal.Action.ID, true, "approved active scan"); err != nil {
		t.Fatalf("decide: %v", err)
	}
	return proposal.Action.ID
}

func TestActiveScanProposalNeedsItsOwnHumanApproval(t *testing.T) {
	h := newActiveHarness(t, true)
	proposal, err := h.wf.ProposeScan(context.Background(), "alice", "eng-1", activeScanConfig())
	if err != nil {
		t.Fatal(err)
	}
	if proposal.Action.Tool != ToolActiveScan || proposal.Action.Action != ActionActiveScan || proposal.Action.Risk != agent.RiskIntrusive || proposal.Decision.State != agent.ApprovalPending {
		t.Fatalf("active proposal must be a pending intrusive action even in auto mode: %+v %+v", proposal.Action, proposal.Decision)
	}
	if !strings.Contains(proposal.Action.Rationale, "sqli-error, xss-reflected") || !strings.Contains(proposal.Action.Rationale, "at most 50 requests, 8 per parameter") {
		t.Fatalf("rationale does not tell the approver what will be sent: %q", proposal.Action.Rationale)
	}
	// Pending: the helper must not start.
	if _, err := h.wf.RunScan(context.Background(), "alice", "eng-1", proposal.Action.ID, activeScanConfig()); !errors.Is(err, safety.ErrPendingApproval) {
		t.Fatalf("pending approval ran: %v", err)
	}
	// Denied: the helper must not start.
	if _, err := h.wf.Decide(context.Background(), "bob", "eng-1", proposal.Action.ID, false, "no"); err != nil {
		t.Fatal(err)
	}
	if _, err := h.wf.RunScan(context.Background(), "alice", "eng-1", proposal.Action.ID, activeScanConfig()); !errors.Is(err, shared.ErrForbidden) {
		t.Fatalf("denied approval ran: %v", err)
	}
	if h.session.calls != 0 || h.passive.calls != 0 {
		t.Fatalf("helper started without approval: active=%d passive=%d", h.session.calls, h.passive.calls)
	}
}

func TestActiveScanProposerCannotApproveIt(t *testing.T) {
	h := newActiveHarness(t, true)
	proposal, err := h.wf.ProposeScan(context.Background(), "alice", "eng-1", activeScanConfig())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := h.wf.Decide(context.Background(), "alice", "eng-1", proposal.Action.ID, true, "self"); !errors.Is(err, shared.ErrForbidden) {
		t.Fatalf("self-approval err=%v", err)
	}
	if _, err := h.wf.RunScan(context.Background(), "alice", "eng-1", proposal.Action.ID, activeScanConfig()); !errors.Is(err, safety.ErrPendingApproval) {
		t.Fatalf("self-approved scan ran: %v", err)
	}
	// The proposer may still withdraw it.
	if _, err := h.wf.Decide(context.Background(), "alice", "eng-1", proposal.Action.ID, false, "withdrawn"); err != nil {
		t.Fatalf("self-denial err=%v", err)
	}
	if h.session.calls != 0 {
		t.Fatal("helper started")
	}
}

func TestActiveScanSelfApprovalThroughAnyRouteIsRefusedAtRun(t *testing.T) {
	h := newActiveHarness(t, true)
	proposal, err := h.wf.ProposeScan(context.Background(), "alice", "eng-1", activeScanConfig())
	if err != nil {
		t.Fatal(err)
	}
	// The generic agent approval route reaches the shared approval service without the DAST
	// workflow's Decide check.
	if _, err := h.wf.approvals.Decide(context.Background(), "alice", proposal.Action.ID, true, "self via agent route"); err != nil {
		t.Fatal(err)
	}
	if _, err := h.wf.RunScan(context.Background(), "alice", "eng-1", proposal.Action.ID, activeScanConfig()); !errors.Is(err, shared.ErrForbidden) {
		t.Fatalf("self-approved scan err=%v", err)
	}
	if h.session.calls != 0 {
		t.Fatal("helper started on a self-approval")
	}
}

func TestActiveScanRefusesApprovalsNotProposedAsThisScan(t *testing.T) {
	h := newActiveHarness(t, true)
	config := activeScanConfig()
	actionID := h.approve(t, config)
	p, _, err := h.store.Get(context.Background(), actionID)
	if err != nil {
		t.Fatal(err)
	}
	forged := p
	// A well-formed active session for a different configuration and proposer.
	forged.ID, forged.SessionID = "forged-session", activeSessionID(strings.Repeat("0", 64), "carol")
	if err := h.store.Enqueue(context.Background(), forged); err != nil {
		t.Fatal(err)
	}
	if err := h.store.Decide(context.Background(), agent.ApprovalDecision{ActionID: forged.ID, State: agent.ApprovalApproved, DecidedBy: "bob", DecidedAt: h.clock.Now()}); err != nil {
		t.Fatal(err)
	}
	if _, err := h.wf.RunScan(context.Background(), "alice", "eng-1", forged.ID, config); !errors.Is(err, shared.ErrValidation) {
		t.Fatalf("foreign-session approval err=%v", err)
	}
}

func TestActiveScanRespectsRulesOfEngagementClass(t *testing.T) {
	h := newActiveHarnessWith(t, true, engagement.RoE{AllowedToolClasses: []engagement.ToolClass{"dast"}})
	if _, err := h.wf.ProposeScan(context.Background(), "alice", "eng-1", activeScanConfig()); !errors.Is(err, shared.ErrForbidden) {
		t.Fatalf("RoE allowing only passive DAST admitted an active scan: %v", err)
	}
	if _, err := h.wf.ProposeScan(context.Background(), "alice", "eng-1", validScanConfig()); err != nil {
		t.Fatalf("passive scan refused: %v", err)
	}
}

func TestActiveProofsFromBudgetLimitedCrawlArePromoted(t *testing.T) {
	h := newActiveHarness(t, true)
	h.session.crawl = dastcrawl.Result{Incomplete: true, Reason: "page_or_request_limit"}
	h.session.outcome = ports.DASTActiveOutcome{Requests: 3, Proofs: []ports.DASTActiveProof{xssProof("https://scan.example.test:443/search")}}
	config := activeScanConfig()
	actionID := h.approve(t, config)
	result, err := h.wf.RunScan(context.Background(), "alice", "eng-1", actionID, config)
	if err != nil {
		t.Fatal(err)
	}
	if !result.Incomplete || result.Active == nil || len(result.Active.Findings) != 1 || !result.Active.Findings[0].Confirmed || result.Active.Rejected != 0 {
		t.Fatalf("result=%+v active=%+v", result, result.Active)
	}
	// The passive phase of the same scan stopped with the crawl: it is recorded beside the active
	// outcome, so a report lists both phases.
	items, err := h.ev.List(context.Background(), "eng-1")
	if err != nil {
		t.Fatal(err)
	}
	phases, _ := ReportPhases(items)
	if len(phases) != 2 || phases[0].Phase != "passive" || phases[0].State != "incomplete" || phases[0].Reason != "page_or_request_limit" || phases[1].Phase != "active" {
		t.Fatalf("report phases=%+v", phases)
	}
	if summary, passiveID := sealedActiveSummary(t, items, EvidenceKindStoppedCrawl); summary.PassiveEvidenceID != passiveID {
		t.Fatalf("sealed active summary links %q, want the stopped crawl record %q", summary.PassiveEvidenceID, passiveID)
	}
}

// sealedActiveSummary decodes the one sealed active summary and returns it with the ID of the
// first record of passiveKind.
func sealedActiveSummary(t *testing.T, items []evdom.Evidence, passiveKind string) (ActiveScanResult, shared.ID) {
	t.Helper()
	var summary ActiveScanResult
	var passiveID shared.ID
	summaries := 0
	for _, item := range items {
		switch item.Kind {
		case evidenceKindActiveSet:
			summaries++
			if err := json.Unmarshal(item.Content, &summary); err != nil {
				t.Fatal(err)
			}
		case passiveKind:
			if passiveID == "" {
				passiveID = item.ID
			}
		}
	}
	if summaries != 1 || passiveID == "" {
		t.Fatalf("active summaries=%d %s record=%q", summaries, passiveKind, passiveID)
	}
	return summary, passiveID
}

func TestIncompleteActiveScanSealsOnlyABoundedReason(t *testing.T) {
	h := newActiveHarness(t, true)
	h.session.outcome = ports.DASTActiveOutcome{Incomplete: true, Reason: "stopped at https://scan.example.test/admin?session=fixture", Proofs: []ports.DASTActiveProof{}}
	config := activeScanConfig()
	actionID := h.approve(t, config)
	if _, err := h.wf.RunScan(context.Background(), "alice", "eng-1", actionID, config); err != nil {
		t.Fatal(err)
	}
	items, err := h.ev.List(context.Background(), "eng-1")
	if err != nil {
		t.Fatal(err)
	}
	summary, _ := sealedActiveSummary(t, items, evidenceKindScanProofs)
	if !summary.Incomplete || summary.Reason != ports.ReportDASTReasonUnrecognized {
		t.Fatalf("sealed active summary incomplete=%v reason=%q, want an unrecognized reason", summary.Incomplete, summary.Reason)
	}
}

func TestMalformedProofNamesAreRejectedBeforeSealing(t *testing.T) {
	h := newActiveHarness(t, true)
	bad := xssProof("https://scan.example.test/search")
	bad.Parameter = "q\n<script>"
	bad.Hash = dastactive.ProofHash(bad)
	h.session.outcome = ports.DASTActiveOutcome{Proofs: []ports.DASTActiveProof{bad}}
	config := activeScanConfig()
	actionID := h.approve(t, config)
	result, err := h.wf.RunScan(context.Background(), "alice", "eng-1", actionID, config)
	if err != nil || result.Active.Rejected != 1 || len(h.judgments.proposed) != 0 {
		t.Fatalf("active=%+v judgments=%d err=%v", result.Active, len(h.judgments.proposed), err)
	}
}

func TestUnconfirmedProofRecordsWhy(t *testing.T) {
	h := newActiveHarness(t, true)
	bad := xssProof("https://scan.example.test/search")
	bad.Exchanges[0].ContentType = "application/json"
	bad.Hash = dastactive.ProofHash(bad)
	h.session.outcome = ports.DASTActiveOutcome{Proofs: []ports.DASTActiveProof{bad}}
	config := activeScanConfig()
	actionID := h.approve(t, config)
	result, err := h.wf.RunScan(context.Background(), "alice", "eng-1", actionID, config)
	if err != nil || len(result.Active.Findings) != 1 || result.Active.Findings[0].Confirmed || !strings.Contains(result.Active.Findings[0].VerifyError, "not HTML") {
		t.Fatalf("findings=%+v err=%v", result.Active, err)
	}
}

func TestPassiveDigestUnchanged(t *testing.T) {
	// Golden digest of validScanConfig(), identical to the digest before the active field existed.
	raw, err := validScanConfig().canonical(DefaultScanCeilings())
	if err != nil {
		t.Fatal(err)
	}
	if got := fmt.Sprintf("%x", sha256.Sum256(raw)); got != passiveGoldenDigest {
		t.Fatalf("passive digest=%s want %s", got, passiveGoldenDigest)
	}
}

func TestPassiveApprovalCannotRunActiveScan(t *testing.T) {
	h := newActiveHarness(t, true)
	passive := validScanConfig()
	actionID := h.approve(t, passive)
	if _, err := h.wf.RunScan(context.Background(), "alice", "eng-1", actionID, activeScanConfig()); !errors.Is(err, shared.ErrValidation) {
		t.Fatalf("passive approval ran an active scan: %v", err)
	}
	// The same configuration digest under a passive tool name must not authorize the active path.
	active := activeScanConfig()
	activeID := h.approve(t, active)
	p, _, err := h.store.Get(context.Background(), activeID)
	if err != nil {
		t.Fatal(err)
	}
	forged := p
	forged.ID, forged.Tool, forged.Action = "forged-1", ToolAuthenticatedScan, ActionAuthenticatedScan
	if err := h.store.Enqueue(context.Background(), forged); err != nil {
		t.Fatal(err)
	}
	if err := h.store.Decide(context.Background(), agent.ApprovalDecision{ActionID: forged.ID, State: agent.ApprovalApproved, DecidedBy: "bob", DecidedAt: h.clock.Now()}); err != nil {
		t.Fatal(err)
	}
	if _, err := h.wf.RunScan(context.Background(), "alice", "eng-1", forged.ID, active); !errors.Is(err, shared.ErrValidation) {
		t.Fatalf("relabelled approval ran an active scan: %v", err)
	}
	if h.session.calls != 0 {
		t.Fatal("active helper started")
	}
}

func TestActiveScanRefusedOutsideScopeAndWindow(t *testing.T) {
	t.Run("out of scope target", func(t *testing.T) {
		h := newActiveHarness(t, true)
		config := activeScanConfig()
		config.Target, config.Crawler.Target = "https://foreign.example.test", "https://foreign.example.test"
		if _, err := h.wf.ProposeScan(context.Background(), "alice", "eng-1", config); !errors.Is(err, shared.ErrForbidden) {
			t.Fatalf("out-of-scope proposal err=%v", err)
		}
		if h.session.calls != 0 {
			t.Fatal("helper started for an out-of-scope target")
		}
	})
	t.Run("expired window", func(t *testing.T) {
		h := newActiveHarness(t, true)
		actionID := h.approve(t, activeScanConfig())
		h.clock.advance(2 * time.Hour)
		if _, err := h.wf.RunScan(context.Background(), "alice", "eng-1", actionID, activeScanConfig()); !errors.Is(err, shared.ErrForbidden) {
			t.Fatalf("expired window err=%v", err)
		}
		if h.session.calls != 0 {
			t.Fatal("helper started after the authorization window closed")
		}
	})
}

func TestActiveScanUnavailableUnlessComposed(t *testing.T) {
	h := newActiveHarness(t, false)
	if _, err := h.wf.ProposeScan(context.Background(), "alice", "eng-1", activeScanConfig()); !errors.Is(err, ErrActiveUnavailable) || !errors.Is(err, shared.ErrForbidden) {
		t.Fatalf("propose err=%v", err)
	}
	if _, err := h.wf.RunScan(context.Background(), "alice", "eng-1", "any", activeScanConfig()); !errors.Is(err, ErrActiveUnavailable) {
		t.Fatalf("run err=%v", err)
	}
	if err := h.wf.SetActiveChecks(nil, dastactive.Verifier{}); !errors.Is(err, shared.ErrValidation) {
		t.Fatalf("nil session accepted: %v", err)
	}
}

func TestActiveScanSealsProposesAndConfirmsWithDistinctVerifier(t *testing.T) {
	h := newActiveHarness(t, true)
	good := xssProof("https://scan.example.test/search")
	tampered := xssProof("https://scan.example.test/other")
	tampered.Exchanges[0].Excerpt = "<p>escaped &lt;sx" + tampered.Marker + "&gt;</p>"
	credentialed := xssProof("https://scan.example.test/creds")
	credentialed.Exchanges[0].Excerpt += ` see https://admin:hunter2@scan.example.test/`
	credentialed.Hash = dastactive.ProofHash(credentialed)
	foreign := xssProof("https://foreign.example.test/search")
	// A complete outcome has no stop reason, so stray helper text is neither sealed nor returned.
	h.session.outcome = ports.DASTActiveOutcome{Requests: 9, InsertionPoints: 4, Reason: "stray detail from https://scan.example.test/admin", Proofs: []ports.DASTActiveProof{good, tampered, credentialed, foreign}}
	config := activeScanConfig()
	actionID := h.approve(t, config)
	result, err := h.wf.RunScan(context.Background(), "alice", "eng-1", actionID, config)
	if err != nil {
		t.Fatal(err)
	}
	if h.session.calls != 1 || h.session.admit.DecidedBy() != "bob" || h.session.plan.MaxRequests != 50 || h.session.plan.RequestTimeout != ports.DefaultDASTActiveRequestTimeout {
		t.Fatalf("session calls=%d decidedBy=%q plan=%+v", h.session.calls, h.session.admit.DecidedBy(), h.session.plan)
	}
	active := result.Active
	if active == nil || active.Requests != 9 || len(active.Findings) != 2 || active.Rejected != 2 {
		t.Fatalf("active result=%+v", active)
	}
	if !active.Findings[0].Confirmed || active.Findings[1].Confirmed {
		t.Fatalf("confirmation: %+v", active.Findings)
	}
	// Both sealed proofs became proposed judgments by the engine; only the valid one was
	// confirmed, and by a different identity.
	if len(h.judgments.proposed) != 2 || len(h.verifier.results) != 1 {
		t.Fatalf("judgments=%d verdicts=%d", len(h.judgments.proposed), len(h.verifier.results))
	}
	for _, j := range h.judgments.proposed {
		if j.ProposedBy != scanProposerIdentity {
			t.Fatalf("proposer=%q", j.ProposedBy)
		}
	}
	if h.verifier.results[0].Verifier != scanVerifierIdentity || h.verifier.results[0].Verifier == h.judgments.proposed[0].ProposedBy || h.verifier.results[0].JudgmentID != h.judgments.proposed[0].ID {
		t.Fatalf("verifier custody: %+v", h.verifier.results[0])
	}
	claim, ok := h.judgments.proposed[0].Claim.(judgment.DASTClaim)
	if !ok || claim.Rule != dastcheck.ActiveXSSReflected || claim.CWE != "CWE-79" || claim.ProofEvidenceID != active.Findings[0].ProofEvidenceID.String() ||
		claim.Fingerprint != dastcheck.ActiveFingerprint(good.CheckID, good.Method, good.Endpoint, good.Location, good.Parameter) {
		t.Fatalf("claim=%+v", h.judgments.proposed[0].Claim)
	}
	items, err := h.ev.List(context.Background(), "eng-1")
	if err != nil {
		t.Fatal(err)
	}
	kinds := map[string]int{}
	for _, item := range items {
		kinds[item.Kind]++
		if strings.Contains(string(item.Content), "hunter2") {
			t.Fatalf("credential sealed into %s", item.Kind)
		}
	}
	if kinds[evidenceKindActiveProof] != 2 || kinds[evidenceKindActiveSet] != 1 || kinds["agent_admission"] == 0 || kinds["agent_approval_consumed"] != 1 {
		t.Fatalf("evidence kinds=%v", kinds)
	}
	summary, passiveID := sealedActiveSummary(t, items, evidenceKindScanProofs)
	if summary.PassiveEvidenceID != passiveID || summary.Reason != "" || active.Reason != "" {
		t.Fatalf("sealed summary link=%q reason=%q (want %q, no reason); returned reason=%q", summary.PassiveEvidenceID, summary.Reason, passiveID, active.Reason)
	}
	report, err := h.ev.Verify(context.Background(), "eng-1")
	if err != nil || !report.Intact {
		t.Fatalf("evidence chain report=%+v err=%v", report, err)
	}
	// The approval is single-use.
	if _, err := h.wf.RunScan(context.Background(), "alice", "eng-1", actionID, config); !errors.Is(err, shared.ErrForbidden) {
		t.Fatalf("second run err=%v", err)
	}
}

func TestActiveScanConfigCeilings(t *testing.T) {
	h := newActiveHarness(t, true)
	for name, mutate := range map[string]func(*ScanConfig){
		"no checks":       func(c *ScanConfig) { c.Active.CheckIDs = nil },
		"passive id":      func(c *ScanConfig) { c.Active.CheckIDs = []string{"security-headers"} },
		"duplicate":       func(c *ScanConfig) { c.Active.CheckIDs = []string{"xss-reflected", "xss-reflected"} },
		"scan budget":     func(c *ScanConfig) { c.Active.MaxRequests = ports.MaxDASTActiveRequests + 1 },
		"parameter":       func(c *ScanConfig) { c.Active.MaxRequestsPerParameter = ports.MaxDASTActiveRequestsPerParameter + 1 },
		"response cap":    func(c *ScanConfig) { c.Active.MaxResponseBytes = ports.MaxDASTActiveResponseBytes + 1 },
		"request timeout": func(c *ScanConfig) { c.Active.RequestTimeout = ports.MaxDASTActiveRequestTimeout + time.Second },
		"wall clock": func(c *ScanConfig) {
			c.Limits.WallClock = DefaultScanCeilings().Limits.WallClock - time.Minute
			c.Active.WallClock = 5 * time.Minute
		},
	} {
		t.Run(name, func(t *testing.T) {
			config := activeScanConfig()
			mutate(&config)
			if _, err := h.wf.ProposeScan(context.Background(), "alice", "eng-1", config); !errors.Is(err, shared.ErrValidation) {
				t.Fatalf("err=%v", err)
			}
		})
	}
	// Defaults leave room for both phases inside the helper's single process timeout.
	normalized := h.wf.normalizeScanConfig(activeScanConfig())
	if total := normalized.Limits.WallClock + normalized.Active.WallClock; total >= DefaultScanCeilings().Limits.WallClock {
		t.Fatalf("crawl+active=%s leaves no margin", total)
	}
	// A passive configuration's digest does not change because the active field exists.
	if raw, err := validScanConfig().canonical(DefaultScanCeilings()); err != nil || strings.Contains(string(raw), "active") {
		t.Fatalf("passive canonical=%s err=%v", raw, err)
	}
}

// passiveGoldenDigest is the digest with the fixture target scan.example.test. The fixture used an
// IPv4 address before scan targets had to be host names; substituting that address back into the
// same canonical bytes reproduces the earlier golden 7db6cb65d06aa06e40d7164046e227ad093ebdb659342f1ad234d97cec04755b,
// so the passive encoding itself is unchanged.
const passiveGoldenDigest = "a810a2e264dd3944b8b23a539202eafba285680665ae42cbd73afe232cedc7e3"
