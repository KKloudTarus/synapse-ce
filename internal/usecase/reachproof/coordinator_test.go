package reachproof

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/KKloudTarus/synapse-ce/internal/domain/judgment"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/domain/verdict"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/reachability"
)

// --- fakes ---

type fakeAnalyzer struct {
	res           []reachability.Result
	err           error
	noEntrypoints bool
	blind         []string // analysis-wide blind constructs (EPIC #1042 #1065)
	complete      bool     // the source scan read every file
}

func TestPythonTier2UsesDistinctSemanticProofActors(t *testing.T) {
	proposer, verifier, label := actorsFor(judgment.Tier2, LanguagePython)
	if proposer != judgment.ProofActorPySemanticScan || verifier != judgment.ProofActorPySemanticEngine {
		t.Fatalf("python tier-2 actors = (%q,%q)", proposer, verifier)
	}
	if label != "tier-2 python semantic call-graph proof" {
		t.Fatalf("python tier-2 label = %q", label)
	}
	goProposer, goVerifier, _ := actorsForTier(judgment.Tier2)
	if goProposer != judgment.ProofActorCallgraphScan || goVerifier != judgment.ProofActorCallgraphEngine {
		t.Fatalf("default Go callgraph actors changed = (%q,%q)", goProposer, goVerifier)
	}
}

func (f fakeAnalyzer) Analyze(context.Context, string, []string) (*reachability.Analysis, error) {
	if f.err != nil {
		return nil, f.err
	}
	entry := []string{"app.main"}
	if f.noEntrypoints {
		entry = nil
	}
	return &reachability.Analysis{Results: f.res, Entrypoints: entry, BlindConstructs: f.blind, SourceComplete: f.complete}, nil
}

type proposeCall struct {
	proposer  string
	subjectID shared.ID
	claim     judgment.ReachabilityClaim
}
type verifyCall struct {
	verifier  string
	score     int
	rationale string
}

type fakeRecorder struct {
	prior    []judgment.Judgment
	proposes []proposeCall
	verifies []verifyCall
	nextID   int
}

func (r *fakeRecorder) Propose(_ context.Context, proposer string, _ shared.ID, _ judgment.Capability, _ judgment.SubjectKind, subjectID shared.ID, claim judgment.Claim) (judgment.Judgment, error) {
	rc, _ := claim.(judgment.ReachabilityClaim)
	r.proposes = append(r.proposes, proposeCall{proposer: proposer, subjectID: subjectID, claim: rc})
	r.nextID++
	return judgment.Judgment{ID: shared.ID(string(rune('a' + r.nextID))), Version: 1, ProposedBy: proposer, SubjectID: subjectID, Claim: rc}, nil
}

func (r *fakeRecorder) Verify(_ context.Context, verifier string, _, _ shared.ID, score int, rationale string, _ int) (judgment.Judgment, error) {
	r.verifies = append(r.verifies, verifyCall{verifier: verifier, score: score, rationale: rationale})
	return judgment.Judgment{}, nil
}

func (r *fakeRecorder) List(context.Context, shared.ID) ([]judgment.Judgment, error) {
	return r.prior, nil
}

type fakeAudit struct{ actions []string }

func (a *fakeAudit) Record(_ context.Context, e ports.AuditEntry) error {
	a.actions = append(a.actions, e.Action)
	return nil
}

func newCoord(t *testing.T, a analyzer, r recorder) *Coordinator {
	t.Helper()
	c, err := NewCoordinator(a, r, &fakeAudit{}, fakeClock{})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

type fakeClock struct{}

func (fakeClock) Now() time.Time { return time.Unix(1_000_000, 0).UTC() }

// --- tests ---

// TestRecordReachableMintsConfirmedTier2 (C1/C2): a reachable result mints a Tier-2 judgment via
// propose(scan) -> verify(engine) – two DISTINCT reserved non-agent identities, score = deterministic
// proof score, rationale = the proof path.
func TestRecordReachableMintsConfirmedTier2(t *testing.T) {
	rec := &fakeRecorder{}
	c := newCoord(t, fakeAnalyzer{res: []reachability.Result{
		{Symbol: "dep.vuln", Reachable: true, Path: []string{"app.main", "app.a", "dep.vuln"}},
	}}, rec)
	n, err := c.Record(context.Background(), "eng-1", "/work", []ports.ReachabilitySubject{{FindingID: "f1", Symbols: []string{"dep.vuln"}}})
	if err != nil || n != 1 {
		t.Fatalf("want 1 minted, got n=%d err=%v", n, err)
	}
	if len(rec.proposes) != 1 || rec.proposes[0].proposer != "system:callgraph-scan" || rec.proposes[0].claim.Tier != judgment.Tier2 ||
		rec.proposes[0].claim.Reachable != judgment.Reachable {
		t.Fatalf("propose wrong: %+v", rec.proposes)
	}
	if len(rec.verifies) != 1 || rec.verifies[0].verifier != "system:callgraph-engine" || rec.verifies[0].score != verdict.DeterministicProofScore {
		t.Fatalf("verify wrong: %+v", rec.verifies)
	}
	// C1: the two identities are distinct, so the self-confirm guard never fires
	if verdict.SelfConfirm("system:callgraph-engine", "system:callgraph-scan") {
		t.Error("proposer and verifier must be distinct (self-confirm guard)")
	}
	// proof path is in the rationale (C6), no file contents
	if rec.verifies[0].rationale == "" || rec.verifies[0].rationale[:6] != "tier-2" {
		t.Errorf("rationale should carry the proof, got %q", rec.verifies[0].rationale)
	}
}

// A path whose text exceeds the rationale limit still gives a valid verdict, and the claim keeps every frame.
func TestRecordBoundsTheRationaleOfALongPath(t *testing.T) {
	path := make([]string, 128)
	for i := range path {
		path[i] = "app.main" + strings.Repeat("é", 40)
	}
	path[127] = "dep.vuln"
	rec := &fakeRecorder{}
	c := newCoord(t, fakeAnalyzer{res: []reachability.Result{{Symbol: "dep.vuln", Reachable: true, Path: path}}}, rec)
	if _, err := c.Record(context.Background(), "eng-1", "/work", []ports.ReachabilitySubject{{FindingID: "f1", Symbols: []string{"dep.vuln"}}}); err != nil {
		t.Fatal(err)
	}
	if len(rec.verifies) != 1 || len(rec.proposes) != 1 {
		t.Fatalf("proposed %d, verified %d, want one each", len(rec.proposes), len(rec.verifies))
	}
	got := rec.verifies[0]
	if err := (verdict.Verdict{Verifier: got.verifier, Score: got.score, Rationale: got.rationale}).Validate(); err != nil {
		t.Fatal(err)
	}
	if !utf8.ValidString(got.rationale) || !strings.HasSuffix(got.rationale, "...") || !strings.Contains(got.rationale, "reachable via app.main") {
		t.Fatalf("rationale = %q", got.rationale)
	}
	if !slices.Equal(rec.proposes[0].claim.Path, path) {
		t.Fatal("the claim lost path frames")
	}
}

// TestRecordNotReachable: a successful build that doesn't reach the symbol mints a definitive Tier-2
// not-reachable judgment (distinct from no-coverage).
func TestRecordNotReachable(t *testing.T) {
	rec := &fakeRecorder{}
	c := newCoord(t, fakeAnalyzer{res: []reachability.Result{{Symbol: "dep.vuln", Reachable: false}}}, rec)
	n, err := c.Record(context.Background(), "eng-1", "/work", []ports.ReachabilitySubject{{FindingID: "f1", Symbols: []string{"dep.vuln"}}})
	if err != nil || n != 1 {
		t.Fatalf("want 1 minted, got n=%d err=%v", n, err)
	}
	if rec.proposes[0].claim.Reachable != judgment.NotReachable || rec.proposes[0].claim.Tier != judgment.Tier2 {
		t.Errorf("want a Tier-2 not-reachable claim, got %+v", rec.proposes[0].claim)
	}
}

// TestSupersedesPriorTier15: a Tier-2 result supersedes a prior LLM Tier-1.5 judgment -> mints + audits
// the supersession naming both sides (C4). The prior judgment is never mutated (the fake exposes no
// mutate path; the coordinator only Propose/Verify/List).
func TestSupersedesPriorTier15(t *testing.T) {
	audit := &fakeAudit{}
	prior := judgment.Judgment{
		State: judgment.StateConfirmed, EvidenceScore: verdict.DeterministicProofScore,
		ID: "old1", Capability: judgment.CapReachability, SubjectKind: judgment.SubjectFinding, SubjectID: "f1",
		Claim: judgment.ReachabilityClaim{Reachable: judgment.NotReachable, Tier: judgment.Tier1_5, Confidence: 60},
	}
	rec := &fakeRecorder{prior: []judgment.Judgment{prior}}
	c, _ := NewCoordinator(fakeAnalyzer{res: []reachability.Result{{Symbol: "dep.vuln", Reachable: true, Path: []string{"app.main", "dep.vuln"}}}}, rec, audit, fakeClock{})
	n, err := c.Record(context.Background(), "eng-1", "/work", []ports.ReachabilitySubject{{FindingID: "f1", Symbols: []string{"dep.vuln"}}})
	if err != nil || n != 1 {
		t.Fatalf("want 1 minted (supersedes Tier-1.5), got n=%d err=%v", n, err)
	}
	var superseded bool
	for _, a := range audit.actions {
		if a == "judgment.superseded" {
			superseded = true
		}
	}
	if !superseded {
		t.Errorf("a supersession must be audited (both sides), got actions %v", audit.actions)
	}
}

// TestDoesNotChurnSameTier (C4): a prior Tier-2 judgment is NOT superseded by another Tier-2 run (same
// rank) – no propose/verify, no churn.
func TestDoesNotChurnSameTier(t *testing.T) {
	prior := judgment.Judgment{
		State: judgment.StateConfirmed, EvidenceScore: verdict.DeterministicProofScore,
		ID: "old1", Capability: judgment.CapReachability, SubjectKind: judgment.SubjectFinding, SubjectID: "f1",
		Claim: judgment.ReachabilityClaim{Reachable: judgment.Reachable, Tier: judgment.Tier2, Confidence: 90},
	}
	rec := &fakeRecorder{prior: []judgment.Judgment{prior}}
	c := newCoord(t, fakeAnalyzer{res: []reachability.Result{{Symbol: "dep.vuln", Reachable: true, Path: []string{"app.main", "dep.vuln"}}}}, rec)
	n, err := c.Record(context.Background(), "eng-1", "/work", []ports.ReachabilitySubject{{FindingID: "f1", Symbols: []string{"dep.vuln"}}})
	if err != nil {
		t.Fatal(err)
	}
	if n != 0 || len(rec.proposes) != 0 {
		t.Errorf("a same-tier prior must not churn; minted=%d proposes=%d", n, len(rec.proposes))
	}
}

// TestNoCoverageMintsNothing (C5): a builder error (no coverage) aborts the pass – nothing minted, the
// weaker prior stands, never a false "not reachable".
func TestNoCoverageMintsNothing(t *testing.T) {
	rec := &fakeRecorder{}
	buildErr := errors.New("go: cannot find main module")
	c := newCoord(t, fakeAnalyzer{err: buildErr}, rec)
	n, err := c.Record(context.Background(), "eng-1", "/work", []ports.ReachabilitySubject{{FindingID: "f1", Symbols: []string{"dep.vuln"}}})
	if err == nil || !errors.Is(err, buildErr) {
		t.Fatalf("no coverage must surface the build error, got %v", err)
	}
	if n != 0 || len(rec.proposes) != 0 {
		t.Errorf("no coverage must mint nothing, minted=%d proposes=%d", n, len(rec.proposes))
	}
}

func TestNewCoordinatorValidates(t *testing.T) {
	if _, err := NewCoordinator(nil, &fakeRecorder{}, &fakeAudit{}, fakeClock{}); !errors.Is(err, shared.ErrValidation) {
		t.Error("nil analyzer must fail validation")
	}
}

// TestJVMVerdictMintsTier15 (D4.4): RecordVerdicts mints Tier-1.5 JVM class-reachability judgments from
// pre-computed verdicts, with the reserved JVM actors, via propose(scan)->verify(engine).
func TestJVMVerdictMintsTier15(t *testing.T) {
	rec := &fakeRecorder{}
	c, err := NewJVMVerdictCoordinator(rec, &fakeAudit{}, fakeClock{})
	if err != nil {
		t.Fatal(err)
	}
	n, err := c.RecordVerdicts(context.Background(), "eng-1", []ports.JVMReachabilityVerdict{
		{FindingID: "f1", Reachable: true},
		{FindingID: "f2", Reachable: false},
	})
	if err != nil || n != 2 {
		t.Fatalf("want 2 minted, got n=%d err=%v", n, err)
	}
	for _, p := range rec.proposes {
		if p.proposer != judgment.ProofActorJVMClassScan || p.claim.Tier != judgment.Tier1_5 {
			t.Fatalf("propose wrong (want jvmclass-scan + tier-1.5): %+v", p)
		}
	}
	if rec.proposes[0].claim.Reachable != judgment.Reachable || rec.proposes[1].claim.Reachable != judgment.NotReachable {
		t.Fatalf("verdicts wrong: %+v", rec.proposes)
	}
	for _, v := range rec.verifies {
		if v.verifier != judgment.ProofActorJVMClassEngine {
			t.Fatalf("verify actor wrong: %+v", v)
		}
	}
	// Distinct identities: the self-confirm guard never fires.
	if verdict.SelfConfirm(judgment.ProofActorJVMClassEngine, judgment.ProofActorJVMClassScan) {
		t.Error("jvm proposer and verifier must be distinct")
	}
}

func TestJVMVerdictRaiseOnlySkipsNegativeVerdicts(t *testing.T) {
	recorder := &fakeRecorder{}
	coordinator, err := NewJVMVerdictCoordinator(recorder, &fakeAudit{}, fakeClock{})
	if err != nil {
		t.Fatal(err)
	}
	minted, err := coordinator.WithRaiseOnly().RecordVerdicts(context.Background(), "eng-1", []ports.JVMReachabilityVerdict{
		{FindingID: "f-reachable", Reachable: true},
		{FindingID: "f-unreachable", Reachable: false},
	})
	if err != nil {
		t.Fatal(err)
	}
	if minted != 1 || len(recorder.proposes) != 1 || recorder.proposes[0].subjectID != "f-reachable" {
		t.Fatalf("raise-only JVM verdicts minted=%d proposes=%+v, want only reachable", minted, recorder.proposes)
	}
}

// TestJVMNotReachableNeverPromotes is the D4.4 SOUNDNESS invariant: a JVM (Tier-1.5) not-reachable verdict is
// NEVER a deterministic promotable proof, so it can never become a VEX not_affected. JVM class-reachability
// is coarse and reflection-blind; it must only deprioritize, never suppress.
func TestJVMNotReachableNeverPromotes(t *testing.T) {
	if judgment.IsDeterministicReachabilityProof(judgment.Tier1_5, judgment.ProofActorJVMClassScan, judgment.ProofActorJVMClassEngine) {
		t.Fatal("a Tier-1.5 JVM verdict must NEVER be a deterministic proof (would wrongly promote to not_affected)")
	}
}

// TestJVMVerdictDoesNotSupersedeStrongerPrior: a prior Tier-2 call-graph proof stands; a JVM Tier-1.5 verdict
// for the same finding mints nothing (no churn, no downgrade of a stronger proof).
func TestJVMVerdictDoesNotSupersedeStrongerPrior(t *testing.T) {
	rec := &fakeRecorder{prior: []judgment.Judgment{{
		State: judgment.StateConfirmed, EvidenceScore: verdict.DeterministicProofScore,
		ID: "prior", Capability: judgment.CapReachability, SubjectKind: judgment.SubjectFinding, SubjectID: "f1",
		// A genuine Tier-2 call-graph proof (recorded entry points); a JVM Tier-1.5 verdict must not
		// supersede it. An UNPROVEN Tier-2 negative would carry no authority, so mark this one proven.
		Claim: judgment.ReachabilityClaim{Reachable: judgment.NotReachable, Tier: judgment.Tier2, Confidence: 100, EntrypointsPresent: true},
	}}}
	c, err := NewJVMVerdictCoordinator(rec, &fakeAudit{}, fakeClock{})
	if err != nil {
		t.Fatal(err)
	}
	n, err := c.RecordVerdicts(context.Background(), "eng-1", []ports.JVMReachabilityVerdict{{FindingID: "f1", Reachable: true}})
	if err != nil || n != 0 {
		t.Fatalf("a stronger Tier-2 prior must stand: got n=%d err=%v", n, err)
	}
	if len(rec.proposes) != 0 {
		t.Errorf("must not mint over a stronger prior: %+v", rec.proposes)
	}
}

// TestUnresolvedSubjectMintsNothing: the prior tier stands when the analyzer returns NO result for a subject, so an
// UNKNOWN subject can never become a false not_affected.
func TestUnresolvedSubjectMintsNothing(t *testing.T) {
	rec := &fakeRecorder{}
	c := newCoord(t, fakeAnalyzer{res: []reachability.Result{{Symbol: "decided.dep", Reachable: false}}}, rec)
	n, err := c.Record(context.Background(), "eng-1", "/work", []ports.ReachabilitySubject{
		{FindingID: "f-decided", Symbols: []string{"decided.dep"}}, // analyzer decided: not reachable
		{FindingID: "f-unknown", Symbols: []string{"unknown.dep"}}, // analyzer returned no result: UNKNOWN
		{FindingID: "f-empty"}, // nothing was asked
	})
	if err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Fatalf("only the decided subject must mint; got %d", n)
	}
	if len(rec.proposes) != 1 || rec.proposes[0].subjectID != "f-decided" {
		t.Fatalf("the unknown subject must mint nothing; proposes=%+v", rec.proposes)
	}
	if rec.proposes[0].claim.Reachable != judgment.NotReachable {
		t.Errorf("the decided subject is proven unreachable; got %+v", rec.proposes[0].claim)
	}
}

func TestDotNetTier1UsesDistinctProofActors(t *testing.T) {
	proposer, verifier, label := actorsFor(judgment.Tier1, LanguageDotNet)
	if proposer != judgment.ProofActorDotNetReachScan || verifier != judgment.ProofActorDotNetReachEngine {
		t.Fatalf("dotnet tier-1 actors = (%q,%q), must not fall through to python", proposer, verifier)
	}
	if !judgment.IsDeterministicReachabilityProof(judgment.Tier1, proposer, verifier) {
		t.Error("the build-aware dotnet proof must be a deterministic (suppressing) proof")
	}
	_ = label
}

// TestPartialSubjectMintsNothing: a subject with one symbol proven not-reachable and
// another symbol UNKNOWN (no result) must mint nothing, because the unknown symbol could be reached.
func TestPartialSubjectMintsNothing(t *testing.T) {
	rec := &fakeRecorder{}
	c := newCoord(t, fakeAnalyzer{res: []reachability.Result{{Symbol: "a", Reachable: false}}}, rec)
	n, err := c.Record(context.Background(), "eng-1", "/work", []ports.ReachabilitySubject{
		{FindingID: "f1", Symbols: []string{"a", "b"}}, // b has no result -> partially unknown
	})
	if err != nil {
		t.Fatal(err)
	}
	if n != 0 || len(rec.proposes) != 0 {
		t.Errorf("a partially-unknown subject must mint nothing; n=%d proposes=%+v", n, rec.proposes)
	}
}

// WithRaiseOnly mints a reachable claim exactly like the default: raise-only only affects the negative.
func TestRaiseOnlyMintsReachable(t *testing.T) {
	rec := &fakeRecorder{}
	c := newCoord(t, fakeAnalyzer{res: []reachability.Result{
		{Symbol: "dep.vuln", Reachable: true, Path: []string{"app.main", "dep.vuln"}},
	}}, rec).WithRaiseOnly()
	n, err := c.Record(context.Background(), "eng-1", "/work", []ports.ReachabilitySubject{{FindingID: "f1", Symbols: []string{"dep.vuln"}}})
	if err != nil || n != 1 {
		t.Fatalf("want 1 minted, got n=%d err=%v", n, err)
	}
	if rec.proposes[0].claim.Reachable != judgment.Reachable {
		t.Errorf("want a reachable claim, got %+v", rec.proposes[0].claim)
	}
}

// WithRaiseOnly must NEVER mint a not-reachable (suppressing) claim, even for a definitively un-reached
// subject (contrast TestRecordNotReachable, which mints one without the flag). The prior tier stands.
func TestRaiseOnlyNeverMintsNotReachable(t *testing.T) {
	rec := &fakeRecorder{}
	c := newCoord(t, fakeAnalyzer{res: []reachability.Result{{Symbol: "dep.vuln", Reachable: false}}}, rec).WithRaiseOnly()
	n, err := c.Record(context.Background(), "eng-1", "/work", []ports.ReachabilitySubject{{FindingID: "f1", Symbols: []string{"dep.vuln"}}})
	if err != nil || n != 0 {
		t.Fatalf("raise-only must mint nothing for an un-reached subject, got n=%d err=%v", n, err)
	}
	if len(rec.proposes) != 0 {
		t.Fatalf("raise-only must not propose a not-reachable claim, got %+v", rec.proposes)
	}
}

// With a mix, raise-only mints only the reached subject and leaves the un-reached one to the prior tier.
func TestRaiseOnlyMintsOnlyTheReached(t *testing.T) {
	rec := &fakeRecorder{}
	c := newCoord(t, fakeAnalyzer{res: []reachability.Result{
		{Symbol: "hit", Reachable: true, Path: []string{"app.main", "hit"}},
		{Symbol: "miss", Reachable: false},
	}}, rec).WithRaiseOnly()
	n, err := c.Record(context.Background(), "eng-1", "/work", []ports.ReachabilitySubject{
		{FindingID: "f1", Symbols: []string{"hit"}},
		{FindingID: "f2", Symbols: []string{"miss"}},
	})
	if err != nil || n != 1 {
		t.Fatalf("want only the reached subject minted, got n=%d err=%v", n, err)
	}
	if len(rec.proposes) != 1 || rec.proposes[0].claim.Reachable != judgment.Reachable {
		t.Fatalf("only the reached subject should mint (reachable), got %+v", rec.proposes)
	}
}

// TestTier2NotReachableRequiresEntrypoints (EPIC #1042, 0.5): a Tier-2 call-graph "not reachable" with
// NO entry points is soft no-coverage, not proof of absence, so the coordinator must mint nothing and let
// the prior tier stand. Closes the zero-entrypoint suppression hole. Contrast TestRecordNotReachable, which
// mints because the analysis DID report entry points.
func TestTier2NotReachableRequiresEntrypoints(t *testing.T) {
	rec := &fakeRecorder{}
	c := newCoord(t, fakeAnalyzer{res: []reachability.Result{{Symbol: "dep.vuln", Reachable: false}}, noEntrypoints: true}, rec)
	n, err := c.Record(context.Background(), shared.ID("eng"), "/work", []ports.ReachabilitySubject{{FindingID: shared.ID("f1"), Symbols: []string{"dep.vuln"}}})
	if err != nil {
		t.Fatal(err)
	}
	if n != 0 || len(rec.proposes) != 0 {
		t.Fatalf("zero-entrypoint Tier-2 not-reachable must mint nothing, got n=%d proposes=%d", n, len(rec.proposes))
	}
}

// TestCppTier2ActorsAndRaiseOnly: the C/C++ Tier-2 symbol actors are distinct + labeled, and are EXCLUDED
// from the deterministic-reachability proof set, so a C/C++ verdict can never become an OpenVEX not_affected.
func TestCppTier2ActorsAndRaiseOnly(t *testing.T) {
	proposer, verifier, label := actorsFor(judgment.Tier2, LanguageCPP)
	if proposer != judgment.ProofActorCppSymbolScan || verifier != judgment.ProofActorCppSymbolEngine {
		t.Fatalf("cpp tier-2 actors = (%q,%q)", proposer, verifier)
	}
	if label != "tier-2 c/c++ affected-symbol reference proof" {
		t.Fatalf("cpp tier-2 label = %q", label)
	}
	if !LanguageCPP.Valid() {
		t.Fatal("LanguageCPP must be Valid")
	}
	// The exclusion is the soundness bar: a raise-only C/C++ symbol proof must never be a deterministic proof.
	if judgment.IsDeterministicReachabilityProof(judgment.Tier2, proposer, verifier) {
		t.Fatal("C/C++ symbol actors must NOT be a deterministic reachability proof (raise-only)")
	}
}

// TestGoBinaryTier2ActorsAndRaiseOnly: the Go-binary Tier-2 symbol actors are distinct + labeled, and are
// EXCLUDED from the deterministic-reachability proof set, so a Go-binary pclntab verdict can never become an
// OpenVEX not_affected (#1038).
func TestGoBinaryTier2ActorsAndRaiseOnly(t *testing.T) {
	proposer, verifier, label := actorsFor(judgment.Tier2, LanguageGoBinary)
	if proposer != judgment.ProofActorGoBinarySymbolScan || verifier != judgment.ProofActorGoBinarySymbolEngine {
		t.Fatalf("go-binary tier-2 actors = (%q,%q)", proposer, verifier)
	}
	if label != "tier-2 go-binary affected-symbol pclntab proof" {
		t.Fatalf("go-binary tier-2 label = %q", label)
	}
	if !LanguageGoBinary.Valid() {
		t.Fatal("LanguageGoBinary must be Valid")
	}
	if judgment.IsDeterministicReachabilityProof(judgment.Tier2, proposer, verifier) {
		t.Fatal("Go-binary symbol actors must NOT be a deterministic reachability proof (raise-only)")
	}
}

// A package that another package uses can run without a first-party reference. Only the negative is withheld.
func TestAPackageThatOthersUseGetsNoNegative(t *testing.T) {
	for _, tier := range []judgment.ReachabilityTier{judgment.Tier1, judgment.Tier2} {
		rec := &fakeRecorder{}
		c, err := NewCoordinatorForTier(fakeAnalyzer{res: []reachability.Result{{Symbol: "dead"}, {Symbol: "live", Reachable: true}}}, rec, &fakeAudit{}, fakeClock{}, tier)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := c.Record(context.Background(), "eng-1", "/work", []ports.ReachabilitySubject{
			{FindingID: "dead", Symbols: []string{"dead"}, UsedByPackages: true},
			{FindingID: "live", Symbols: []string{"live"}, UsedByPackages: true},
			{FindingID: "unused", Symbols: []string{"dead"}},
		}); err != nil {
			t.Fatal(err)
		}
		got := map[string]judgment.ReachabilityState{}
		for _, p := range rec.proposes {
			got[string(p.subjectID)] = p.claim.Reachable
		}
		if want := map[string]judgment.ReachabilityState{"live": judgment.Reachable, "unused": judgment.NotReachable}; !maps.Equal(got, want) {
			t.Errorf("%s: %v, want %v", tier, got, want)
		}
	}
}

// storedJudgments is a recorder that keeps what it is given, as the judgment store does.
type storedJudgments struct {
	rows       []judgment.Judgment
	failVerify bool
	failFor    shared.ID // the finding whose judgments cannot be confirmed
}

func (r *storedJudgments) Propose(_ context.Context, proposer string, engagementID shared.ID, capability judgment.Capability, kind judgment.SubjectKind, subjectID shared.ID, claim judgment.Claim) (judgment.Judgment, error) {
	j, err := judgment.New(shared.ID(fmt.Sprint("j", len(r.rows))), engagementID, capability, kind, subjectID, claim, proposer, time.Unix(1_000_000, 0))
	r.rows = append(r.rows, j)
	return j, err
}

func (r *storedJudgments) Verify(_ context.Context, verifier string, _, id shared.ID, score int, rationale string, _ int) (judgment.Judgment, error) {
	if r.failVerify {
		return judgment.Judgment{}, errors.New("no verdict")
	}
	i := slices.IndexFunc(r.rows, func(j judgment.Judgment) bool { return j.ID == id })
	if r.rows[i].SubjectID == r.failFor {
		return judgment.Judgment{}, errors.New("no verdict")
	}
	j, err := r.rows[i].ApplyVerdict(verdict.Verdict{Verifier: verifier, Score: score, Rationale: rationale}, time.Unix(1_000_000, 0))
	if err == nil {
		r.rows[i] = j
	}
	return j, err
}

func (r *storedJudgments) List(context.Context, shared.ID) ([]judgment.Judgment, error) {
	return slices.Clone(r.rows), nil
}

func TestAScanWithdrawsANegativeItDoesNotSupport(t *testing.T) {
	no := fakeAnalyzer{res: []reachability.Result{{Symbol: "dep.a", Reachable: false}}}
	subject := []ports.ReachabilitySubject{{FindingID: "f1", Symbols: []string{"dep.a"}}}
	used := []ports.ReachabilitySubject{{FindingID: "f1", Symbols: []string{"dep.a"}, UsedByPackages: true}}
	stopped, stop := context.WithCancel(context.Background())
	stop()
	for name, tc := range map[string]struct {
		ctx       context.Context
		analyzer  fakeAnalyzer
		subjects  []ports.ReachabilitySubject
		raiseOnly bool
		want      judgment.ReachabilityState
		rows      int // after two such scans
	}{
		"the same result":       {context.Background(), no, subject, false, judgment.NotReachable, 1},
		"no result":             {context.Background(), fakeAnalyzer{}, subject, false, judgment.ReachUnknown, 2},
		"no coverage":           {context.Background(), fakeAnalyzer{err: errors.New("dynamic import")}, subject, false, judgment.ReachUnknown, 2},
		"stopped":               {stopped, fakeAnalyzer{err: context.Canceled}, subject, false, judgment.NotReachable, 1},
		"used by a package":     {context.Background(), no, used, false, judgment.ReachUnknown, 2},
		"no entry point":        {context.Background(), fakeAnalyzer{res: no.res, noEntrypoints: true}, subject, false, judgment.ReachUnknown, 2},
		"blind construct":       {context.Background(), fakeAnalyzer{res: no.res, blind: []string{"reflection"}}, subject, false, judgment.ReachUnknown, 2},
		"raise-only now":        {context.Background(), no, subject, true, judgment.ReachUnknown, 2},
		"reached":               {context.Background(), fakeAnalyzer{res: []reachability.Result{{Symbol: "dep.a", Reachable: true}}}, subject, false, judgment.Reachable, 2},
		"about another finding": {context.Background(), fakeAnalyzer{}, []ports.ReachabilitySubject{{FindingID: "f2", Symbols: []string{"dep.a"}}}, false, judgment.NotReachable, 1},
	} {
		t.Run(name, func(t *testing.T) {
			store, audit := &storedJudgments{}, &fakeAudit{}
			record := func(ctx context.Context, a analyzer, subjects []ports.ReachabilitySubject, raiseOnly bool) {
				c, err := NewCoordinator(a, store, audit, fakeClock{})
				if err != nil {
					t.Fatal(err)
				}
				if raiseOnly {
					c.WithRaiseOnly()
				}
				_, _ = c.Record(ctx, "eng-1", "/work", subjects)
			}
			record(context.Background(), no, subject, false)
			record(tc.ctx, tc.analyzer, tc.subjects, tc.raiseOnly)
			record(tc.ctx, tc.analyzer, tc.subjects, tc.raiseOnly)
			if got := judgment.WinningReachabilityClaims(store.rows)["f1"].Reachable; got != tc.want || len(store.rows) != tc.rows {
				t.Errorf("the finding is %q after %d rows, want %q after %d", got, len(store.rows), tc.want, tc.rows)
			}
			if superseded := slices.Contains(audit.actions, "judgment.superseded"); superseded != (tc.rows == 2) {
				t.Errorf("audit = %v", audit.actions)
			}
		})
	}
}

// The negative of the other prover holds. A withdrawal that could not be confirmed is confirmed by the next scan.
func TestAWithdrawalIsLimitedToItsProverAndRetried(t *testing.T) {
	store := &storedJudgments{}
	no := fakeAnalyzer{res: []reachability.Result{{Symbol: "dep.a", Reachable: false}}}
	subject := []ports.ReachabilitySubject{{FindingID: "f1", Symbols: []string{"dep.a"}}}
	record := func(a analyzer, tier judgment.ReachabilityTier, answerable []ports.ReachabilitySubject) {
		c, err := NewCoordinatorForTier(a, store, &fakeAudit{}, fakeClock{}, tier)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = c.RecordAnswerable(context.Background(), "eng-1", "/work", subject, answerable, nil)
	}
	record(no, judgment.Tier1, subject)
	record(no, judgment.Tier2, subject)
	store.failVerify = true
	record(no, judgment.Tier2, nil)
	record(no, judgment.Tier2, nil)
	if winner := judgment.WinningReachabilityClaims(store.rows)["f1"]; winner.Tier != judgment.Tier2 || len(store.rows) != 3 {
		t.Fatalf("winner = %+v after %d rows, want the tier-2 negative after 3", winner, len(store.rows))
	}
	store.failVerify = false
	record(no, judgment.Tier2, nil)
	winner := judgment.WinningReachabilityClaims(store.rows)["f1"]
	if winner.Tier != judgment.Tier1 || !winner.SuppressesFinding() || len(store.rows) != 3 {
		t.Fatalf("winner = %+v after %d rows, want the tier-1 negative after 3", winner, len(store.rows))
	}
}

func TestAFailedWithdrawalHoldsNoOtherVerdictBack(t *testing.T) {
	store := &storedJudgments{}
	record := func(reachable bool, answerable ...ports.ReachabilitySubject) error {
		c := newCoord(t, fakeAnalyzer{res: []reachability.Result{{Symbol: "bad", Reachable: reachable}, {Symbol: "good", Reachable: reachable}}}, store)
		_, err := c.RecordAnswerable(context.Background(), "eng-1", "/work", []ports.ReachabilitySubject{
			{FindingID: "bad", Symbols: []string{"bad"}}, {FindingID: "good", Symbols: []string{"good"}},
		}, answerable, nil)
		return err
	}
	if err := record(false, ports.ReachabilitySubject{FindingID: "bad", Symbols: []string{"bad"}}); err != nil {
		t.Fatal(err)
	}
	store.failFor = "bad"
	if err := record(true, ports.ReachabilitySubject{FindingID: "good", Symbols: []string{"good"}}); err == nil {
		t.Error("the failed withdrawal is not reported")
	}
	if got := judgment.WinningReachabilityClaims(store.rows)["good"].Reachable; got != judgment.Reachable {
		t.Errorf("good is %q, want reachable", got)
	}
}

func TestEveryProverHasItsOwnIdentity(t *testing.T) {
	seen := map[string]string{}
	for _, tier := range []judgment.ReachabilityTier{judgment.Tier1, judgment.Tier2} {
		for _, language := range []Language{LanguagePython, LanguageJavaScript, LanguageRust, LanguagePHP, LanguageRuby, LanguageDotNet, LanguageCPP, LanguageGoBinary, LanguageJSCalls, LanguageGo} {
			if tier == judgment.Tier1 && (language == LanguageCPP || language == LanguageGoBinary || language == LanguageJSCalls || language == LanguageGo) {
				continue // there is no such prover
			}
			proposer, verifier, _ := actorsFor(tier, language)
			for _, actor := range []string{proposer, verifier} {
				if other, taken := seen[actor]; taken {
					t.Errorf("%s of %s %s is also used by %s", actor, tier, language, other)
				}
				seen[actor] = string(tier) + " " + string(language)
			}
		}
	}
	if !judgment.IsDeterministicReachabilityProof(judgment.Tier2, judgment.ProofActorJSCallgraphScan, judgment.ProofActorJSCallgraphEngine) {
		t.Error("the JavaScript call graph cannot support a negative")
	}
}

// Pause the proof between reading history and publishing its result.
type pausedHistory struct {
	*storedJudgments
	read, resume chan struct{}
}

func (p pausedHistory) List(ctx context.Context, engagement shared.ID) ([]judgment.Judgment, error) {
	rows, err := p.storedJudgments.List(ctx, engagement)
	close(p.read)
	select {
	case <-p.resume:
		return rows, err
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func TestWithdrawalWaitsForConcurrentProof(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	store := &storedJudgments{}
	paused := pausedHistory{store, make(chan struct{}), make(chan struct{})}
	lock := observationTestLock{held: make(chan struct{}, 1), blocked: make(chan struct{}, 1)}
	inconclusive, err := NewCoordinator(fakeAnalyzer{}, store, &fakeAudit{}, fakeClock{})
	if err != nil {
		t.Fatal(err)
	}
	proof, err := NewCoordinator(fakeAnalyzer{res: []reachability.Result{{Symbol: "x"}}, complete: true}, paused, &fakeAudit{}, fakeClock{})
	if err != nil {
		t.Fatal(err)
	}
	subjects := []ports.ReachabilitySubject{{FindingID: "f", Symbols: []string{"x"}}}
	published, withdrawn := make(chan error, 1), make(chan error, 1)
	go func() {
		_, err := proof.WithObservationLock(lock).Record(ctx, "eng", "/src", subjects)
		published <- err
	}()
	select {
	case <-paused.read:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	go func() {
		_, err := inconclusive.WithObservationLock(lock).RecordAnswerable(ctx, "eng", "/src", subjects, nil, nil)
		withdrawn <- err
	}()
	select {
	case <-lock.blocked:
	case err := <-withdrawn:
		t.Fatalf("withdrawal did not wait for the proof: %v", err)
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	close(paused.resume)
	if err := <-published; err != nil {
		t.Fatal(err)
	}
	if err := <-withdrawn; err != nil {
		t.Fatal(err)
	}
	if len(store.rows) != 2 || judgment.WinningReachabilityClaims(store.rows)["f"].SuppressesFinding() {
		t.Fatalf("overlapping observations: %v", store.rows)
	}
}
