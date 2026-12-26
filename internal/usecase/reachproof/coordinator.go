// Package reachproof is the coordinator that turns a deterministic reachability result into a CONFIRMED
// reachability Judgment, reusing the existing audited propose→verify gate rather than any new
// confirmed-state path. It runs the reachability analysis for an engagement's target, and for each finding
// mints a ReachabilityClaim at the analyzer's tier (Go call-graph → Tier-2, Python source-import → Tier-1)
// that supersedes a weaker prior judgment (a stronger prior stands — a Tier-1 import proof never downgrades
// a Tier-2 call-path proof).
//
// SAFETY (security-reviewed):
// Two RESERVED, mutually-distinct, non-agent/non-human identities: proposer = the scan, verifier
// = the engine. The domain self-confirm guard is satisfied because they differ, and it stays meaningful
// for the agent path (no agent is involved; this coordinator is not agent-reachable).
// The proof IS the evidence: the verdict carries the call path + a fixed deterministic score.
// No coverage (build failed) mints NOTHING – the weaker prior judgment stands, never a false
// "not reachable". Only a SUCCESSFUL build yields reachable / not-reachable judgments.
// Supersession is append-only: a NEW judgment row + an audit entry naming BOTH sides; the prior
// judgment is never mutated or deleted.
package reachproof

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand/v2"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/judgment"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/domain/verdict"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/reachability"
)

// Reserved deterministic-proof identities per analysis tier. They use the "system:" namespace – distinct
// from the "agent:<sid>" and "human:<id>" namespaces no real principal can collide with – and each
// tier's proposer/verifier are mutually distinct so verdict.SelfConfirm(verifier, proposer) is always
// false. Neither is mintable by the agent/human actor factories. The identities + proof label are
// tier-specific so a Tier-1 IMPORT proof is never attributed to the call-graph engine (audit accuracy).
func actorsForTier(tier judgment.ReachabilityTier) (proposer, verifier, proofLabel string) {
	return actorsFor(tier, LanguageGo)
}

// Language identifies which source language produced a Tier-1 import proof. Tier-1 identities are
// per-language for the same reason they are per-tier: an audit reader must not see a JavaScript proof
// attributed to the Python import engine.
type Language string

const (
	LanguageGo         Language = "go"
	LanguagePython     Language = "python"
	LanguageJavaScript Language = "javascript"
	LanguageRust       Language = "rust"
	LanguagePHP        Language = "php"
	LanguageRuby       Language = "ruby"
	LanguageDotNet     Language = "dotnet"
	LanguageJVM        Language = "jvm"
	LanguageCPP        Language = "cpp"
	LanguageGoBinary   Language = "go-binary"
	LanguageJSCalls    Language = "javascript-calls" // the call graph of JavaScript, Tier-2 only
)

// Valid reports whether l is a supported Tier-1 language.
func (l Language) Valid() bool {
	switch l {
	case LanguageGo, LanguagePython, LanguageJavaScript, LanguageRust, LanguagePHP, LanguageRuby, LanguageDotNet, LanguageJVM, LanguageCPP, LanguageGoBinary, LanguageJSCalls:
		return true
	}
	return false
}

func actorsFor(tier judgment.ReachabilityTier, language Language) (proposer, verifier, proofLabel string) {
	if tier == judgment.Tier1_5 && language == LanguageJVM {
		return judgment.ProofActorJVMClassScan, judgment.ProofActorJVMClassEngine, "tier-1.5 jvm class-reachability proof"
	}
	if tier == judgment.Tier2 {
		// Tier-2 is a STRENGTH of claim, not an engine. Two different engines reach it — the Go call
		// graph and the JavaScript binding-and-property-read analysis — and a sealed rationale that
		// named the wrong one would make a module-graph proof indistinguishable from an interprocedural
		// one in the report and in the audit trail.
		if language == LanguageJavaScript {
			return judgment.ProofActorJSSymbolScan, judgment.ProofActorJSSymbolEngine, "tier-2 javascript affected-export proof"
		}
		if language == LanguageJSCalls {
			return judgment.ProofActorJSCallgraphScan, judgment.ProofActorJSCallgraphEngine, "tier-2 javascript call-graph proof"
		}
		if language == LanguagePython {
			return judgment.ProofActorPySemanticScan, judgment.ProofActorPySemanticEngine, "tier-2 python semantic call-graph proof"
		}
		if language == LanguageRust {
			return judgment.ProofActorRustSymbolScan, judgment.ProofActorRustSymbolEngine, "tier-2 rust affected-symbol reference proof"
		}
		if language == LanguagePHP {
			return judgment.ProofActorPHPSymbolScan, judgment.ProofActorPHPSymbolEngine, "tier-2 php affected-symbol reference proof"
		}
		if language == LanguageRuby {
			return judgment.ProofActorRubySymbolScan, judgment.ProofActorRubySymbolEngine, "tier-2 ruby affected-symbol reference proof"
		}
		if language == LanguageDotNet {
			return judgment.ProofActorDotNetSymbolScan, judgment.ProofActorDotNetSymbolEngine, "tier-2 dotnet affected-symbol reference proof"
		}
		if language == LanguageCPP {
			return judgment.ProofActorCppSymbolScan, judgment.ProofActorCppSymbolEngine, "tier-2 c/c++ affected-symbol reference proof"
		}
		if language == LanguageGoBinary {
			return judgment.ProofActorGoBinarySymbolScan, judgment.ProofActorGoBinarySymbolEngine, "tier-2 go-binary affected-symbol pclntab proof"
		}
		return judgment.ProofActorCallgraphScan, judgment.ProofActorCallgraphEngine, "tier-2 call-graph proof"
	}
	switch language {
	case LanguageJavaScript:
		return judgment.ProofActorJSImportScan, judgment.ProofActorJSImportEngine, "tier-1 javascript import-reachability proof"
	case LanguageRust:
		return judgment.ProofActorRustImportScan, judgment.ProofActorRustImportEngine, "tier-1 rust import-reachability proof"
	case LanguagePHP:
		return judgment.ProofActorPHPImportScan, judgment.ProofActorPHPImportEngine, "tier-1 php import-reachability proof"
	case LanguageRuby:
		return judgment.ProofActorRubyImportScan, judgment.ProofActorRubyImportEngine, "tier-1 ruby import-reachability proof"
	case LanguageDotNet:
		return judgment.ProofActorDotNetReachScan, judgment.ProofActorDotNetReachEngine, "tier-1 dotnet build-aware reachability proof"
	default:
		return judgment.ProofActorPyImportScan, judgment.ProofActorPyImportEngine, "tier-1 import-reachability proof"
	}
}

// analyzer runs the reachability query for a target (reachability.Service satisfies it). A build error
// means NO coverage.
type analyzer interface {
	Analyze(ctx context.Context, targetRef string, symbols []string) (*reachability.Analysis, error)
}

// recorder is the NARROW judgment-lifecycle slice the coordinator needs (analysis.Service satisfies it).
// It is injected only from the composition root – never handed to the agent tool catalog, so adding
// a Verify caller here does not widen the agent's reach.
type recorder interface {
	Propose(ctx context.Context, proposer string, engagementID shared.ID, capability judgment.Capability, subjectKind judgment.SubjectKind, subjectID shared.ID, claim judgment.Claim) (judgment.Judgment, error)
	Verify(ctx context.Context, verifier string, engagementID, judgmentID shared.ID, score int, rationale string, expectedVersion int) (judgment.Judgment, error)
	List(ctx context.Context, engagementID shared.ID) ([]judgment.Judgment, error)
}

// Coordinator records deterministic reachability judgments from a call-graph/import analyzer. It implements
// ports.ReachabilityRecorder (a subject is ports.ReachabilitySubject), so the SCA pipeline can drive it
// without importing this package. The minted claim's tier reflects the ANALYZER's strength of proof: a Go
// call-graph analyzer proves Tier-2 (a reached call path); a source-import analyzer (e.g. Python) proves
// Tier-1 (the vulnerable package is/ isn't imported by first-party code) — a weaker but still deterministic
// signal. The tier is honest per analyzer; it is NOT inflated to Tier-2 for an import-level proof.
type Coordinator struct {
	observationLock ports.RunLocker
	analyzer        analyzer
	recorder        recorder
	audit           ports.AuditLogger
	clock           ports.Clock
	tier            judgment.ReachabilityTier
	proposer        string // reserved proposer identity (tier-specific, audit accuracy)
	verifier        string // reserved verifier identity (distinct from proposer → never self-confirms)
	proofLabel      string // tier-appropriate prefix for the sealed proof rationale
	// raiseOnly makes the coordinator mint ONLY reachable (urgency-raising) claims and never a not-reachable
	// (suppressing) one: any non-reachable subject leaves the prior tier standing. It is for an analyzer whose
	// positive direction is sound but whose negative is not (a coarse lexical scanner can miss a reference and
	// so must never conclude not-reachable), letting that analyzer prioritise reached findings by default
	// without any false-suppression risk. A reachable verdict never lowers a score, so this is always safe.
	raiseOnly bool
	// cache memoizes the whole-graph Analysis across Record calls whose verdict-affecting inputs are identical
	// (EPIC #1042, 0.7). It is read-through only: the coordinator always re-derives per-subject verdicts from
	// the Analysis, so a cache hit changes wall-clock, never a verdict. The per-target inputs (source-tree hash
	// and per-target environment fingerprint) come from fingerprinter, called ONCE per Record on targetRef,
	// because one long-lived coordinator serves every target; a static context would collide two different
	// repos with the same symbol set. analyzerVersion + coverageModel are the coordinator's static inputs. The
	// cache is used only when cache and fingerprinter are set, the fingerprint succeeds, AND the resulting
	// CacheKey is Complete(): any failure or missing field recomputes, so a stale-key negative is never served.
	cache           ReachabilityCache
	fingerprinter   ports.ReachabilitySourceFingerprinter
	analyzerVersion string
	coverageModel   string
}

var _ ports.ReachabilityRecorder = (*Coordinator)(nil)
var _ ports.JVMReachabilityRecorder = (*Coordinator)(nil)

// NewCoordinator validates and returns a Tier-2 coordinator (a call-graph analyzer that proves a reached
// call path — the Go/govulncheck default).
func NewCoordinator(a analyzer, r recorder, audit ports.AuditLogger, clock ports.Clock) (*Coordinator, error) {
	return NewCoordinatorForTier(a, r, audit, clock, judgment.Tier2)
}

// NewCoordinatorForTier validates and returns a coordinator whose minted judgments carry the given tier,
// honestly reflecting the analyzer's strength of proof (Tier-2 for a call-graph, Tier-1 for source-import
// reachability). It refuses an unknown tier rather than mint an unrankable claim.
func NewCoordinatorForTier(a analyzer, r recorder, audit ports.AuditLogger, clock ports.Clock, tier judgment.ReachabilityTier) (*Coordinator, error) {
	if a == nil || r == nil || audit == nil || clock == nil {
		return nil, fmt.Errorf("%w: reachproof coordinator is missing a dependency", shared.ErrValidation)
	}
	if !tier.Valid() {
		return nil, fmt.Errorf("%w: reachproof coordinator needs a valid reachability tier, got %q", shared.ErrValidation, tier)
	}
	proposer, verifier, label := actorsForTier(tier)
	return &Coordinator{analyzer: a, recorder: r, audit: audit, clock: clock, tier: tier, proposer: proposer, verifier: verifier, proofLabel: label}, nil
}

// NewCoordinatorForLanguage is NewCoordinatorForTier with an explicit Tier-1 source language, so the
// sealed proof and the audit trail name the engine that actually produced it.
func NewCoordinatorForLanguage(a analyzer, r recorder, audit ports.AuditLogger, clock ports.Clock, tier judgment.ReachabilityTier, language Language) (*Coordinator, error) {
	coordinator, err := NewCoordinatorForTier(a, r, audit, clock, tier)
	if err != nil {
		return nil, err
	}
	if !language.Valid() {
		return nil, fmt.Errorf("%w: reachproof coordinator needs a valid tier-1 language, got %q", shared.ErrValidation, language)
	}
	coordinator.proposer, coordinator.verifier, coordinator.proofLabel = actorsFor(tier, language)
	return coordinator, nil
}

// WithRaiseOnly makes the coordinator mint only reachable (urgency-raising) claims and never a not-reachable
// (suppressing) one. Use it for an analyzer whose positive direction is sound but whose negative is not, so a
// reached finding is prioritised while an un-reached one leaves the prior tier standing (no false suppression).
func (c *Coordinator) WithRaiseOnly() *Coordinator {
	c.raiseOnly = true
	return c
}

// WithObservationLock serializes observations that can withdraw earlier explanations.
// The lock spans observation through verification so a stale partial result cannot restore them.
func (c *Coordinator) WithObservationLock(lock ports.RunLocker) *Coordinator {
	c.observationLock = lock
	return c
}

func (c *Coordinator) lockObservation(ctx context.Context, engagementID shared.ID) (context.Context, func(), error) {
	key := "reachability:" + c.proposer + ":" + engagementID.String()
	for delay := 100 * time.Millisecond; ; delay = min(delay*2, 2*time.Second) {
		if err := ctx.Err(); err != nil {
			return nil, nil, err
		}
		var release func()
		var ok bool
		var err error
		leaseCtx := ctx
		if locker, leased := c.observationLock.(ports.LeaseRunLocker); leased {
			leaseCtx, release, ok, err = locker.TryLockLeased(ctx, key)
		} else {
			release, ok, err = c.observationLock.TryLock(ctx, key)
		}
		if err != nil {
			return nil, nil, fmt.Errorf("lock reachability observation: %w", err)
		}
		if ok {
			return leaseCtx, release, nil
		}
		select {
		case <-ctx.Done():
			return nil, nil, ctx.Err()
		case <-time.After(delay + rand.N(delay/2)): // #nosec G404 -- retry jitter only, no security decision.
		}
	}
}

// WithCache attaches a read-through whole-graph Analysis cache. fingerprinter supplies the per-target source
// hash + environment fingerprint (called once per Record on targetRef); analyzerVersion and coverageModel are
// the coordinator's static key inputs. The cache is consulted only when the fingerprint succeeds AND the
// resulting CacheKey is Complete(), so a fingerprint error or an unbound field disables caching for that run
// (recompute) rather than risk a stale verdict. A nil cache or nil fingerprinter leaves the coordinator
// uncached (every Record recomputes), which is the default and always sound.
func (c *Coordinator) WithCache(cache ReachabilityCache, fingerprinter ports.ReachabilitySourceFingerprinter, analyzerVersion, coverageModel string) *Coordinator {
	c.cache = cache
	c.fingerprinter = fingerprinter
	c.analyzerVersion = analyzerVersion
	c.coverageModel = coverageModel
	return c
}

// NewJVMVerdictCoordinator returns a Tier-1.5 coordinator for JVM class-reachability that mints from
// PRE-COMPUTED per-finding verdicts (via RecordVerdicts) instead of running a symbol analyzer, since the
// jvmreach tagger computes reachability in-scan at the COMPONENT level (the app's class-reference closure),
// not by affected symbol. It carries no analyzer; RecordVerdicts is its entry point.
func NewJVMVerdictCoordinator(r recorder, audit ports.AuditLogger, clock ports.Clock) (*Coordinator, error) {
	if r == nil || audit == nil || clock == nil {
		return nil, fmt.Errorf("%w: jvm verdict coordinator is missing a dependency", shared.ErrValidation)
	}
	proposer, verifier, label := actorsFor(judgment.Tier1_5, LanguageJVM)
	return &Coordinator{recorder: r, audit: audit, clock: clock, tier: judgment.Tier1_5, proposer: proposer, verifier: verifier, proofLabel: label}, nil
}

// RecordVerdicts mints a Tier-1.5 JVM class-reachability judgment per finding from PRE-COMPUTED verdicts,
// recording the in-scan jvmreach tags as auditable judgments that feed VEX and (for a REACHABLE verdict) the
// SLA scorer. It runs no analyzer. A judgment is minted only when it SUPERSEDES the prior (a stronger Tier-2
// call-graph proof stands, no churn). Tier-1.5 is never a promotable deterministic proof
// (IsDeterministicReachabilityProof returns false), so a not-reachable verdict is auditable but NEVER becomes
// a VEX not_affected - correct for a coarse, reflection-blind signal that must only deprioritize.
func (c *Coordinator) RecordVerdicts(ctx context.Context, engagementID shared.ID, verdicts []ports.JVMReachabilityVerdict) (int, error) {
	if engagementID.IsZero() {
		return 0, fmt.Errorf("%w: engagement id is required", shared.ErrValidation)
	}
	prior, err := c.priorReachability(ctx, engagementID)
	if err != nil {
		return 0, err
	}
	minted := 0
	var failed []error
	for _, v := range verdicts {
		if err := ctx.Err(); err != nil {
			failed = append(failed, err)
			break
		}
		if v.FindingID.IsZero() {
			continue
		}
		state := judgment.NotReachable
		if v.Reachable {
			state = judgment.Reachable
		} else if c.raiseOnly {
			continue
		}
		claim := judgment.ReachabilityClaim{Reachable: state, Tier: c.tier, Confidence: deterministicClaimConfidence}
		if p := prior[v.FindingID]; !p.id.IsZero() && !claim.Supersedes(p.claim) {
			continue // a same-or-stronger prior reachability judgment stands - don't churn
		}
		if err := c.mint(ctx, engagementID, v.FindingID, claim, prior[v.FindingID]); err != nil {
			if failed = append(failed, err); ctx.Err() != nil {
				break
			}
			continue
		}
		minted++
	}
	return minted, errors.Join(failed...)
}

// Record runs the analyzer over the engagement target ONCE and mints a deterministic reachability judgment
// (at the coordinator's tier) per subject. It returns the number of judgments minted. A no-coverage error aborts the
// whole pass (mints nothing – the weaker prior judgments stand). Per subject, a judgment is minted
// only when it SUPERSEDES the prior reachability judgment (or there is none) – same-or-stronger prior is
// left untouched (no churn). Subjects must have DISTINCT FindingIDs (the supersession check reads the
// stored prior, not in-flight mints) – the post-scan trigger produces one Subject per finding.
func (c *Coordinator) Record(ctx context.Context, engagementID shared.ID, targetRef string, subjects []ports.ReachabilitySubject) (int, error) {
	return c.withObservation(ctx, engagementID, func(ctx context.Context) (int, error) {
		return c.record(ctx, engagementID, targetRef, subjects)
	})
}

func (c *Coordinator) withObservation(ctx context.Context, engagementID shared.ID, apply func(context.Context) (int, error)) (int, error) {
	if engagementID.IsZero() {
		return 0, fmt.Errorf("%w: engagement id is required", shared.ErrValidation)
	}
	if c.observationLock != nil {
		leased, release, err := c.lockObservation(ctx, engagementID)
		if err != nil {
			return 0, err
		}
		defer release()
		ctx = leased
	}
	return apply(ctx)
}

func (c *Coordinator) record(ctx context.Context, engagementID shared.ID, targetRef string, subjects []ports.ReachabilitySubject) (int, error) {
	// One build for the whole engagement: the union of every subject's affected symbols.
	var allSymbols []string
	for _, s := range subjects {
		allSymbols = append(allSymbols, s.Symbols...)
	}
	// Read-through cache. The fingerprint (set only when the key is Complete()) is the sole gate on both Get
	// and Put, so a fingerprint error, a nil cache, or an unbound field always recomputes and never serves or
	// stores under a partial key. A cache MISS or an analyzer error still runs / propagates exactly as before:
	// caching only skips a redundant analyzer run, never changes a verdict.
	fingerprint := c.cacheFingerprint(ctx, targetRef, allSymbols)
	var analysis *reachability.Analysis
	if fingerprint != "" {
		if cached, hit, cerr := c.cache.Get(ctx, fingerprint); cerr == nil && hit && cached != nil {
			analysis = cached
		}
	}
	if analysis == nil {
		a, err := c.analyzer.Analyze(ctx, targetRef, allSymbols)
		if err != nil {
			err = fmt.Errorf("reachability analysis (no coverage – prior tier stands): %w", err)
		} else if a == nil { // defensive: a contract-violating analyzer returning (nil,nil) is no-coverage, not a deref
			err = fmt.Errorf("%w: reachability analysis returned no result", shared.ErrValidation)
		}
		if err != nil {
			withdrawn, werr := c.withdraw(ctx, engagementID, subjects)
			return withdrawn, errors.Join(err, werr)
		}
		analysis = a
		if fingerprint != "" { // cache only a real result under a Complete() key
			_ = c.cache.Put(ctx, fingerprint, analysis)
		}
	}
	reachableBy := map[string]reachability.Result{}
	for _, r := range analysis.Results {
		reachableBy[r.Symbol] = r
	}
	// A call-graph tier concludes "not reachable" only relative to a set of entry points; an empty entry-point
	// set is no coverage, not proof of absence (EPIC #1042, 0.5). Record it on every claim so the guard below
	// and downstream readers can see it.
	entrypointsPresent := len(analysis.Entrypoints) > 0
	prior, err := c.priorReachability(ctx, engagementID)
	if err != nil {
		return 0, err
	}
	minted := 0
	var failed []error
	for _, sub := range subjects {
		if err := ctx.Err(); err != nil {
			failed = append(failed, err)
			break
		}
		if sub.FindingID.IsZero() {
			continue
		}
		claim, reachable, complete := subjectClaim(sub, reachableBy, c.tier, analysis.BlindConstructs)
		claim.EntrypointsPresent = entrypointsPresent
		if !reachable {
			proven := !c.raiseOnly && !sub.UsedByPackages && complete && claim.SuppressesFinding()
			if p := prior[sub.FindingID]; p.negative != nil && !proven {
				if err := c.withdrawNegative(ctx, engagementID, sub.FindingID, p); err != nil {
					if failed = append(failed, err); ctx.Err() != nil {
						break
					}
					continue
				}
				minted++
				continue
			}
			if c.raiseOnly {
				// raise-only: never mint a not-reachable (suppressing) claim; prior tier stands. A reference that the
				// source alone cannot resolve is recorded as undecided, again only when the reasons change. A
				// partial scan can add a reason but not take one back.
				undecided := claim.Undecided()
				var last priorJudgment
				if p := prior[sub.FindingID]; p.decided {
					continue
				} else if p.undecided != nil {
					last = *p.undecided
				}
				if !analysis.SourceComplete {
					undecided.BlindConstructs = mergeSorted(undecided.BlindConstructs, last.claim.Undecided().BlindConstructs)
				}
				if slices.Equal(last.claim.UnresolvedReasons(), undecided.UnresolvedReasons()) {
					continue
				}
				last.unconfirmed = prior[sub.FindingID].unconfirmed
				if err := c.mint(ctx, engagementID, sub.FindingID, undecided, last); err != nil {
					if failed = append(failed, err); ctx.Err() != nil {
						break
					}
					continue
				}
				minted++
				continue
			}
			if sub.UsedByPackages {
				continue // the package can run without a first-party reference
			}
			if c.tier == judgment.Tier2 && !entrypointsPresent {
				// A Tier-2 call-graph "not reachable" with NO entry points is soft no-coverage, not a proof
				// of absence: fail open and leave the prior tier standing (EPIC #1042, 0.5, closes the
				// zero-entrypoint suppression hole). Tier-1 import reachability has no entry-point notion and
				// is unaffected.
				continue
			}
			if !complete {
				// The analyzer gave no result for a symbol of the subject, or the subject has none. An omitted symbol
				// can be reached, so the prior tier stands.
				continue
			}
		}
		if p := prior[sub.FindingID]; !p.id.IsZero() && !claim.Supersedes(p.claim) {
			continue // a same-or-stronger prior reachability judgment stands – don't churn
		}
		if err := c.mint(ctx, engagementID, sub.FindingID, claim, prior[sub.FindingID]); err != nil {
			if failed = append(failed, err); ctx.Err() != nil {
				break
			}
			continue
		}
		minted++
	}
	return minted, errors.Join(failed...)
}

// cacheFingerprint returns the content-addressed cache key for this run, or "" when caching must be skipped
// (no cache/fingerprinter wired, the fingerprinter failed, or a verdict-affecting input is unbound). "" is
// the single signal the read-through uses to disable BOTH Get and Put, so an incomplete key can never read
// or write a cached verdict. The fingerprinter runs once per Record on targetRef, binding the per-target
// source hash and environment; the analyzer + coverage-model versions are the coordinator's static inputs.
func (c *Coordinator) cacheFingerprint(ctx context.Context, targetRef string, allSymbols []string) string {
	if c.cache == nil || c.fingerprinter == nil {
		return ""
	}
	sourceHash, envFingerprint, err := c.fingerprinter.FingerprintSource(ctx, targetRef)
	if err != nil {
		return "" // could not trust the inputs -> recompute rather than risk a stale key
	}
	key := CacheKey{
		SourceHash:      sourceHash,
		Symbols:         allSymbols,
		Tier:            c.tier,
		AnalyzerVersion: c.analyzerVersion,
		CoverageModel:   c.coverageModel,
		EnvFingerprint:  envFingerprint,
	}
	if !key.Complete() {
		return ""
	}
	return key.Fingerprint()
}

// deterministicClaimConfidence is the claim's OWN self-reported confidence for a deterministic result:
// maximal (100) – the engine is fully confident in what it computed (the call graph, or the import set).
// This is deliberately distinct from the evidence/verdict score (verdict.DeterministicProofScore=90),
// which is where the over-approximation discount lives: the claim asserts itself with full confidence; the
// gate weighs how much we trust that assertion as publishable evidence.
const deterministicClaimConfidence = 100

// subjectClaim aggregates a subject's affected symbols into a claim at the coordinator's tier: reachable
// (with the proof path) if ANY affected symbol is reached, else not-reachable. reachable is true when at
// least one symbol was reached. complete is true only when EVERY symbol had a result, so the caller can tell
// a fully-decided not-reachable subject from one where a symbol was left unknown: concluding not-reachable
// from a partially-unknown subject would suppress a finding whose omitted symbol could be reached.
func subjectClaim(sub ports.ReachabilitySubject, reachableBy map[string]reachability.Result, tier judgment.ReachabilityTier, analysisBlind []string) (claim judgment.ReachabilityClaim, reachable bool, complete bool) {
	complete = len(sub.Symbols) > 0 // a subject with no symbols is not a decided not-reachable
	var unknown []string
	blind := newStringSet(analysisBlind) // analysis-wide blind spots taint every not_reachable verdict
	for _, sym := range sub.Symbols {
		r, ok := reachableBy[sym]
		if !ok {
			complete = false
			unknown = append(unknown, sym) // an affected symbol the analysis could not answer (EPIC #1042, 0.6)
			continue
		}
		if r.Reachable {
			return judgment.ReachabilityClaim{
				Reachable: judgment.Reachable, Tier: tier, Path: r.Path,
				Confidence: deterministicClaimConfidence,
			}, true, complete
		}
		blind.add(r.BlindConstructs...) // a per-symbol blind spot on this not-reachable symbol
	}
	// A not_reachable claim records the symbols it could not answer AND the constructs it was blind to, so
	// ProvedNotReachable / a reader refuses to suppress on a partial or blind subject (EPIC #1042, 0.6).
	return judgment.ReachabilityClaim{Reachable: judgment.NotReachable, Tier: tier, Confidence: deterministicClaimConfidence, UnknownSymbols: unknown, BlindConstructs: blind.sorted()}, false, complete
}

// stringSet is a small de-duplicating, order-stable string set used to merge blind-construct labels from the
// analysis-wide set and each not_reachable symbol without importing a helper package into this leaf usecase.
type stringSet struct {
	seen  map[string]bool
	items []string
}

func newStringSet(initial []string) stringSet {
	s := stringSet{seen: map[string]bool{}}
	s.add(initial...)
	return s
}

func (s *stringSet) add(vals ...string) {
	for _, v := range vals {
		if v == "" || s.seen[v] {
			continue
		}
		s.seen[v] = true
		s.items = append(s.items, v)
	}
}

func (s *stringSet) sorted() []string {
	if len(s.items) == 0 {
		return nil
	}
	out := append([]string(nil), s.items...)
	sort.Strings(out)
	return out
}

// priorJudgment pairs a stored reachability judgment with its decoded claim (append-only supersession
// never touches the prior row, so only its id + tier + claim are needed).
type priorJudgment struct {
	id          shared.ID
	tier        judgment.ReachabilityTier
	claim       judgment.ReachabilityClaim
	decided     bool           // a publishable verdict exists
	undecided   *priorJudgment // what this coordinator recorded last as undecided
	negativeIDs []shared.ID
	negative    *priorJudgment // the not_reachable of this coordinator that suppresses the finding and is not withdrawn
	// unconfirmed holds this coordinator's own proposals whose confirmation failed.
	unconfirmed            []judgment.Judgment
	unconfirmedWithdrawals []judgment.Judgment
}

// mergeSorted returns the distinct values of both lists in order.
func mergeSorted(a, b []string) []string {
	out := slices.Concat(a, b)
	slices.Sort(out)
	return slices.Compact(out)
}

// priorReachability indexes the strongest confirmed reachability judgment per finding subject. A proposal that
// nobody confirmed and a refuted one prove nothing, so they never hold a new result back. An undecided judgment is
// no proof, so any verdict wins over it.
func (c *Coordinator) priorReachability(ctx context.Context, engagementID shared.ID) (map[shared.ID]priorJudgment, error) {
	js, err := c.recorder.List(ctx, engagementID)
	if err != nil {
		return nil, fmt.Errorf("list prior judgments: %w", err)
	}
	out := map[shared.ID]priorJudgment{}
	js = judgment.WithoutWithdrawn(js)
	for _, j := range js {
		if j.Capability != judgment.CapReachability || j.SubjectKind != judgment.SubjectFinding || !j.Publishable() {
			continue
		}
		rc, ok := j.Claim.(judgment.ReachabilityClaim)
		if !ok {
			continue
		}
		if cur, seen := out[j.SubjectID]; seen && !rc.Supersedes(cur.claim) &&
			(cur.claim.Reachable != judgment.ReachUnknown || rc.Reachable != judgment.ReachUnknown) {
			continue // keep the strongest prior, by the order that decides whether a new claim supersedes it
		}
		out[j.SubjectID] = priorJudgment{id: j.ID, tier: rc.Tier, claim: rc, decided: rc.Decided()}
	}
	for _, j := range js { // oldest first, so the last one stays
		claim, ok := j.Claim.(judgment.ReachabilityClaim)
		if !ok || j.ProposedBy != c.proposer || j.SubjectKind != judgment.SubjectFinding {
			continue
		}
		p := out[j.SubjectID]
		switch {
		case j.State == judgment.StateProposed:
			if len(claim.WithdrawnIDs) > 0 {
				p.unconfirmedWithdrawals = append(p.unconfirmedWithdrawals, j)
			} else {
				p.unconfirmed = append(p.unconfirmed, j)
			}
		case claim.Reachable == judgment.ReachUnknown && j.Publishable():
			p.undecided = &priorJudgment{id: j.ID, tier: claim.Tier, claim: claim}
			p.unconfirmed = nil // the last undecided judgment counts, so an older proposal must not follow it
		case claim.SuppressesFinding() && j.Publishable():
			p.negative = &priorJudgment{id: j.ID, tier: claim.Tier, claim: claim}
			p.negativeIDs = append(p.negativeIDs, j.ID)
			p.unconfirmed = nil // an older proposal could not withdraw this one
		}
		out[j.SubjectID] = p
	}
	return out, nil
}

// withdraw takes back the negative verdicts that this coordinator gave for the subjects in earlier scans. This scan
// does not support them.
func (c *Coordinator) withdraw(ctx context.Context, engagementID shared.ID, subjects []ports.ReachabilitySubject) (int, error) {
	if len(subjects) == 0 || ctx.Err() != nil { // a scan that was stopped says nothing
		return 0, nil
	}
	prior, err := c.priorReachability(ctx, engagementID)
	if err != nil {
		return 0, err
	}
	withdrawn := 0
	var failed []error
	for _, sub := range subjects {
		p := prior[sub.FindingID]
		if p.negative == nil {
			continue
		}
		if err := c.withdrawNegative(ctx, engagementID, sub.FindingID, p); err != nil {
			if failed = append(failed, err); ctx.Err() != nil {
				break
			}
			continue
		}
		withdrawn++
	}
	return withdrawn, errors.Join(failed...)
}

// withdrawNegative records an undecided judgment after the negative one, and the audit entry names both.
func (c *Coordinator) withdrawNegative(ctx context.Context, engagementID, findingID shared.ID, p priorJudgment) error {
	p.negative.unconfirmed = p.unconfirmedWithdrawals
	slices.Sort(p.negativeIDs)
	return c.mint(ctx, engagementID, findingID, judgment.ReachabilityClaim{Reachable: judgment.ReachUnknown, Tier: c.tier, WithdrawnIDs: slices.Compact(p.negativeIDs)}, *p.negative)
}

// RecordAnswerable is Record for an analyzer that can answer only some of the subjects. The others lose the negative
// verdicts that this coordinator gave them in earlier scans, and so do all when err says that the analyzer found none.
func (c *Coordinator) RecordAnswerable(ctx context.Context, engagementID shared.ID, targetRef string, subjects, answerable []ports.ReachabilitySubject, err error) (int, error) {
	return c.withObservation(ctx, engagementID, func(ctx context.Context) (int, error) {
		if err != nil {
			withdrawn, werr := c.withdraw(ctx, engagementID, subjects)
			return withdrawn, errors.Join(err, werr)
		}
		answered := make(map[shared.ID]bool, len(answerable))
		for _, sub := range answerable {
			answered[sub.FindingID] = true
		}
		rest := slices.DeleteFunc(slices.Clone(subjects), func(sub ports.ReachabilitySubject) bool { return answered[sub.FindingID] })
		withdrawn, werr := c.withdraw(ctx, engagementID, rest)
		if len(answerable) == 0 || ctx.Err() != nil {
			return withdrawn, werr
		}
		minted, err := c.record(ctx, engagementID, targetRef, answerable) // a failed withdrawal holds no other verdict back
		return withdrawn + minted, errors.Join(werr, err)
	})
}

// Compare the stored form so a claim survives a JSON round trip.
func (p priorJudgment) matchingProposal(claim judgment.ReachabilityClaim) int {
	if len(p.unconfirmed) == 0 {
		return -1
	}
	want, err := json.Marshal(claim)
	if err != nil {
		return -1
	}
	return slices.IndexFunc(p.unconfirmed, func(j judgment.Judgment) bool {
		got, err := json.Marshal(j.Claim)
		return err == nil && bytes.Equal(got, want)
	})
}

// mint records the deterministic judgment via the audited propose→verify gate (tier-specific reserved
// identities, deterministic score, clean rationale) and, when it superseded a prior judgment, audits BOTH sides.
func (c *Coordinator) mint(ctx context.Context, engagementID, findingID shared.ID, claim judgment.ReachabilityClaim, prior priorJudgment) error {
	// A proposal that this coordinator could not confirm earlier is confirmed now, not proposed a second time.
	// Judgments are append-only, so a confirmation that keeps failing would otherwise add a row in every scan.
	i := prior.matchingProposal(claim)
	var proposed judgment.Judgment
	if i >= 0 {
		proposed = prior.unconfirmed[i]
	} else {
		var err error
		if proposed, err = c.recorder.Propose(ctx, c.proposer, engagementID, judgment.CapReachability, judgment.SubjectFinding, findingID, claim); err != nil {
			return fmt.Errorf("propose reachability judgment: %w", err)
		}
	}
	if _, err := c.recorder.Verify(ctx, c.verifier, engagementID, proposed.ID, verdict.DeterministicProofScore, c.proofRationale(claim), proposed.Version); err != nil {
		return fmt.Errorf("verify reachability judgment: %w", err)
	}
	if !prior.id.IsZero() { // append-only – the prior row is untouched; record the supersession with BOTH ids/tiers
		if err := c.audit.Record(ctx, ports.AuditEntry{
			Actor: c.verifier, Action: "judgment.superseded", Target: proposed.ID.String(),
			Metadata: map[string]string{
				"engagement": engagementID.String(), "subject": findingID.String(),
				"superseded_id": prior.id.String(), "superseded_tier": string(prior.tier),
				"superseding_tier": string(claim.Tier),
			},
			At: c.clock.Now(),
		}); err != nil {
			return fmt.Errorf("audit supersession: %w", err)
		}
	}
	return nil
}

// proofRationale renders the sealed verdict rationale from ONLY the tier-appropriate label + normalized
// importPath.Symbol / import frames (no file contents, env, or paths). The label honestly names the proof
// STRENGTH (tier-2 call-graph vs tier-1 import-reachability) so a weaker import proof is never sealed as a
// call-graph proof. The reachability.Result.Path is already a normalized symbol/import chain.
func (c *Coordinator) proofRationale(claim judgment.ReachabilityClaim) string {
	if claim.Reachable == judgment.Reachable {
		if len(claim.Path) > 0 {
			// A path can hold file names in any encoding, and a store may refuse text that is not UTF-8.
			text := strings.ToValidUTF8(c.proofLabel+": reachable via "+strings.Join(claim.Path, " → "), "\uFFFD")
			if len(text) > verdict.MaxRationaleBytes {
				// The claim keeps the full path; an over-long rationale would make the verdict invalid.
				text = strings.ToValidUTF8(text[:verdict.MaxRationaleBytes-len("...")], "") + "..."
			}
			return text
		}
		return c.proofLabel + ": the analyzed target references the dependency"
	}
	if claim.Reachable == judgment.ReachUnknown {
		if reasons := claim.UnresolvedReasons(); len(reasons) > 0 {
			return c.proofLabel + ": undecided, unresolved reference (" + strings.Join(reasons, ", ") + ")"
		}
		return c.proofLabel + ": undecided, the scan gives no verdict and withdraws an earlier explanation or not_reachable"
	}
	return c.proofLabel + ": no entrypoint reaches the affected symbol(s)"
}
