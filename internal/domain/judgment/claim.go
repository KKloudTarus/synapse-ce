package judgment

import (
	"bytes"
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"unicode"

	"github.com/KKloudTarus/synapse-ce/internal/domain/measure"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/domain/vex"
)

// driverRE constrains a risk-narrative driver to a closed token grammar – a lowercase token,
// optionally with a numeric comparator (e.g. "kev", "reachable", "epss>0.5", "cvss>=9") – so a
// model can never smuggle a free-text sentence into the one []string field of a Claim (so
// no LLM prose reaches a deliverable).
var driverRE = regexp.MustCompile(`^[a-z][a-z0-9_]*((<=|>=|==|!=|<|>)[0-9]+(\.[0-9]+)?)?$`)
var fingerprintRE = regexp.MustCompile(`^[a-z][a-z0-9_]{0,31}$|^[a-z][a-z0-9_]{0,15}_[a-f0-9]{64}$`)
var promotionRuleKeyRE = regexp.MustCompile(`^promotion\.[a-z][a-z0-9_.]*$`)
var promotionFingerprintRE = regexp.MustCompile(`^[a-f0-9]{64}$`)

// These fields can be proposed by an LLM before a verifier reviews the claim. Keep their wire
// representation bounded and token-shaped at the domain seam so model prose/control characters
// cannot be persisted and later rendered as a deterministic SAST finding.
var (
	cweRE      = regexp.MustCompile(`^CWE-[0-9]{1,9}$`)
	sastRuleRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:/-]*$`)
)

// Stable promotion rule identifiers. These constants are the canonical source of truth; the
// promotion catalog in internal/domain/promotion reuses them to avoid duplicated string
// vocabularies across domain packages.
const (
	RuleRuntimeReachableExposed  = "promotion.escalate.runtime_reachable_exposed"
	RuleDeterministicUnreachable = "promotion.deescalate.deterministic_unreachable"
	RuleUncertainCorroboration   = "promotion.review.uncertain_corroboration"
	RuleCorroboratingSignalLoss  = "promotion.deescalate.corroborating_signal_loss"
	// RuleTaintExploitPath escalates a finding when a proven taint exploit-path reaches its vulnerable API
	// (EPIC #1042 2.1). It is RAISE-ONLY and sticky: it only ever escalates, is applied at most once, and the
	// ABSENCE of a taint path never reverses it or de-escalates (a dataflow proof is sufficient, never
	// necessary). It never enters IsDeterministicReachabilityProof and never drives a not_affected.
	RuleTaintExploitPath = "promotion.escalate.taint_exploit_path"
	// RuleRuntimeLibraryLoaded escalates a finding when a monitored host is OBSERVED loading the shared
	// library the finding's OS package owns (EPIC #1042 #1061), matched by package ownership (dpkg/rpm/apk
	// file database), not a bare path string. Like RuleTaintExploitPath it is RAISE-ONLY and sticky: it only
	// ever escalates, is applied at most once, and the ABSENCE of a runtime load never reverses or
	// de-escalates it (observed execution is sufficient evidence, never necessary). Its runtime proof actors
	// never enter IsDeterministicReachabilityProof, so a runtime signal can never drive a not_affected.
	RuleRuntimeLibraryLoaded = "promotion.escalate.runtime_library_loaded"
)

// ExpectedEffect returns the PromotionChange that the given rule is allowed to produce.
// Unknown rules are rejected so claims cannot introduce new promotion behavior.
func ExpectedEffect(rule string) (PromotionChange, bool) {
	switch rule {
	case RuleRuntimeReachableExposed, RuleTaintExploitPath, RuleRuntimeLibraryLoaded:
		return PromotionEscalate, true
	case RuleDeterministicUnreachable, RuleCorroboratingSignalLoss:
		return PromotionDeescalate, true
	case RuleUncertainCorroboration:
		return PromotionFlagForReview, true
	default:
		return "", false
	}
}

// Reserved deterministic reachability proof identities. These are domain provenance
// vocabulary; use cases may mint claims with them but cannot define new proof engines.
const (
	ProofActorCallgraphScan   = "system:callgraph-scan"
	ProofActorCallgraphEngine = "system:callgraph-engine"
	ProofActorJSSymbolScan    = "system:jssymbol-scan"
	ProofActorJSSymbolEngine  = "system:jssymbol-engine"
	// The JavaScript call graph is another prover than the analysis of bindings above. A prover withdraws its own
	// verdicts, so two of them must not share an identity.
	ProofActorJSCallgraphScan   = "system:jscallgraph-scan"
	ProofActorJSCallgraphEngine = "system:jscallgraph-engine"
	ProofActorPySemanticScan    = "system:pysemantic-scan"
	ProofActorPySemanticEngine  = "system:pysemantic-engine"
	ProofActorJSImportScan      = "system:jsimport-scan"
	ProofActorJSImportEngine    = "system:jsimport-engine"
	ProofActorPyImportScan      = "system:pyimport-scan"
	ProofActorPyImportEngine    = "system:pyimport-engine"
	ProofActorRustImportScan    = "system:rustimport-scan"
	ProofActorRustImportEngine  = "system:rustimport-engine"
	// Rust affected-symbol reachability is a Tier-2 RAISE-ONLY signal: a source scan can prove a
	// qualified reference to a vulnerable function (raising urgency) but cannot prove ABSENCE (a method
	// call or macro cannot be tied to a crate without type resolution). Its actors are deliberately absent
	// from IsDeterministicReachabilityProof, so a Rust symbol verdict can never become a VEX not_affected.
	ProofActorRustSymbolScan   = "system:rustsymbol-scan"
	ProofActorRustSymbolEngine = "system:rustsymbol-engine"
	ProofActorPHPImportScan    = "system:phpimport-scan"
	ProofActorPHPImportEngine  = "system:phpimport-engine"
	ProofActorRubyImportScan   = "system:rubyimport-scan"
	ProofActorRubyImportEngine = "system:rubyimport-engine"
	// PHP / Ruby / .NET affected-symbol reachability is a Tier-2 RAISE-ONLY signal (EPIC #1042 3.3): a
	// source scan can prove a qualified reference to a curated vulnerable function (raising urgency) but
	// cannot prove ABSENCE (dynamic dispatch / reflection cannot be tied to a symbol without resolution).
	// These actors are deliberately absent from IsDeterministicReachabilityProof, so a symbol verdict can
	// never become a VEX not_affected.
	ProofActorPHPSymbolScan      = "system:phpsymbol-scan"
	ProofActorPHPSymbolEngine    = "system:phpsymbol-engine"
	ProofActorRubySymbolScan     = "system:rubysymbol-scan"
	ProofActorRubySymbolEngine   = "system:rubysymbol-engine"
	ProofActorDotNetSymbolScan   = "system:dotnetsymbol-scan"
	ProofActorDotNetSymbolEngine = "system:dotnetsymbol-engine"
	// C/C++ affected-symbol reachability is a Tier-2 RAISE-ONLY source signal (EPIC #1042 4.1): a source scan
	// can prove a qualified reference to a curated vulnerable function (raising urgency) but cannot prove
	// ABSENCE (macros, function pointers, dlopen/dlsym, textual #include, LTO/inlining, and mangling all hide
	// calls). These actors are deliberately absent from IsDeterministicReachabilityProof, so a C/C++ symbol
	// verdict can never become a VEX not_affected.
	ProofActorCppSymbolScan   = "system:cppsymbol-scan"
	ProofActorCppSymbolEngine = "system:cppsymbol-engine"
	// Go-binary affected-symbol reachability is a Tier-2 RAISE-ONLY signal (EPIC #1034 D4.8): the PRESENCE of
	// a matched vulnerable function in a compiled Go binary's .gopclntab raises urgency, but ABSENCE is no
	// coverage (a stripped-of-pclntab, inlined, dead-code-eliminated, or non-Go binary hides symbols), never
	// not_reachable. These actors are deliberately absent from IsDeterministicReachabilityProof, so a Go-binary
	// symbol verdict can never become a VEX not_affected.
	ProofActorGoBinarySymbolScan   = "system:gobinsymbol-scan"
	ProofActorGoBinarySymbolEngine = "system:gobinsymbol-engine"
	// Runtime reachability is OBSERVED execution on a monitored host (EPIC #1042 #1060/#1061): a process ran
	// (exec), loaded a shared library (lib-loaded), or hit a symbol (symbol-hit). It is RAISE-ONLY: presence
	// raises urgency, absence is never proof of unreachability (a host may not have exercised the path yet).
	// These actors are deliberately absent from IsDeterministicReachabilityProof, so a runtime verdict can
	// never become a VEX not_affected.
	ProofActorRuntimeExecScan        = "system:runtime-exec-scan"
	ProofActorRuntimeExecEngine      = "system:runtime-exec-engine"
	ProofActorRuntimeLibLoadedScan   = "system:runtime-libloaded-scan"
	ProofActorRuntimeLibLoadedEngine = "system:runtime-libloaded-engine"
	ProofActorRuntimeSymbolHitScan   = "system:runtime-symbolhit-scan"
	ProofActorRuntimeSymbolHitEngine = "system:runtime-symbolhit-engine"
	// .NET build-aware reachability is a Tier-1 proof, but unlike the source-only import scanners it does
	// not guess a package's namespace from its id (AWSSDK.S3 ships the Amazon.S3 namespace): it reads the
	// package's REAL exported namespaces from its restored assemblies, so a not-reachable conclusion is a
	// sound deterministic proof. It fails closed to unknown (mints nothing) whenever the restore graph,
	// assembly metadata, or source observation is incomplete.
	ProofActorDotNetReachScan   = "system:dotnetreach-scan"
	ProofActorDotNetReachEngine = "system:dotnetreach-engine"
	// JVM class-reachability is a Tier-1.5 signal: stronger than an import (the app's class-reference
	// closure reaches the dependency's classes) but weaker than a call-graph proof, and coarse +
	// reflection-blind, so it must only DEPRIORITIZE. Its actors are deliberately absent from
	// IsDeterministicReachabilityProof (Tier-1.5 is never a promotable proof), so a JVM not-reachable
	// verdict can never become a VEX not_affected.
	ProofActorJVMClassScan   = "system:jvmclass-scan"
	ProofActorJVMClassEngine = "system:jvmclass-engine"
)

// IsDeterministicReachabilityProof reports whether the distinct reserved identities
// prove the supplied reachability tier. Unknown identities fail closed.
func IsDeterministicReachabilityProof(tier ReachabilityTier, proposer, verifier string) bool {
	switch tier {
	case Tier2:
		return (proposer == ProofActorCallgraphScan && verifier == ProofActorCallgraphEngine) ||
			(proposer == ProofActorJSSymbolScan && verifier == ProofActorJSSymbolEngine) ||
			(proposer == ProofActorJSCallgraphScan && verifier == ProofActorJSCallgraphEngine) ||
			(proposer == ProofActorPySemanticScan && verifier == ProofActorPySemanticEngine)
	case Tier1:
		return (proposer == ProofActorJSImportScan && verifier == ProofActorJSImportEngine) ||
			(proposer == ProofActorPyImportScan && verifier == ProofActorPyImportEngine) ||
			(proposer == ProofActorRustImportScan && verifier == ProofActorRustImportEngine) ||
			(proposer == ProofActorPHPImportScan && verifier == ProofActorPHPImportEngine) ||
			(proposer == ProofActorRubyImportScan && verifier == ProofActorRubyImportEngine) ||
			(proposer == ProofActorDotNetReachScan && verifier == ProofActorDotNetReachEngine)
	default:
		return false
	}
}

// maxClaimPathElems / maxClaimPathElemLen bound a reachability claim's call/dependency path so a
// hostile or runaway proposer (agent or HTTP) cannot seal an unbounded path into the evidence ledger
// + claim JSONB. Generous (a real path is far smaller); fail-closed at the one seam every propose
// path funnels through (judgment.New → canonicalizeClaim → Validate).
const (
	maxClaimPathElems   = 128
	maxClaimPathElemLen = 256
	maxSASTLocationLen  = 512
	maxSASTRuleLen      = 128
	maxSASTSymbolLen    = 512
	maxSASTSinkSymbols  = 64
	maxSASTCorrelations = 128
	// MaxSASTDataFlowSteps caps the structured witness admitted to the judgment ledger.
	MaxSASTDataFlowSteps = 64
	maxRiskDrivers       = 32
)

// Claim is the TYPED, capability-discriminated payload of a Judgment. It is NEVER free prose
// report templates render its fields; the model's rationale lives only in sealed
// evidence. Each capability has one concrete Claim type; the JSON envelope carries the discriminant
// so a stored claim decodes FAIL-CLOSED on an unknown capability or a body that doesn't match its
// discriminant – no free-text passthrough can reach a deliverable.
type Claim interface {
	Capability() Capability
	Validate() error
}

// ReachabilityState is the closed verdict vocabulary of a reachability judgment. The wire
// values are stable (persisted in the claim JSONB + consumed by OpenVEX justification mapping).
type ReachabilityState string

const (
	Reachable ReachabilityState = "reachable"
	// ConditionallyReachable: the vulnerable code is reached, but only under a precondition that is not
	// (yet) proven, e.g. a taint flow that reaches the sink but whose required label combination is not
	// fully satisfied. It is MORE exploitable than not_reachable and less than a proven reachable, and it is
	// NEVER a suppressing verdict: an unproven precondition must never mint an OpenVEX not_affected (EPIC
	// #1042 2.3). SuppressesFinding is false for it (it is not NotReachable), so no reader can suppress on it.
	ConditionallyReachable ReachabilityState = "conditionally_reachable"
	NotReachable           ReachabilityState = "not_reachable"
	ReachUnknown           ReachabilityState = "unknown"
)

// Valid reports whether s is a known reachability verdict (fail-closed: anything else is rejected).
func (s ReachabilityState) Valid() bool {
	switch s {
	case Reachable, ConditionallyReachable, NotReachable, ReachUnknown:
		return true
	}
	return false
}

// ReachabilityTier is the analysis tier that produced a verdict, ordered by strength of proof
// tier-0 = dependency-graph presence · tier-1 = direct import · tier-1.5 = bounded
// source call-path · tier-2 = call-graph proof · tier-runtime = OBSERVED execution on a
// monitored host. A higher-ranked tier OVERRIDES a lower one.
type ReachabilityTier string

const (
	Tier0   ReachabilityTier = "tier-0"
	Tier1   ReachabilityTier = "tier-1"
	Tier1_5 ReachabilityTier = "tier-1.5"
	Tier2   ReachabilityTier = "tier-2"
	// TierRuntime is a live host OBSERVATION (EPIC #1042 #1060/#1061): a process ran, loaded a shared
	// library, or hit a symbol. It is the strongest evidence that a path is reachable (it actually
	// executed), so it outranks every static tier. It is RAISE-ONLY: it only ever mints reachable, and its
	// actors are absent from IsDeterministicReachabilityProof, so SuppressesFinding falls through to false
	// for it. Absence of an observation is never proof of unreachability, so it never mints not_reachable.
	TierRuntime ReachabilityTier = "tier-runtime"
)

// Rank orders tiers by strength of proof (higher = stronger); 0 ⇒ unknown/invalid. Compare ranks to
// decide whether a new verdict supersedes a stored one (a Tier-2 proof overrides a Tier-1.5 claim).
func (t ReachabilityTier) Rank() int {
	switch t {
	case Tier0:
		return 1
	case Tier1:
		return 2
	case Tier1_5:
		return 3
	case Tier2:
		return 4
	case TierRuntime:
		return 5
	}
	return 0
}

// Valid reports whether t is a known tier (fail-closed).
func (t ReachabilityTier) Valid() bool { return t.Rank() > 0 }

// ReachabilityClaim is the typed result of a reachability judgment: whether the vulnerable
// symbol is reachable, by which tier, and along what call path. Confidence is 0..100.
type ReachabilityClaim struct {
	WithdrawnIDs []shared.ID       `json:"withdrawn_ids,omitempty"`
	Reachable    ReachabilityState `json:"reachable"`
	Tier         ReachabilityTier  `json:"tier"`
	Path         []string          `json:"path,omitempty"`
	Confidence   int               `json:"confidence"`
	// Coverage carries the sound-suppression evidence (EPIC #1042, 0.6): whether the analysis had a
	// non-empty entry-point set, which of the finding's affected symbols it could NOT answer, and which
	// reachable-surface constructs it is blind to (reflection, dynamic dispatch, ...). A not_reachable that
	// does not satisfy ProvedNotReachable must never drive an OpenVEX not_affected. Empty on a reachable
	// claim and on the pre-coverage analyzers that do not yet populate it (they stay raise-only or rely on
	// the coordinator's tier-scoped guard).
	EntrypointsPresent bool     `json:"entrypoints_present,omitempty"`
	UnknownSymbols     []string `json:"unknown_symbols,omitempty"`
	BlindConstructs    []string `json:"blind_constructs,omitempty"`
}

// rank orders reachability STATES within a single tier so a weaker state can never shadow a stronger one
// (EPIC #1042, 0.4): reachable is strongest, then the future conditionally_reachable (reserved rank 2),
// then not_reachable, then unknown/invalid. A proven reachable must supersede a same-tier not_reachable, or
// a later weak verdict would hide a real vulnerability.
func (s ReachabilityState) Rank() int {
	switch s {
	case Reachable:
		return 3
	case ConditionallyReachable:
		return 2
	case NotReachable:
		return 1
	default:
		return 0
	}
}

// ProvedNotReachable reports whether a not_reachable claim is a SOUND suppression: it answered every affected
// symbol (no UnknownSymbols) and hit no blind construct on the reachable surface. It intentionally does not
// itself require entry points, because Tier-1 import reachability has no call-graph entry-point notion; the
// call-graph tiers add the entry-point requirement in the coordinator. Only a ProvedNotReachable claim may
// drive an OpenVEX not_affected.
func (c ReachabilityClaim) ProvedNotReachable() bool {
	return c.Reachable == NotReachable && len(c.UnknownSymbols) == 0 && len(c.BlindConstructs) == 0
}

// SuppressesFinding reports whether this claim is a SOUND basis for hiding or downgrading a finding: an
// OpenVEX not_affected justification, an attack-path exclusion, a promotion de-escalation, or an SLA
// urgency subtraction. Every reader that would drop or lower a finding on a not_reachable MUST gate on
// this, not on Reachable == NotReachable alone, because a legacy or agent-proposed claim can reach a
// reader without passing the coordinator's mint-time coverage guard (EPIC #1042, 0.6). It requires
// ProvedNotReachable AND a tier whose negative is a sound proof of absence:
//   - Tier-1 (import): the vulnerable package is not imported; there is no entry-point notion.
//   - Tier-2 (call-graph): valid only relative to a recorded entry-point set, so EntrypointsPresent
//     is required; a missing/empty value decodes as false, failing the gate closed.
//
// Tier-0 (dependency-graph presence) and Tier-1.5 (bounded source call-path, e.g. the JVM class-reference
// closure) are NOT sound proofs of absence: a Tier-1.5 negative is blind to reflection and dynamic
// dispatch beyond its bound, so it must only ever RAISE (mint reachable) and never hide a finding. This
// matches IsDeterministicReachabilityProof, which recognises a deterministic proof only at Tier-1 and
// Tier-2. Raising urgency on a reachable claim needs no such gate and is unaffected.
func (c ReachabilityClaim) SuppressesFinding() bool {
	if !c.ProvedNotReachable() {
		return false
	}
	switch c.Tier {
	case Tier1:
		return true
	case Tier2:
		return c.EntrypointsPresent
	default:
		return false
	}
}

// Capability identifies this claim's brain.
func (ReachabilityClaim) Capability() Capability { return CapReachability }

// ReachabilitySignalRank returns the authoritative-selection ranking (tierRank, stateRank) of a
// reachability verdict, given whether a not_reachable is a proven suppression (SuppressesFinding). It is
// the single source of truth for supersession ordering, shared by the domain Supersedes and the
// promotion/vulnerabilityevaluation projections that cannot hold the full claim.
//
// A reachable verdict and a PROVEN not_reachable rank by proof tier then state, so a stronger tier
// legitimately refines a weaker one (a proven Tier-2 not_reachable overrides a Tier-1 reachable). An
// UNPROVEN not_reachable carries no more information than "unknown": it is demoted to (0,0), below every
// valid-tier signal, so it can neither suppress a finding nor shadow a reachable claim (which would wrongly
// blunt urgency). An "unknown" claim ranks the same: it records why nothing was decided. (0,0) is "no authority".
func ReachabilitySignalRank(tier ReachabilityTier, state ReachabilityState, suppresses bool) (int, int) {
	if state.Rank() == 0 || state == NotReachable && !suppresses {
		return 0, 0
	}
	return tier.Rank(), state.Rank()
}

// Supersedes reports whether this claim should override prior. A stronger PROOF (a reachable or a proven
// not_reachable at a higher tier) supersedes a weaker one, whether they agree or contradict; at equal tier
// the stronger state wins (a proven reachable supersedes a same-tier not_reachable). An UNPROVEN
// not_reachable is demoted below every valid-tier signal, so a higher-tier unproven negative can no longer
// shadow a lower-tier reachable. Same-or-lower authority does NOT supersede (no churn), and an
// unknown/invalid tier can neither supersede nor be preserved against a valid tier.
func (c ReachabilityClaim) Supersedes(prior ReachabilityClaim) bool {
	ct, cs := ReachabilitySignalRank(c.Tier, c.Reachable, c.SuppressesFinding())
	pt, ps := ReachabilitySignalRank(prior.Tier, prior.Reachable, prior.SuppressesFinding())
	if ct != pt {
		return ct > pt
	}
	return cs > ps
}

// WithoutWithdrawn removes explicitly withdrawn negatives from the same finding and prover.
func WithoutWithdrawn(js []Judgment) []Judgment {
	type key struct {
		engagement, finding shared.ID
		proposer            string
		id                  shared.ID
	}
	withdrawn := map[key]bool{}
	for _, j := range js {
		if c, ok := findingReachability(j); ok && c.Reachable == ReachUnknown {
			for _, id := range c.WithdrawnIDs {
				withdrawn[key{j.EngagementID, j.SubjectID, j.ProposedBy, id}] = true
			}
		}
	}
	if len(withdrawn) == 0 {
		return js
	}
	out := make([]Judgment, 0, len(js))
	for _, j := range js {
		if c, ok := findingReachability(j); ok && c.Reachable == NotReachable && withdrawn[key{j.EngagementID, j.SubjectID, j.ProposedBy, j.ID}] {
			continue
		}
		out = append(out, j)
	}
	return out
}

// findingReachability returns the claim of a publishable judgment about the reachability of a finding.
func findingReachability(j Judgment) (ReachabilityClaim, bool) {
	if j.Capability != CapReachability || j.SubjectKind != SubjectFinding || !j.Publishable() {
		return ReachabilityClaim{}, false
	}
	claim, ok := j.Claim.(ReachabilityClaim)
	return claim, ok
}

// WinningReachabilityClaims resolves the WINNING reachability claim per finding-subject id from a judgment
// list: only PUBLISHABLE (confirmed + evidence-gated), finding-scoped reachability claims are considered, and
// a superseding claim (stronger tier, then stronger state) hides a stale one. Every consumer that reconciles
// a vendor assertion against Synapse's own verdict (VEX export AND VEX apply/reapply) must read this ONE
// snapshot, so the two surfaces can never disagree about whether a finding is reachable (EPIC #1042, 0.4).
func WinningReachabilityClaims(js []Judgment) map[string]ReachabilityClaim {
	winner := map[string]ReachabilityClaim{}
	for _, j := range WithoutWithdrawn(js) {
		if !j.Publishable() || j.Capability != CapReachability || j.SubjectKind != SubjectFinding {
			continue
		}
		rc, ok := j.Claim.(ReachabilityClaim)
		if !ok {
			continue
		}
		id := j.SubjectID.String()
		if cur, exists := winner[id]; !exists || rc.Supersedes(cur) {
			winner[id] = rc
		}
	}
	return winner
}

// ReachableFindingIDs is the id set of findings whose WINNING reachability claim is Reachable: Synapse
// independently proved the vulnerable code is reached.
func ReachableFindingIDs(winner map[string]ReachabilityClaim) map[string]bool {
	out := map[string]bool{}
	for id, rc := range winner {
		if rc.Reachable == Reachable {
			out[id] = true
		}
	}
	return out
}

// SuppressionResistantFindingIDs is the id set a vendor/human `not_affected` must never suppress: a finding
// Synapse proved Reachable, OR one it proved ConditionallyReachable (reachable under a precondition). A
// conditional reach is still a potentially-real vulnerability, so treating it as suppression-resistant is the
// #1-bar-safe direction: it over-reports (export upgrades to `affected`, apply refuses the suppression)
// rather than let an assertion hide a finding that may be exploitable. Both the VEX export and the VEX
// apply/reapply paths reconcile against THIS set, so the two surfaces protect exactly the same findings.
// (ConditionallyReachable is a reserved state no tier emits yet; including it here fixes the semantics ahead
// of the first tier that does, with no behavior change until then.)
func SuppressionResistantFindingIDs(winner map[string]ReachabilityClaim) map[string]bool {
	out := ReachableFindingIDs(winner)
	for id, rc := range winner {
		if rc.Reachable == ConditionallyReachable {
			out[id] = true
		}
	}
	return out
}

// Validate enforces the closed verdict + tier vocabularies and a 0..100 confidence.
func (c ReachabilityClaim) Validate() error {
	if len(c.WithdrawnIDs) > 0 {
		if c.Reachable != ReachUnknown || len(c.WithdrawnIDs) > 4096 {
			return fmt.Errorf("%w: invalid withdrawn judgments", shared.ErrValidation)
		}
		for i, id := range c.WithdrawnIDs {
			if id.IsZero() || len(id) > 256 || (i > 0 && c.WithdrawnIDs[i-1] >= id) {
				return fmt.Errorf("%w: withdrawn judgments must be sorted and distinct", shared.ErrValidation)
			}
		}
	}
	if !c.Reachable.Valid() {
		return fmt.Errorf("%w: reachability must be reachable|not_reachable|unknown, got %q", shared.ErrValidation, c.Reachable)
	}
	if !c.Tier.Valid() {
		return fmt.Errorf("%w: reachability tier %q is unknown", shared.ErrValidation, c.Tier)
	}
	if c.Confidence < 0 || c.Confidence > 100 {
		return fmt.Errorf("%w: reachability confidence must be 0..100, got %d", shared.ErrValidation, c.Confidence)
	}
	if len(c.Path) > maxClaimPathElems {
		return fmt.Errorf("%w: reachability path has too many elements (%d > %d)", shared.ErrValidation, len(c.Path), maxClaimPathElems)
	}
	for _, p := range c.Path {
		if len(p) > maxClaimPathElemLen {
			return fmt.Errorf("%w: a reachability path element exceeds %d bytes", shared.ErrValidation, maxClaimPathElemLen)
		}
	}
	return nil
}

// SASTClaim is the typed result of a SAST judgment: the weakness (CWE), where, and the
// rule that fired. No free-text – a "hardcoded secret at L42" finding renders from these fields.
type SASTClaim struct {
	CWE          string                   `json:"cwe"`
	Location     string                   `json:"location"` // path[:line]
	Rule         string                   `json:"rule"`
	AssetID      shared.ID                `json:"asset_id"`
	DataFlow     *SASTDataFlow            `json:"data_flow,omitempty"`
	SinkSymbols  []string                 `json:"sink_symbols,omitempty"`
	Correlations []SASTFindingCorrelation `json:"correlations,omitempty"`
}

// SASTFindingCorrelation is an evidence-bearing relation from a taint-flow judgment to an existing SCA
// finding. A data-flow judgment deliberately remains about SubjectDataFlow: this relation records which
// SubjectFinding it can raise, never changes the judgment subject or turns an unmatched flow into a finding.
// SinkSymbol and AffectedSymbol preserve the exact symmetric symbol match used to make the link auditable.
type SASTFindingCorrelation struct {
	FindingID      shared.ID `json:"finding_id"`
	SinkSymbol     string    `json:"sink_symbol"`
	AffectedSymbol string    `json:"affected_symbol"`
}

// SASTFlowLocation is a source-only point in a repository-relative file. Columns are zero-based UTF-8
// byte offsets. It intentionally carries no source line, expression text, value id, or local root path.
type SASTFlowLocation struct {
	File   string `json:"file"`
	Line   int    `json:"line"`
	Column int    `json:"column"`
}

// SASTDataFlow is a bounded source-to-sink witness attached to a proposed SAST claim. Steps are ordered
// and include Source and Sink. CoverageComplete describes the whole semantic analysis, not confidence in
// the positive witness; GraphTruncated is surfaced separately so consumers never infer a clean result.
type SASTDataFlow struct {
	Language         string             `json:"language"`
	Source           SASTFlowLocation   `json:"source"`
	Sink             SASTFlowLocation   `json:"sink"`
	Steps            []SASTFlowLocation `json:"steps"`
	CoverageComplete bool               `json:"coverage_complete"`
	GraphTruncated   bool               `json:"graph_truncated"`
}

func (l SASTFlowLocation) validate() error {
	canonical, err := measure.CanonicalPath(l.File)
	if err != nil || canonical == "" || canonical != l.File || len(l.File) > maxSASTLocationLen {
		return fmt.Errorf("%w: sast data-flow file must be a bounded canonical relative path", shared.ErrValidation)
	}
	if l.Line < 1 || l.Column < 0 {
		return fmt.Errorf("%w: sast data-flow position is invalid", shared.ErrValidation)
	}
	return nil
}

func (d SASTDataFlow) validate() error {
	switch d.Language {
	case "python", "javascript", "java":
	default:
		return fmt.Errorf("%w: sast data-flow language is unknown", shared.ErrValidation)
	}
	if len(d.Steps) == 0 || len(d.Steps) > MaxSASTDataFlowSteps {
		return fmt.Errorf("%w: sast data-flow must have 1..%d steps", shared.ErrValidation, MaxSASTDataFlowSteps)
	}
	if err := d.Source.validate(); err != nil {
		return err
	}
	if err := d.Sink.validate(); err != nil {
		return err
	}
	for _, step := range d.Steps {
		if err := step.validate(); err != nil {
			return err
		}
	}
	if d.Steps[0] != d.Source || d.Steps[len(d.Steps)-1] != d.Sink {
		return fmt.Errorf("%w: sast data-flow steps must be anchored by source and sink", shared.ErrValidation)
	}
	return nil
}

// DASTClaim is the typed result of a dynamic check. Source and Fingerprint are
// stable tokens supplied by the first-party check corpus and identify the exact
// runtime observation without carrying response content or credentials.
type DASTClaim struct {
	CWE             string `json:"cwe"`
	Location        string `json:"location"`
	Rule            string `json:"rule"`
	Source          string `json:"source"`
	Fingerprint     string `json:"fingerprint"`
	ProofEvidenceID string `json:"proof_evidence_id"`
}

// Capability identifies this claim's brain.
func (DASTClaim) Capability() Capability { return CapDAST }

// Validate requires structured finding fields and stable, secret-free dedup tokens.
func (c DASTClaim) Validate() error {
	if strings.TrimSpace(c.CWE) == "" || strings.TrimSpace(c.Location) == "" || strings.TrimSpace(c.Rule) == "" {
		return fmt.Errorf("%w: dast claim requires a CWE, location, and rule", shared.ErrValidation)
	}
	if !driverRE.MatchString(c.Source) || !fingerprintRE.MatchString(c.Fingerprint) {
		return fmt.Errorf("%w: dast claim source and fingerprint must be lowercase tokens", shared.ErrValidation)
	}
	if strings.TrimSpace(c.ProofEvidenceID) == "" {
		return fmt.Errorf("%w: dast claim requires sealed proof evidence", shared.ErrValidation)
	}
	return nil
}

// Capability identifies this claim's brain.
func (SASTClaim) Capability() Capability { return CapSAST }

// Validate requires bounded, structured fields that make a SAST hit renderable + dedupable.
func (c SASTClaim) Validate() error {
	if !cweRE.MatchString(c.CWE) {
		return fmt.Errorf("%w: sast claim CWE must be a token like CWE-89", shared.ErrValidation)
	}
	if strings.TrimSpace(c.Location) == "" {
		return fmt.Errorf("%w: sast claim requires a location", shared.ErrValidation)
	}
	if len(c.Location) > maxSASTLocationLen {
		return fmt.Errorf("%w: sast claim location exceeds %d bytes", shared.ErrValidation, maxSASTLocationLen)
	}
	for _, r := range c.Location {
		if unicode.IsControl(r) {
			return fmt.Errorf("%w: sast claim location contains control characters", shared.ErrValidation)
		}
	}
	if len(c.Rule) > maxSASTRuleLen || !sastRuleRE.MatchString(c.Rule) {
		return fmt.Errorf("%w: sast claim rule must be a structured token of at most %d bytes", shared.ErrValidation, maxSASTRuleLen)
	}
	if len(c.SinkSymbols) > maxSASTSinkSymbols {
		return fmt.Errorf("%w: sast claim has too many sink symbols (%d > %d)", shared.ErrValidation, len(c.SinkSymbols), maxSASTSinkSymbols)
	}
	sinks := make(map[string]struct{}, len(c.SinkSymbols))
	for _, symbol := range c.SinkSymbols {
		if err := validateSASTSymbol(symbol); err != nil {
			return err
		}
		if _, duplicate := sinks[symbol]; duplicate {
			return fmt.Errorf("%w: sast claim repeats sink symbol %q", shared.ErrValidation, symbol)
		}
		sinks[symbol] = struct{}{}
	}
	if len(c.Correlations) > maxSASTCorrelations {
		return fmt.Errorf("%w: sast claim has too many finding correlations (%d > %d)", shared.ErrValidation, len(c.Correlations), maxSASTCorrelations)
	}
	correlations := make(map[string]struct{}, len(c.Correlations))
	for _, link := range c.Correlations {
		if link.FindingID.IsZero() {
			return fmt.Errorf("%w: sast finding correlation requires a finding id", shared.ErrValidation)
		}
		if err := validateSASTSymbol(link.SinkSymbol); err != nil {
			return err
		}
		if err := validateSASTSymbol(link.AffectedSymbol); err != nil {
			return err
		}
		if _, present := sinks[link.SinkSymbol]; !present {
			return fmt.Errorf("%w: sast finding correlation sink %q is not declared by the claim", shared.ErrValidation, link.SinkSymbol)
		}
		key := link.FindingID.String() + "\x00" + link.SinkSymbol + "\x00" + link.AffectedSymbol
		if _, duplicate := correlations[key]; duplicate {
			return fmt.Errorf("%w: sast claim repeats a finding correlation", shared.ErrValidation)
		}
		correlations[key] = struct{}{}
	}
	if c.DataFlow != nil {
		if err := c.DataFlow.validate(); err != nil {
			return err
		}
	}
	return nil
}

func validateSASTSymbol(symbol string) error {
	if symbol == "" || strings.TrimSpace(symbol) != symbol || len(symbol) > maxSASTSymbolLen {
		return fmt.Errorf("%w: sast symbol must be a non-empty bounded token", shared.ErrValidation)
	}
	for _, r := range symbol {
		if unicode.IsControl(r) {
			return fmt.Errorf("%w: sast symbol contains control characters", shared.ErrValidation)
		}
	}
	return nil
}

// CorrelatedFindingIDs returns the distinct SCA findings linked by this SAST claim in stable order.
// A correlation is evidence for a later raise-only promotion decision; it does not change the SAST
// judgment's subject or decide a severity by itself.
func (c SASTClaim) CorrelatedFindingIDs() []shared.ID {
	if len(c.Correlations) == 0 {
		return nil
	}
	seen := make(map[shared.ID]struct{}, len(c.Correlations))
	out := make([]shared.ID, 0, len(c.Correlations))
	for _, link := range c.Correlations {
		if link.FindingID.IsZero() {
			continue
		}
		if _, exists := seen[link.FindingID]; exists {
			continue
		}
		seen[link.FindingID] = struct{}{}
		out = append(out, link.FindingID)
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}

// RiskNarrativeClaim explains the Go-computed priority via STRUCTURED drivers (never prose):
// the renderer composes the sentence from these fields. It is NOT evidence-gated – there is
// nothing to "refute at 75"; a human accepts it.
type RiskNarrativeClaim struct {
	Drivers  []string `json:"drivers"`  // e.g. "kev", "epss>0.5", "cvss>=9", "reachable"
	Priority int      `json:"priority"` // 1..5 (mirrors the Go-computed priority)
}

// Capability identifies this claim's brain.
func (RiskNarrativeClaim) Capability() Capability { return CapRiskNarrative }

// Validate requires at least one driver and a 1..5 priority.
func (c RiskNarrativeClaim) Validate() error {
	if len(c.Drivers) == 0 {
		return fmt.Errorf("%w: risk narrative requires at least one driver", shared.ErrValidation)
	}
	if len(c.Drivers) > maxRiskDrivers {
		return fmt.Errorf("%w: risk narrative has too many drivers (%d > %d)", shared.ErrValidation, len(c.Drivers), maxRiskDrivers)
	}
	for _, d := range c.Drivers {
		if len(d) > 64 || !driverRE.MatchString(d) {
			return fmt.Errorf("%w: risk-narrative driver %q must be a token like kev|reachable|epss>0.5|cvss>=9 (no free text)", shared.ErrValidation, d)
		}
	}
	if c.Priority < 1 || c.Priority > 5 {
		return fmt.Errorf("%w: risk narrative priority must be 1..5, got %d", shared.ErrValidation, c.Priority)
	}
	return nil
}

// CritiqueVerdict is the closed adversarial verdict on a finding: does it survive refutation?
type CritiqueVerdict string

const (
	CritiqueRefuted   CritiqueVerdict = "refuted"   // the finding does not hold – a suspected false positive
	CritiqueSound     CritiqueVerdict = "sound"     // the finding survives adversarial review
	CritiqueUncertain CritiqueVerdict = "uncertain" // inconclusive
)

// Valid reports whether v is a known critique verdict (fail-closed).
func (v CritiqueVerdict) Valid() bool {
	switch v {
	case CritiqueRefuted, CritiqueSound, CritiqueUncertain:
		return true
	}
	return false
}

// CritiqueClaim is the typed result of an adversarial critique: an attempt to REFUTE a finding,
// with a STRUCTURED driver (the refutation category – never free prose) and a confidence. A
// confirmed "refuted" critique flags the finding as suspected-FP for a human; it never auto-suppresses
// (fail-safe – a wrong critique cannot publish a falsehood).
type CritiqueClaim struct {
	Verdict    CritiqueVerdict `json:"verdict"`
	Driver     string          `json:"driver"` // closed token, e.g. "not_reachable", "version_mismatch", "false_match"
	Confidence int             `json:"confidence"`
}

// Capability identifies this claim's brain.
func (CritiqueClaim) Capability() Capability { return CapCritique }

// Validate enforces the closed verdict vocabulary, the driver token grammar, and a 0..100 confidence.
func (c CritiqueClaim) Validate() error {
	if !c.Verdict.Valid() {
		return fmt.Errorf("%w: critique verdict must be refuted|sound|uncertain, got %q", shared.ErrValidation, c.Verdict)
	}
	if len(c.Driver) > 64 || !driverRE.MatchString(c.Driver) {
		return fmt.Errorf("%w: critique driver %q must be a token like not_reachable|version_mismatch (no free text)", shared.ErrValidation, c.Driver)
	}
	if c.Confidence < 0 || c.Confidence > 100 {
		return fmt.Errorf("%w: critique confidence must be 0..100, got %d", shared.ErrValidation, c.Confidence)
	}
	return nil
}

// StrideCategory is one STRIDE threat class (closed vocabulary; the renderer composes the human sentence
// from this + the threatened subject element – never free prose).
type StrideCategory string

const (
	Spoofing             StrideCategory = "spoofing"
	Tampering            StrideCategory = "tampering"
	Repudiation          StrideCategory = "repudiation"
	InfoDisclosure       StrideCategory = "info_disclosure"
	DenialOfService      StrideCategory = "denial_of_service"
	ElevationOfPrivilege StrideCategory = "elevation_of_privilege"
)

// Valid reports whether s is a known STRIDE category.
func (s StrideCategory) Valid() bool {
	switch s {
	case Spoofing, Tampering, Repudiation, InfoDisclosure, DenialOfService, ElevationOfPrivilege:
		return true
	}
	return false
}

// ThreatClaim is a proposed STRIDE threat over the architecture model: the STRIDE
// category, plus the optional Asset.ID at risk (e.g. the classified data an info-disclosure exposes) – both
// STRUCTURED tokens, never free prose. The threatened model element (a component or data flow) is the
// Judgment's SUBJECT (SubjectComponent / SubjectDataFlow), not part of the claim. Gated: a human verifier
// ratifies it ("human-confirmed"); the agent only ever proposes it at score 0.
type ThreatClaim struct {
	Category StrideCategory `json:"category"`
	Asset    string         `json:"asset"` // legacy display text; never used for asset attribution
	AssetID  shared.ID      `json:"asset_id"`
}

// Capability identifies this claim's brain.
func (ThreatClaim) Capability() Capability { return CapThreat }

// Validate enforces the closed STRIDE vocabulary and bounds the optional asset reference (a token-length id,
// never prose).
func (c ThreatClaim) Validate() error {
	if !c.Category.Valid() {
		return fmt.Errorf("%w: STRIDE category must be spoofing|tampering|repudiation|info_disclosure|denial_of_service|elevation_of_privilege, got %q", shared.ErrValidation, c.Category)
	}
	if len(c.Asset) > 128 {
		return fmt.Errorf("%w: threat asset id too long (max 128)", shared.ErrValidation)
	}
	return nil
}

// InvestigationTactic is the closed hypothesis category for an incident — an ATT&CK-style tactic token,
// never free prose. It is the ONLY semantic payload of an AI investigation hypothesis.
type InvestigationTactic string

const (
	TacticLateralMovement     InvestigationTactic = "lateral_movement"
	TacticDataExfiltration    InvestigationTactic = "data_exfiltration"
	TacticPrivilegeEscalation InvestigationTactic = "privilege_escalation"
	TacticCredentialAccess    InvestigationTactic = "credential_access" //nolint:gosec // G101 false positive: MITRE ATT&CK tactic name, not a credential.
	TacticPersistence         InvestigationTactic = "persistence"
	TacticCommandAndControl   InvestigationTactic = "command_and_control"
	TacticDefenseEvasion      InvestigationTactic = "defense_evasion"
	TacticExecution           InvestigationTactic = "execution"
	TacticBenign              InvestigationTactic = "benign" // the hypothesis that the incident is NOT malicious
)

// Valid reports whether t is a known tactic (fail-closed).
func (t InvestigationTactic) Valid() bool {
	switch t {
	case TacticLateralMovement, TacticDataExfiltration, TacticPrivilegeEscalation, TacticCredentialAccess,
		TacticPersistence, TacticCommandAndControl, TacticDefenseEvasion, TacticExecution, TacticBenign:
		return true
	}
	return false
}

// InvestigationClaim is an AI-proposed HYPOTHESIS about an incident (#594 E): a single closed tactic
// category, a confidence, and structured driver tokens (the signals that support it — never free prose).
// It is propose-only and NOT gated: it never proves anything or drives a response on its own; it is
// advisory context a human analyst accepts or rejects. The LLM proposes; a human decides.
type InvestigationClaim struct {
	IncidentID shared.ID           `json:"incident_id"`
	Tactic     InvestigationTactic `json:"tactic"`
	Confidence int                 `json:"confidence"` // 0..100
	Drivers    []string            `json:"drivers"`    // closed signal tokens (e.g. "new_exec_paths", "network_fanout_spike"), no prose
}

// Capability identifies this claim's brain.
func (InvestigationClaim) Capability() Capability { return CapInvestigation }

// Validate enforces the closed tactic vocabulary, a bounded confidence, an incident reference, and
// at least one token-only driver (no free prose ever reaches the record).
//
// The driver list is required for the same reason it is on the two claims this one is modelled on: a
// hypothesis whose supporting signals are empty asserts a tactic the record cannot show any basis for,
// and an analyst reading it back has nothing to weigh but the confidence number. RiskNarrativeClaim
// requires a driver, and CorrelationClaim requires a non-empty disagreement, on the same reasoning.
func (c InvestigationClaim) Validate() error {
	if c.IncidentID.IsZero() {
		return fmt.Errorf("%w: investigation hypothesis requires an incident id", shared.ErrValidation)
	}
	if !c.Tactic.Valid() {
		return fmt.Errorf("%w: investigation tactic must be a known ATT&CK-style token, got %q", shared.ErrValidation, c.Tactic)
	}
	if c.Confidence < 0 || c.Confidence > 100 {
		return fmt.Errorf("%w: investigation confidence must be 0..100, got %d", shared.ErrValidation, c.Confidence)
	}
	if len(c.Drivers) == 0 {
		return fmt.Errorf("%w: investigation hypothesis requires at least one supporting driver", shared.ErrValidation)
	}
	if len(c.Drivers) > maxRiskDrivers {
		return fmt.Errorf("%w: investigation hypothesis has too many drivers (%d > %d)", shared.ErrValidation, len(c.Drivers), maxRiskDrivers)
	}
	for _, d := range c.Drivers {
		if len(d) > 64 || !driverRE.MatchString(d) {
			return fmt.Errorf("%w: investigation driver %q must be a token (no free text)", shared.ErrValidation, d)
		}
	}
	return nil
}

// CorrelationClaim is a cross-check DISAGREEMENT: on a vulnerability, which detection
// sources reported it (Reporters) and which RAN but did not (Missing). It is the deterministic, descriptive
// record that a human acknowledges – NEVER auto-resolved (the disagreement is itself the signal). Both lists
// are source-name tokens (no prose); Missing is non-empty by construction (an agreed vuln is not a claim).
type CorrelationClaim struct {
	Reporters []string `json:"reporters"` // sources that reported the vuln (the minter supplies them sorted+distinct)
	Missing   []string `json:"missing"`   // run sources that did NOT report it (minter-sorted+distinct; Validate requires non-empty)
}

// Capability identifies this claim's brain.
func (CorrelationClaim) Capability() Capability { return CapCorrelation }

// Validate enforces a real disagreement: at least one reporter and at least one missing source, each a
// bounded source-name token (never prose). A claim with nothing missing is not a disagreement.
func (c CorrelationClaim) Validate() error {
	if len(c.Reporters) == 0 {
		return fmt.Errorf("%w: correlation claim needs at least one reporter", shared.ErrValidation)
	}
	if len(c.Missing) == 0 {
		return fmt.Errorf("%w: correlation claim needs at least one missing source (else it is not a disagreement)", shared.ErrValidation)
	}
	for _, s := range append(append([]string{}, c.Reporters...), c.Missing...) {
		if s == "" || len(s) > 64 {
			return fmt.Errorf("%w: correlation source name must be a non-empty token (<=64 chars), got %q", shared.ErrValidation, s)
		}
	}
	return nil
}

// PromotionChange is the closed set of finding-priority effects a cross-pillar rule may propose.
type PromotionChange string

const (
	PromotionEscalate      PromotionChange = "escalate"
	PromotionDeescalate    PromotionChange = "de_escalate"
	PromotionFlagForReview PromotionChange = "flag_for_review"
)

func (c PromotionChange) Valid() bool {
	return c == PromotionEscalate || c == PromotionDeescalate || c == PromotionFlagForReview
}

// PromotionInputKind identifies a typed record that supports or contradicts a promotion.
type PromotionInputKind string

const (
	PromotionInputReachability   PromotionInputKind = "reachability_judgment"
	PromotionInputAttackPath     PromotionInputKind = "attack_path"
	PromotionInputDetection      PromotionInputKind = "detection"
	PromotionInputPrior          PromotionInputKind = "prior_promotion"
	PromotionInputRuntimeLibrary PromotionInputKind = "runtime_library_load"
)

func (k PromotionInputKind) Valid() bool {
	return k == PromotionInputReachability || k == PromotionInputAttackPath || k == PromotionInputDetection || k == PromotionInputPrior || k == PromotionInputRuntimeLibrary
}

// PromotionInput links a promotion to the exact record and, where available, its sealed evidence.
type PromotionInput struct {
	Kind       PromotionInputKind `json:"kind"`
	ID         shared.ID          `json:"id"`
	EvidenceID shared.ID          `json:"evidence_id,omitempty"`
}

// PromotionClaim proposes a deterministic priority change. It is inert until a distinct verifier's
// sealed verdict clears the evidence bar. Uncertain inputs may only produce a review flag.
type PromotionClaim struct {
	FindingID      shared.ID        `json:"finding_id"`
	Rule           string           `json:"rule"`
	Inputs         []PromotionInput `json:"inputs"`
	Proposed       PromotionChange  `json:"proposed"`
	Uncertainty    []string         `json:"uncertainty,omitempty"`
	Fingerprint    string           `json:"fingerprint"`
	FindingVersion int              `json:"finding_version"`
	BeforePriority int              `json:"before_priority"`
	AfterPriority  int              `json:"after_priority"`
}

func (PromotionClaim) Capability() Capability { return CapPromotion }

func (c PromotionClaim) Validate() error {
	if c.FindingID.IsZero() {
		return fmt.Errorf("%w: promotion finding id is required", shared.ErrValidation)
	}
	if len(c.Rule) > 128 || !promotionRuleKeyRE.MatchString(c.Rule) {
		return fmt.Errorf("%w: promotion rule must be a stable promotion.* token", shared.ErrValidation)
	}
	expectEffect, ok := ExpectedEffect(c.Rule)
	if !ok {
		return fmt.Errorf("%w: unknown promotion rule %q", shared.ErrValidation, c.Rule)
	}
	if c.Proposed != expectEffect {
		return fmt.Errorf("%w: promotion rule %q produces %s, got %s", shared.ErrValidation, c.Rule, expectEffect, c.Proposed)
	}
	if !promotionFingerprintRE.MatchString(c.Fingerprint) {
		return fmt.Errorf("%w: promotion fingerprint must be a lowercase SHA-256 digest", shared.ErrValidation)
	}
	if !c.Proposed.Valid() {
		return fmt.Errorf("%w: promotion change must be escalate|de_escalate|flag_for_review", shared.ErrValidation)
	}
	if c.FindingVersion < 1 || c.BeforePriority < 1 || c.BeforePriority > 5 || c.AfterPriority < 1 || c.AfterPriority > 5 {
		return fmt.Errorf("%w: promotion requires a positive finding version and priorities in 1..5", shared.ErrValidation)
	}
	if len(c.Inputs) == 0 || len(c.Inputs) > 32 {
		return fmt.Errorf("%w: promotion requires 1..32 inputs", shared.ErrValidation)
	}
	for i, in := range c.Inputs {
		if !in.Kind.Valid() || in.ID.IsZero() {
			return fmt.Errorf("%w: promotion input %d has invalid kind or id", shared.ErrValidation, i)
		}
		if i > 0 {
			prev := c.Inputs[i-1]
			if prev.Kind > in.Kind || prev.Kind == in.Kind && (prev.ID > in.ID || prev.ID == in.ID && prev.EvidenceID >= in.EvidenceID) {
				return fmt.Errorf("%w: promotion inputs must be sorted and distinct", shared.ErrValidation)
			}
		}
	}
	if len(c.Uncertainty) > 8 {
		return fmt.Errorf("%w: promotion has too many uncertainty tokens", shared.ErrValidation)
	}
	for i, token := range c.Uncertainty {
		if len(token) > 64 || !driverRE.MatchString(token) || i > 0 && c.Uncertainty[i-1] >= token {
			return fmt.Errorf("%w: promotion uncertainty must be sorted distinct tokens", shared.ErrValidation)
		}
	}
	if len(c.Uncertainty) > 0 && c.Proposed != PromotionFlagForReview {
		return fmt.Errorf("%w: uncertain promotion can only flag for review", shared.ErrValidation)
	}
	switch c.Proposed {
	case PromotionEscalate:
		// Escalation is always exactly one level toward P1.
		if c.AfterPriority != c.BeforePriority-1 {
			return fmt.Errorf("%w: escalation must move priority one level toward P1", shared.ErrValidation)
		}
	case PromotionDeescalate:
		if c.AfterPriority <= c.BeforePriority || c.AfterPriority > 5 {
			return fmt.Errorf("%w: de-escalation must move priority toward P5", shared.ErrValidation)
		}
		if c.Rule == RuleCorroboratingSignalLoss {
			// Multi-level reversal: requires at least one prior_promotion input
			// and must restore a strictly higher prior priority.
			hasPrior := false
			for _, in := range c.Inputs {
				if in.Kind == PromotionInputPrior {
					hasPrior = true
					break
				}
			}
			if !hasPrior {
				return fmt.Errorf("%w: corroborating_signal_loss requires at least one prior_promotion input", shared.ErrValidation)
			}
			if c.AfterPriority <= c.BeforePriority {
				return fmt.Errorf("%w: corroborating_signal_loss must restore a higher priority", shared.ErrValidation)
			}
		} else {
			// Ordinary de-escalation: exactly one level.
			if c.AfterPriority != c.BeforePriority+1 {
				return fmt.Errorf("%w: ordinary de-escalation must move exactly one level toward P5", shared.ErrValidation)
			}
		}
	case PromotionFlagForReview:
		if c.AfterPriority != c.BeforePriority {
			return fmt.Errorf("%w: review flag cannot change priority", shared.ErrValidation)
		}
	}
	return nil
}

// VexJustificationClaim is a proposed OpenVEX justification for why a finding is NOT_AFFECTED – the
// AI's STRUCTURED choice from the CLOSED OpenVEX justification set, never free prose. The finding it
// applies to is the Judgment's SUBJECT (SubjectFinding), not part of the claim. Gated: a distinct human
// verifier ratifies it before the export trusts it (it asserts "not affected" in a published deliverable);
// the agent only proposes it at score 0. It COMPLEMENTS the deterministic reachability-tier justification.
type VexJustificationClaim struct {
	Justification vex.OpenVexJustification `json:"justification"`
}

// Capability identifies this claim's brain.
func (VexJustificationClaim) Capability() Capability { return CapVexJustification }

// Validate enforces the closed OpenVEX justification vocabulary (fail-closed; never a free-text reason).
func (c VexJustificationClaim) Validate() error {
	if !c.Justification.Valid() {
		return fmt.Errorf("%w: OpenVEX justification must be one of component_not_present|vulnerable_code_not_present|vulnerable_code_not_in_execute_path|vulnerable_code_cannot_be_controlled_by_adversary|inline_mitigations_already_exist, got %q", shared.ErrValidation, c.Justification)
	}
	return nil
}

// envelope is the discriminated wire form: {capability, claim}. The discriminant is checked on
// decode so a tampered/unknown body fails closed.
type envelope struct {
	Capability Capability      `json:"capability"`
	Claim      json.RawMessage `json:"claim"`
}

// MarshalClaim encodes a Claim as a discriminated envelope. It requires a non-nil claim with a
// known capability; field-level validity is the caller's job (New / UnmarshalClaim enforce it).
func MarshalClaim(c Claim) ([]byte, error) {
	if c == nil {
		return nil, fmt.Errorf("%w: nil claim", shared.ErrValidation)
	}
	if !c.Capability().Valid() {
		return nil, fmt.Errorf("%w: unknown claim capability %q", shared.ErrValidation, c.Capability())
	}
	if err := c.Validate(); err != nil { // fail-closed on the write path too (symmetry with decode)
		return nil, err
	}
	body, err := json.Marshal(c)
	if err != nil {
		return nil, fmt.Errorf("marshal claim body: %w", err)
	}
	return json.Marshal(envelope{Capability: c.Capability(), Claim: body})
}

// UnmarshalClaim decodes a discriminated envelope into the concrete Claim for its capability,
// FAIL-CLOSED: an unknown/unregistered capability, a body carrying unknown fields, a body
// whose reported capability disagrees with the envelope, or a body that fails Validate is all
// rejected – never a free-text passthrough.
func UnmarshalClaim(data []byte) (Claim, error) {
	var env envelope
	if err := json.Unmarshal(data, &env); err != nil {
		return nil, fmt.Errorf("%w: malformed claim envelope: %v", shared.ErrValidation, err)
	}
	if !env.Capability.Valid() {
		return nil, fmt.Errorf("%w: unknown claim capability %q", shared.ErrValidation, env.Capability)
	}
	var c Claim
	switch env.Capability {
	case CapReachability:
		var rc ReachabilityClaim
		if err := strictDecode(env.Claim, &rc); err != nil {
			return nil, err
		}
		c = rc
	case CapSAST:
		var sc SASTClaim
		if err := strictDecode(env.Claim, &sc); err != nil {
			return nil, err
		}
		c = sc
	case CapDAST:
		var dc DASTClaim
		if err := strictDecode(env.Claim, &dc); err != nil {
			return nil, err
		}
		c = dc
	case CapCritique:
		var cc CritiqueClaim
		if err := strictDecode(env.Claim, &cc); err != nil {
			return nil, err
		}
		c = cc
	case CapRiskNarrative:
		var nc RiskNarrativeClaim
		if err := strictDecode(env.Claim, &nc); err != nil {
			return nil, err
		}
		c = nc
	case CapThreat:
		var tc ThreatClaim
		if err := strictDecode(env.Claim, &tc); err != nil {
			return nil, err
		}
		c = tc
	case CapCorrelation:
		var cc CorrelationClaim
		if err := strictDecode(env.Claim, &cc); err != nil {
			return nil, err
		}
		c = cc
	case CapPromotion:
		var pc PromotionClaim
		if err := strictDecode(env.Claim, &pc); err != nil {
			return nil, err
		}
		c = pc
	case CapVexJustification:
		var vc VexJustificationClaim
		if err := strictDecode(env.Claim, &vc); err != nil {
			return nil, err
		}
		c = vc
	case CapInvestigation:
		var ic InvestigationClaim
		if err := strictDecode(env.Claim, &ic); err != nil {
			return nil, err
		}
		c = ic
	default:
		// In the Valid() vocabulary but no decoder yet – registered alongside the capability.
		return nil, fmt.Errorf("%w: no claim decoder for capability %q", shared.ErrValidation, env.Capability)
	}
	if c.Capability() != env.Capability {
		return nil, fmt.Errorf("%w: claim body capability %q != envelope %q", shared.ErrValidation, c.Capability(), env.Capability)
	}
	if err := c.Validate(); err != nil {
		return nil, err
	}
	return c, nil
}

// canonicalizeClaim round-trips a claim through the fail-closed envelope so the result is a fresh,
// validated, alias-free copy identical to what persistence will seal – closing the slice-aliasing
// footgun (a caller cannot mutate a constructed judgment's claim post-validation).
func canonicalizeClaim(c Claim) (Claim, error) {
	data, err := MarshalClaim(c)
	if err != nil {
		return nil, err
	}
	return UnmarshalClaim(data)
}

// strictDecode rejects unknown fields so nothing (e.g. a smuggled free-text "notes") rides in
// alongside the typed claim.
func strictDecode(data []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return fmt.Errorf("%w: claim body: %v", shared.ErrValidation, err)
	}
	return nil
}
