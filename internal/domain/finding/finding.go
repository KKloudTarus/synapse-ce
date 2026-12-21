// Package finding models a confirmed or candidate security issue in an engagement.
package finding

import (
	"errors"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/KKloudTarus/synapse-ce/internal/domain/measure"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/domain/verdict"
)

// Status is the finding triage lifecycle state.
type Status string

const (
	StatusOpen       Status = "open"
	StatusTriage     Status = "triage"
	StatusConfirmed  Status = "confirmed"
	StatusFalsePos   Status = "false_positive"
	StatusRemediated Status = "remediated"
)

var (
	ErrRuleKeyRequired       = errors.New("rule key is required")
	ErrRuleKeyForbidden      = errors.New("rule key is not allowed")
	ErrRuleKeyInvalid        = errors.New("rule key is invalid")
	ErrKindInvalid           = errors.New("finding kind is invalid")
	ErrKindReaderOnly        = errors.New("finding kind is reader-only")
	ErrSourceLocationFile    = errors.New("source location file is invalid")
	ErrSourceLocationLines   = errors.New("source location lines are invalid")
	ErrSourceLocationColumns = errors.New("source location columns are invalid")
)

// Finding classes: third-party findings are actionable; first-party
// historical advisories are matched against the project's own unversioned modules
// and are informational only – never counted in remediation/critical totals.
const (
	ClassThirdParty         = "third_party"
	ClassFirstPartyHistoric = "first_party_historical"
	// ClassFirstParty is a first-party, ACTIONABLE weakness in the project's OWN source – e.g. a
	// deterministic pattern-SAST hit. Unlike ClassFirstPartyHistoric (unconfirmable advisory,
	// informational), it is real and remediable; unlike ClassThirdParty, it is not a dependency.
	ClassFirstParty = "first_party"
)

// Kind identifies how a finding was produced. Native kinds participate in the
// normal finding workflow; KindExternal is known to readers but deliberately has
// no native confirmation, publication, or persistence authority.
type Kind string

const (
	KindSCA          Kind = "sca"
	KindRecon        Kind = "recon"
	KindExploitation Kind = "exploitation"
	KindManual       Kind = "manual"
	KindSAST         Kind = "sast"          // first-party source-code issue (SAST)
	KindSecret       Kind = "secret"        // a hardcoded secret found in source (deterministic; ungated)
	KindMisconfig    Kind = "misconfig"     // an insecure IaC/config setting (deterministic; ungated)
	KindCloudPosture Kind = "cloud_posture" // a deterministic live cloud posture or IaC/live drift finding
	KindDAST         Kind = "dast"          // runtime-confirmed app issue: a safe probe verified exploitability of a gated hypothesis
	KindThreat       Kind = "threat"        // threat-model item
	KindHypothesis   Kind = "hypothesis"    // AI-proposed attack-chain hypothesis linking findings (gated until human-verified)
	KindQuality      Kind = "quality"       // maintainability / code-smell issue (deterministic; ungated)
	KindReliability  Kind = "reliability"   // likely bug (deterministic; ungated)
	// KindExternal is a reader-only management projection for an externally sourced work item.
	// It must never be persisted as a native finding or gain confirmation/publication authority.
	KindExternal Kind = "external"
)

// Valid reports whether k is a known finding kind.
func (k Kind) Valid() bool {
	switch k {
	case KindSCA, KindRecon, KindExploitation, KindManual, KindSAST, KindSecret, KindMisconfig, KindCloudPosture, KindDAST, KindThreat, KindHypothesis, KindQuality, KindReliability, KindExternal:
		return true
	}
	return false
}

// Persistable reports whether k may be stored in the native findings repository.
// Empty remains the legacy alias for SCA; external is deliberately reader-only.
func (k Kind) Persistable() bool {
	return k == "" || (k.Valid() && k != KindExternal)
}

// IsRuleBased reports whether k is a kind that requires a catalog rule key.
func (k Kind) IsRuleBased() bool {
	switch k {
	case KindSAST, KindSecret, KindMisconfig, KindCloudPosture, KindQuality, KindReliability:
		return true
	}
	return false
}

// Valid reports whether s is a known triage status.
func (s Status) Valid() bool {
	switch s {
	case StatusOpen, StatusTriage, StatusConfirmed, StatusFalsePos, StatusRemediated:
		return true
	}
	return false
}

// SourceLocation is a producer-owned source range. Lines are one-based and
// inclusive; columns are UTF-8 byte offsets, zero-based and end-exclusive.
// Nil columns mean that the producer knows only the line range.
type SourceLocation struct {
	File        string `json:"file"`
	StartLine   int    `json:"start_line"`
	EndLine     int    `json:"end_line"`
	StartColumn *int   `json:"start_column,omitempty"`
	EndColumn   *int   `json:"end_column,omitempty"`
	// Origin qualifies source attribution for rendered configuration findings.
	Origin string `json:"origin,omitempty"`
}

// EqualSourceLocation compares both the range and its attribution.
func EqualSourceLocation(left, right *SourceLocation) bool {
	if left == nil || right == nil {
		return left == right
	}
	return sameSourceLocation(*left, *right) && left.Origin == right.Origin
}

// Validate rejects ambiguous, unsafe, and non-canonical source ranges.
func (l SourceLocation) Validate() error {
	canonical, err := measure.CanonicalPath(l.File)
	if err != nil || canonical == "" || canonical != l.File {
		return ErrSourceLocationFile
	}
	if l.StartLine < 1 || l.EndLine < l.StartLine {
		return ErrSourceLocationLines
	}
	if (l.StartColumn == nil) != (l.EndColumn == nil) {
		return ErrSourceLocationColumns
	}
	if l.StartColumn != nil {
		if *l.StartColumn < 0 || *l.EndColumn < 0 || (l.StartLine == l.EndLine && *l.EndColumn < *l.StartColumn) {
			return ErrSourceLocationColumns
		}
	}
	return nil
}

// SourceLocationFromLegacy converts an unambiguous legacy file:line value. It
// deliberately rejects Windows paths and malformed locations rather than guessing.
func SourceLocationFromLegacy(value string) (SourceLocation, bool) {
	value = strings.TrimSpace(value)
	i := strings.LastIndexByte(value, ':')
	if i <= 0 || i == len(value)-1 {
		return SourceLocation{}, false
	}
	line, err := strconv.Atoi(value[i+1:])
	if err != nil {
		return SourceLocation{}, false
	}
	location := SourceLocation{File: value[:i], StartLine: line, EndLine: line}
	if location.Validate() != nil {
		return SourceLocation{}, false
	}
	return location, true
}

// Finding is a confirmed or candidate security issue within an engagement.
type Finding struct {
	ID           shared.ID
	EngagementID shared.ID
	Title        string
	Description  string
	Severity     shared.Severity
	CVSSVector   string
	CWE          string
	Status       Status

	// Kind discriminates how the finding was produced (sca|recon|exploitation|
	// manual); it drives promotion gating. Empty is treated as KindSCA for
	// backward compatibility with legacy rows.
	Kind Kind

	// RuleKey is the stable catalog rule identifier emitted by the producer.
	RuleKey string

	// SourceLocation is the structured source position emitted by first-party
	// analyzers. Legacy DedupKey locations remain supported during migration.
	SourceLocation *SourceLocation

	// DataFlow is a bounded source-to-sink position trace for confirmed semantic taint findings.
	DataFlow *DataFlowTrace

	// Workflow: the human assignee, and an optimistic-concurrency version that
	// Kanban/status/assignee edits check to prevent lost updates.
	Assignee string
	// AssigneeUserID is the canonical same-tenant user reference for personal
	// routing. A legacy free-text label may have no resolvable user.
	AssigneeUserID shared.ID `json:"assignee_user_id,omitempty"`
	Version        int
	PagerEpisode   int64 `json:"-"`

	// Risk priority (CISA KEV -> EPSS x CVSS), copied from the source vuln so
	// findings can be ordered by real risk. KEV findings rank above all.
	KEV bool
	// PublicExploit is true when a public exploit is known to exist for this finding's vulnerability
	// (an exploitation-risk signal from the advisory corpus, D1.3). Surfaced for triage; it does not itself
	// change ranking (KEV, actual exploitation, stays the top signal). Omitted from JSON when false.
	PublicExploit bool `json:",omitempty"`
	// EPSSPercentile is the EPSS score's rank among all scored CVEs (0..1), copied from the source vuln as
	// a triage aid alongside RiskScore. Omitted from JSON when unset (0) so a scan path with no EPSS
	// enrichment (e.g. an offline CLI scan without the corpus percentile) does not emit a misleading 0.
	EPSSPercentile float64 `json:",omitempty"`
	// RiskScore is the computed risk priority; omitted from JSON when unset (0) so a scan path that does
	// not populate it — e.g. the CLI, which has no KEV/EPSS enrichment — does not emit a misleading 0.00.
	RiskScore float64 `json:",omitempty"`

	// Detection provenance: the sources that detected the underlying
	// vulnerability and the multi-source confidence. Empty for non-SCA findings.
	Sources    []string
	Confidence string

	// Continuous vulnerability-intelligence provenance. Empty for legacy and
	// non-SCA findings; these fields are machine-owned projection metadata.
	AdvisoryID           string
	OccurrenceID         shared.ID
	ComponentFingerprint string
	FixedVersion         string
	// DirectBumps is the minimal set of DIRECT (top-level) dependencies to upgrade to remove this
	// transitive vulnerability from the resolved graph (EPIC #860 D3.8, the "upgrade path"). It is sorted
	// and deduplicated. A directly-declared vulnerable dependency lists itself. It is empty for a
	// first-party/non-SCA finding, when no dependency graph was resolved, or when the component is reachable
	// only through a dependency cycle (no clean set of direct introducers). Omitted from JSON when empty.
	DirectBumps []string `json:",omitempty"`
	// DetectionState is the continuous-intelligence projection's lifecycle state; empty on a one-shot
	// scan (e.g. the CLI) that has no stored occurrence history. Omitted from JSON when empty so a
	// consumer does not build logic on a field that is a constant blank on those paths.
	DetectionState   string `json:",omitempty"`
	RiskAssessmentID shared.ID
	EvaluatedAt      *time.Time

	// Class separates actionable third-party findings from historical
	// advisories matched against the project's own unversioned modules.
	Class string

	// Finding-quality signals: the component scope, metadata-only
	// reachability, action impact, and unified Synapse risk priority (1..5).
	Scope        string
	Reachability string
	Impact       string
	Priority     int

	// ClassReachability is the coarse JVM class-reachability verdict for the component:
	// "reachable" | "unreferenced" | "" (unknown). Advisory only – deprioritizes an unreferenced
	// component's finding, never suppresses it; lets a report/export SEPARATE used from unreferenced deps.
	ClassReachability string `json:",omitempty"`

	// nb: Class constants are below.

	// DedupKey makes a finding idempotent across re-scans (e.g. advisory+component+version
	// for SCA vulns, or license:<id>); used as the upsert conflict key.
	DedupKey string

	// EvidenceScore gates promotion: candidates below the threshold are not
	// auto-promoted (deterministic evidence gating: AI-proposed findings are never
	// auto-promoted). Omitted from JSON when unset (0), so a scan path that does not score evidence
	// (e.g. the CLI) does not emit a meaningless 0.
	EvidenceScore int `json:",omitempty"`

	// ProposedBy is the actor that proposed an exploitation/AI finding (e.g. "agent:<sid>").
	// It exists so the adversarial verifier that later raises the score CANNOT be the same
	// actor that proposed it (a finding cannot confirm itself). Empty for
	// SCA/recon/manual findings.
	ProposedBy string

	Audit shared.Audit
}

// EvidenceThreshold is the minimum evidence score for a finding to be promoted. It is the shared
// bar – defined once in internal/domain/verdict and aliased here, so finding + judgment can
// never drift apart.
const EvidenceThreshold = verdict.EvidenceThreshold

// MeetsEvidenceBar reports whether the finding has enough evidence to be promoted.
func (f *Finding) MeetsEvidenceBar() bool { return f.EvidenceScore >= EvidenceThreshold }

// kindNormalized treats an empty Kind as KindSCA (back-compat) so a gating decision
// never depends on the raw zero value.
func (f *Finding) kindNormalized() Kind {
	if f.Kind == "" {
		return KindSCA
	}
	return f.Kind
}

// RequiresEvidenceGate reports whether a finding needs evidence authority before promotion.
// It gates on provenance, not only category: any AI/agent-proposed finding is an unproven claim,
// and KindExploitation is gated defensively even without proposer metadata. External and unknown
// origins also report gated so callers fail closed, but CanPromote hard-denies them regardless of
// score. Native deterministic/human findings with no proposer remain ungated.
func (f *Finding) RequiresEvidenceGate() bool {
	kind := f.kindNormalized()
	return !kind.Valid() || kind == KindExternal || strings.TrimSpace(f.ProposedBy) != "" || kind == KindExploitation
}

// CanPromote reports whether the finding may gain native confirmation/publication authority.
// Reader-only external and unknown origins are hard-denied regardless of evidence score. Other
// gated findings must meet the shared evidence bar; native ungated findings may promote normally.
// Confirmation and client-facing publication paths use this as the deterministic authority gate.
func (f *Finding) CanPromote() bool {
	kind := f.kindNormalized()
	// Reader-only and unknown kinds have management visibility only. Evidence score cannot
	// turn an unsupported origin into native confirmation/publication authority.
	if !kind.Valid() || kind == KindExternal {
		return false
	}
	if f.RequiresEvidenceGate() {
		return f.MeetsEvidenceBar()
	}
	return true
}

// Identity returns the stable key used to associate a finding across scans.
func Identity(f Finding) string {
	if key := strings.TrimSpace(f.DedupKey); key != "" {
		return key
	}
	return strings.TrimSpace(f.ID.String())
}

// Publishable filters a finding slice to those that may appear in a customer-facing
// deliverable, applying the deterministic evidence gate via CanPromote.
// It is the SINGLE rule every client-facing reader funnels through – directly, or via
// the repository's ListPublishableByEngagement – so no export/report surface (PDF, HTML,
// DOCX, SARIF, OpenVEX, engagement bundle) can leak an unproven exploitation finding.
// The input is not mutated; order is preserved.
func Publishable(in []Finding) []Finding {
	out := make([]Finding, 0, len(in))
	for i := range in {
		if in[i].CanPromote() {
			out = append(out, in[i])
		}
	}
	return out
}

// ValidatePersistence enforces the origin contract for the native findings store.
// External is a reader-only management projection and unknown kinds fail closed.
func (f Finding) ValidatePersistence() error {
	if !f.Kind.Persistable() {
		if f.Kind == KindExternal {
			return ErrKindReaderOnly
		}
		return ErrKindInvalid
	}
	return f.ValidateRuleKey()
}

// ValidateRuleKey enforces the structural invariant for rule keys: rule-based
// findings must have a valid key, non-rule findings must have an empty key.
func (f Finding) ValidateRuleKey() error {
	if !f.Kind.IsRuleBased() {
		if f.RuleKey != "" {
			return ErrRuleKeyForbidden
		}
		return nil
	}

	if f.RuleKey == "" {
		return ErrRuleKeyRequired
	}

	for _, r := range f.RuleKey {
		if unicode.IsSpace(r) || unicode.IsControl(r) {
			return ErrRuleKeyInvalid
		}
	}

	return nil
}

// PagerTerminal identifies statuses that end a pager occurrence.
func (s Status) PagerTerminal() bool { return s == StatusRemediated || s == StatusFalsePos }
