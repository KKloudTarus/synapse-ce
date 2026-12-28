package advisory

import (
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/domain/symbolcanon"
)

// Advisory is one normalized vulnerability advisory in the OWNED store: a stable id, cross-feed
// aliases, severity, and the affected packages each with their version ranges / explicit versions. It is
// the feed-agnostic shape an OSV/CSAF/NVD ingester normalizes into, and the unit the owned matcher +
// DetectionSource query – so detection runs against our store, not a third-party service.
type Advisory struct {
	ID         string            // the advisory's primary id (e.g. "GHSA-…" or "CVE-…")
	Aliases    []string          // cross-feed ids (CVE/GHSA/…), for reconciliation + reporting
	Summary    string            // short description (rendered, not LLM-authored)
	CVSSVector string            // primary CVSS vector when known
	CVSSScore  float64           // computed base score
	Affected   []AffectedPackage // the packages this advisory affects
	CPEs       []CPEMatch        // NVD/CSAF product applicability retained for CPE correlation
	// Withdrawn marks an advisory the upstream feed retracted (OSV "withdrawn", NVD REJECTED). A
	// withdrawn advisory is a guaranteed false positive, so the matcher must never emit a finding for
	// it. omitempty keeps it out of existing stored blobs. Set by the parser (ownadvisory.ParseOSV)
	// and by the materializer projection from the canonical Status.
	Withdrawn bool `json:"Withdrawn,omitempty"`
	// Severity is a curated qualitative band carried from the feed (GHSA/OSV
	// database_specific.severity, an NVD/distro label) for advisories that have no CVSS vector to
	// score. omitempty; the matcher prefers a score-derived band and falls back to this, mirroring the
	// live OSV adapter where a curated label overrides the computed band. Set by ownadvisory.ParseOSV.
	Severity shared.Severity `json:"Severity,omitempty"`

	// Risk-priority signals projected from the canonical advisory so an OFFLINE scan can order findings by
	// exploitability without the live risk enricher's network fetch (CISA KEV / FIRST EPSS): KEV (actively
	// exploited, ranks above all else), EPSS (0..1 exploit-prediction probability) and its percentile, and
	// PublicExploit (a public exploit exists). The materializer sets these from the canonical merge; the
	// owned matcher carries KEV/EPSS onto the finding. omitempty keeps them out of existing stored blobs and
	// out of an advisory that carries no risk signal. The online risk enricher still runs and only RAISES
	// these, so it refreshes them when the network is available and never lowers a corpus value.
	KEV            bool    `json:"KEV,omitempty"`
	EPSS           float64 `json:"EPSS,omitempty"`
	EPSSPercentile float64 `json:"EPSSPercentile,omitempty"`
	PublicExploit  bool    `json:"PublicExploit,omitempty"`

	// CWEs are the weakness ids the feed assigns (e.g. "CWE-79"), and References are the advisory's reference
	// URLs, carried verbatim from the source feed (GHSA today) so a report can cite the weakness class and the
	// upstream links the OSV mirror drops. Both are unioned across feeds by the materializer. omitempty keeps
	// them out of existing stored blobs and out of an advisory that carries neither.
	CWEs       []string `json:"CWEs,omitempty"`
	References []string `json:"References,omitempty"`

	// Document names the source document this advisory was read from, for a feed in which several documents
	// describe one id. It is not stored. Documents is what each of them contributed to the stored record of the
	// source. See JoinDocuments. DocumentReleased is when the revision that was read was released, zero if unknown.
	Document           string              `json:"-"`
	DocumentReleased   time.Time           `json:"-"`
	DocumentOmission   bool                `json:"-"` // A complete revision omitted this ID. Check the release again under the record lock.
	DocumentIncomplete *IncompleteDocument `json:"-"` // A damaged revision cannot replace an existing contribution.
	Documents          []DocumentAdvisory  `json:"Documents,omitempty"`
	WithheldConflicts  []DocumentConflict  `json:",omitempty"`
}

type CPEMatch struct {
	Criteria              string
	Vulnerable            bool
	VersionStartIncluding string
	VersionStartExcluding string
	VersionEndIncluding   string
	VersionEndExcluding   string
}

// AffectedPackage is one advisory→package binding: which ecosystem+package, and the affected version
// ranges + explicit version enumeration (OSV's `affected[]` model). FixedVersion is the first fix.
type AffectedPackage struct {
	Ecosystem    string   // OSV ecosystem ("Go", "npm", "PyPI", "crates.io", "Maven", "RubyGems", "NuGet")
	Package      string   // ecosystem package name (matches the SBOM component name)
	Ranges       []Range  // SEMVER/ECOSYSTEM/GIT version ranges
	Versions     []string // explicit affected versions (OSV affected[].versions)
	FixedVersion string   // first fixed version, for the finding's remediation hint
	// AffectedSymbols are the specific vulnerable functions/symbols this advisory marks for this package, as
	// "importPath.Symbol" (the form the Go vuln DB publishes via ecosystem_specific.imports and the form the
	// reachability engine matches against a call graph). Carried on the OWNED store so an OFFLINE scan drives
	// symbol-level Tier-2 reachability, not only the live OSV path. omitempty keeps it out of stored blobs
	// that carry none.
	AffectedSymbols []string `json:"AffectedSymbols,omitempty"`
	// CuratedSymbols are SME-curated vulnerable methods for this exact affected block: a canonical symbol
	// plus its overloads/aliases, an SME confidence, and provenance. They live in the affected block (not a
	// version-blind side overlay) so MatchDetails seeds them ONLY when the component's version matches this
	// block, and only when the entry is CONFIRMED. A Candidate (e.g. a GHSA fix-commit function name) is
	// retained for review but never seeds a match, because a fix commit touches wrappers, tests, and renames
	// as well as the true sink. omitempty keeps it out of stored blobs that carry none.
	CuratedSymbols []CuratedSymbol `json:"CuratedSymbols,omitempty"`
	// Architectures restricts this block to the named package architectures ("x86_64", "aarch64",
	// "noarch", ...). Empty means the block carries no architecture constraint and applies to every
	// architecture, which keeps every architecture-blind source (OSV, language ecosystems, Debian)
	// behaving exactly as before. A non-empty set is authoritative vendor evidence that the block
	// applies ONLY to those architectures: a component whose architecture is outside the set is not
	// affected, and a component whose architecture is unknown cannot be proven to be inside the set,
	// so it does not match either. That fail-closed direction is why the set is sound to admit at all
	// -- widening "libacl1-32bit for (x86_64)" to every architecture would over-match aarch64.
	// Values are lowercased and sorted on normalization so the block's content hash is stable.
	// omitempty keeps it out of stored blobs that carry none.
	Architectures []string `json:"Architectures,omitempty"`
	// Records names the source records that published this block. Canonical.Project sets it on the scan-facing
	// copy only: it is not part of a canonical advisory, its content hash or its revisions. omitempty keeps it
	// out of blobs that carry none.
	Records []string `json:"Records,omitempty"`
}

// Domain-enforced caps on a curated record, so the last guard before seeding (Validate/seedSymbols) is
// self-sufficient: a CuratedSymbols set directly on a stored advisory (bypassing the curated ingest) cannot
// seed an oversized string or an unbounded overload/alias set. The ingest references these same caps.
const (
	MaxCuratedSymbolLen  = 1024 // a single canonical symbol string cap
	MaxCuratedAuxSymbols = 256  // combined overloads + aliases retained/seeded per entry
)

// CuratedStatus is the review state of a curated vulnerable-method entry. Only Confirmed entries seed a
// symbol-level match; a Candidate is retained (with provenance) for the SME confirm workflow but is inert.
type CuratedStatus string

const (
	CuratedCandidate CuratedStatus = "candidate"
	CuratedConfirmed CuratedStatus = "confirmed"
)

// Valid reports whether s is a known curated status (fail-closed: an unknown status is not Confirmed, so it
// never seeds).
func (s CuratedStatus) Valid() bool { return s == CuratedCandidate || s == CuratedConfirmed }

// CuratedProvenance records where a curated entry came from and who confirmed it, so every seeded symbol is
// auditable back to a human decision or a named source (in-toto/SLSA-style attestation of the curation act).
type CuratedProvenance struct {
	Source      string    `json:"source"`              // "sme", "ghsa-fix-commit", "rustsec", "advisory-db", ...
	Reference   string    `json:"reference,omitempty"` // URL, commit sha, or advisory id the entry derives from
	Curator     string    `json:"curator,omitempty"`   // the SME who confirmed the root cause (required once Confirmed)
	ConfirmedAt time.Time `json:"confirmedAt,omitempty"`
}

// CuratedSymbol is one SME-confirmed (or candidate) vulnerable method. Symbol is the canonical form the
// reachability engine matches against a call graph (canonicalized at ingest via symbolcanon), Signature
// optionally disambiguates overloads, Overloads/Aliases are additional canonical spellings that share the
// same root cause (an overload set and rename history), and Provenance + Confidence make each entry
// auditable. A curated symbol is inert on the wrong language: it is ecosystem-scoped by its affected block
// and its canonical form never matches another language's call graph, so a mis-curated entry cannot cause a
// false reachable verdict.
type CuratedSymbol struct {
	Symbol     string            `json:"symbol"`
	Signature  string            `json:"signature,omitempty"`
	Overloads  []string          `json:"overloads,omitempty"`
	Aliases    []string          `json:"aliases,omitempty"`
	Status     CuratedStatus     `json:"status"`
	Confidence int               `json:"confidence"`
	Provenance CuratedProvenance `json:"provenance"`
}

// Validate enforces the curated-record invariants: a non-empty canonical symbol, a known status, a 0..100
// confidence, and provenance that names a source. A Confirmed entry additionally must name the curator who
// confirmed it, so a seeded (suppression-independent, urgency-raising) symbol is always traceable to a human
// decision. Validation is enforced at ingest; a malformed entry is rejected rather than silently seeding.
func (c CuratedSymbol) Validate() error {
	if strings.TrimSpace(c.Symbol) == "" {
		return fmt.Errorf("%w: curated symbol requires a canonical symbol", shared.ErrValidation)
	}
	if len(c.Overloads)+len(c.Aliases) > MaxCuratedAuxSymbols {
		return fmt.Errorf("%w: curated symbol %q has too many overloads/aliases (max %d)", shared.ErrValidation, c.Symbol, MaxCuratedAuxSymbols)
	}
	// Reject an oversized or mangled binary symbol (C++ Itanium/MSVC, Rust v0): it must be demangled before
	// curation, or it would never match a source-form call graph. seedCandidates returns the trimmed set, so
	// enforcing this in the domain guard (not only at ingest) means a CuratedSymbols set directly on a stored
	// advisory, bypassing the curated ingest, still cannot seed a bad string, because seedSymbols gates on
	// Validate and emits the same trimmed set.
	for _, sym := range c.seedCandidates() {
		if len(sym) > MaxCuratedSymbolLen {
			return fmt.Errorf("%w: curated symbol exceeds %d bytes", shared.ErrValidation, MaxCuratedSymbolLen)
		}
		if symbolcanon.LooksMangled(sym) {
			return fmt.Errorf("%w: curated symbol %q is mangled; demangle before curation", shared.ErrValidation, sym)
		}
	}
	if !c.Status.Valid() {
		return fmt.Errorf("%w: curated symbol status %q must be candidate|confirmed", shared.ErrValidation, c.Status)
	}
	if c.Confidence < 0 || c.Confidence > 100 {
		return fmt.Errorf("%w: curated symbol confidence must be 0..100, got %d", shared.ErrValidation, c.Confidence)
	}
	if strings.TrimSpace(c.Provenance.Source) == "" {
		return fmt.Errorf("%w: curated symbol %q requires a provenance source", shared.ErrValidation, c.Symbol)
	}
	if c.Status == CuratedConfirmed && strings.TrimSpace(c.Provenance.Curator) == "" {
		return fmt.Errorf("%w: a confirmed curated symbol %q requires a curator", shared.ErrValidation, c.Symbol)
	}
	return nil
}

// seedCandidates is the symbol set an entry contributes (primary + overloads + aliases), each TRIMMED with
// empties dropped and the combined overload/alias set bounded to MaxCuratedAuxSymbols. Validate and
// seedSymbols both build from it, so validation and seeding can never disagree about which strings are in
// scope, and a whitespace-padded or unbounded direct-domain entry can neither pass Validate wrongly nor seed
// an untrimmed string.
func (c CuratedSymbol) seedCandidates() []string {
	out := make([]string, 0, 1+len(c.Overloads)+len(c.Aliases))
	if s := strings.TrimSpace(c.Symbol); s != "" {
		out = append(out, s)
	}
	aux := 0
	for _, group := range [][]string{c.Overloads, c.Aliases} {
		for _, s := range group {
			if aux >= MaxCuratedAuxSymbols {
				return out
			}
			if s = strings.TrimSpace(s); s != "" {
				out = append(out, s)
				aux++
			}
		}
	}
	return out
}

// seedSymbols returns the canonical symbols a CONFIRMED curated entry contributes to a match (the primary
// symbol plus its overloads and aliases, all the same root cause). A candidate or an entry that fails
// Validate contributes nothing, so an unreviewed or malformed record can never seed a symbol-level claim.
func (c CuratedSymbol) seedSymbols() []string {
	if c.Status != CuratedConfirmed || c.Validate() != nil {
		return nil
	}
	return c.seedCandidates()
}

// SeedSymbols is the exported view of the canonical symbols a CONFIRMED, valid curated entry contributes
// (primary + overloads + aliases, trimmed and bounded); nil for a candidate or a malformed entry. It lets a
// consumer (e.g. the curated taint-sink builder) derive sinks from the same gated, canonical set the matcher
// seeds, so a candidate or invalid record can never become a taint sink.
func (c CuratedSymbol) SeedSymbols() []string { return c.seedSymbols() }

// AffectedSymbolsFor returns the deduplicated affected symbols this advisory marks for (ecosystem, name),
// aggregated across every name-matching affected block REGARDLESS of version. It answers "what symbols does
// this advisory list for this package anywhere", so it is version-agnostic. Do NOT use it to attach symbols
// to a version-specific finding: use MatchDetails, which restricts symbols to the blocks that actually match
// the component's version (unioning across versions here would attach another version's symbols and seed a
// false reachable-symbol claim). Empty when the advisory carries no symbol data for that package (the common
// case outside the Go vuln DB and RustSec).
func (a Advisory) AffectedSymbolsFor(ecosystem, name string) []string {
	var out []string
	for _, aff := range a.Affected {
		if aff.Ecosystem == ecosystem && aff.Package == name {
			out = append(out, aff.AffectedSymbols...)
		}
	}
	return uniqueSorted(out)
}

// FixedVersions returns the deduplicated, non-empty "fixed" versions an affected package declares — the
// explicit FixedVersion plus every range's fixed event — as remediation-fix candidates.
func FixedVersions(affected AffectedPackage) []string {
	values := []string{affected.FixedVersion}
	for _, current := range affected.Ranges {
		for _, event := range current.Events {
			values = append(values, event.Fixed)
		}
	}
	return uniqueSorted(values)
}

// Match reports whether the advisory affects (ecosystem, name) at version, and returns a fixed version
// outside the applicable affected blocks when one can be verified. Explicit versions and ranges both count.
func (a Advisory) Match(ecosystem, name, version, architecture string) (bool, string) {
	matched, fixed, _ := a.MatchDetails(ecosystem, name, version, architecture)
	return matched, fixed
}

// MatchDetails is the version-correct match: it reports whether the advisory affects (ecosystem, name) at
// version and returns a fixed version together with the affected symbols drawn only
// from the affected blocks whose range actually includes version. This is the atomic replacement for calling
// Match and AffectedSymbolsFor separately. OSV permits the same package in several affected[] blocks (distinct
// version ranges, each carrying its own ecosystem_specific symbols), so unioning symbols across every
// name-matching block — as AffectedSymbolsFor does — can attach a symbol that belongs to a DIFFERENT version
// to this finding, which would seed a false "reachable vulnerable symbol" for a version the symbol does not
// apply to. Restricting symbols to the version-matching blocks removes that false-evidence path (a #1-bar
// no-false-positive requirement before symbol-level reachability runs on any ecosystem). Symbols are
// deduplicated and sorted. Prefer the first matching block's fix when it clears all applicable blocks.
func (a Advisory) MatchDetails(ecosystem, name, version, architecture string) (matched bool, fixed string, symbols []string) {
	var syms []string
	var highest string
	for _, aff := range a.Affected {
		if aff.Ecosystem != ecosystem || aff.Package != name {
			continue
		}
		// Architecture is checked before version. A block the vendor scoped to other architectures is not
		// evidence about this component at all, so it must not contribute a match, a fixed-version hint, or a
		// reachability symbol seed.
		if !ArchitectureApplies(aff.Architectures, architecture) {
			continue
		}
		if !Affected(aff.Ecosystem, version, aff.Ranges, aff.Versions) {
			continue
		}
		matched = true
		syms = append(syms, aff.AffectedSymbols...)
		// A CONFIRMED curated symbol in this version-matching block seeds too; a candidate or malformed
		// entry contributes nothing (seedSymbols returns nil). Version-scoping is preserved because we
		// only reach here for a block whose range includes version, so a curated symbol never seeds on a
		// non-matching version (the #1-bar no-false-evidence requirement).
		for _, cs := range aff.CuratedSymbols {
			syms = append(syms, cs.seedSymbols()...)
		}

		candidate := aff.FixedVersion
		if candidate == "" || candidate == highest {
			continue
		}
		cmp, comparable, resolved := FixRelation(ecosystem, version, candidate)
		if !comparable || !resolved || cmp >= 0 {
			continue
		}
		if fixed == "" {
			fixed, highest = candidate, candidate
		} else if order, ok := OrderVersions(ecosystem, highest, candidate); ok && order < 0 {
			highest = candidate
		}
	}
	// For overlapping fixed ranges the highest endpoint can still clear all
	// blocks when the first does not. Check at most two hints to keep work
	// linear even for many documents with different fixed versions.
	if fixed != "" && !a.clearsAffected(ecosystem, name, fixed, architecture) {
		if highest != fixed && a.clearsAffected(ecosystem, name, highest, architecture) {
			fixed = highest
		} else {
			fixed = ""
		}
	}
	return matched, fixed, uniqueSorted(syms)
}

func (a Advisory) clearsAffected(ecosystem, name, candidate, architecture string) bool {
	for _, aff := range a.Affected {
		if aff.Ecosystem != ecosystem || aff.Package != name || !ArchitectureApplies(aff.Architectures, architecture) {
			continue
		}
		// Matching skips unreadable bounds, so a miss alone cannot establish a safe fix. Commits name the same releases
		// again, and no version compares with them. They count only if nothing else describes the block.
		versions := slices.DeleteFunc(slices.Clone(aff.Ranges), func(r Range) bool { return r.Type == "GIT" })
		if len(versions) == 0 && len(aff.Versions) == 0 {
			versions = aff.Ranges
		}
		for _, current := range versions {
			if !RangeReadable(ecosystem, current) {
				return false
			}
		}
		if !RangesEvaluable(ecosystem, candidate, versions) || Affected(ecosystem, candidate, aff.Ranges, aff.Versions) {
			return false
		}
	}
	return true
}
