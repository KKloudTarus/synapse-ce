// Package symreach implements deterministic, RAISE-ONLY symbol-level reachability for the source ecosystems
// whose vulnerable symbols come from the curated DB: PHP (Composer), Ruby (RubyGems), and .NET (NuGet). It
// answers "does first-party source REFERENCE the specific vulnerable function an advisory names", not merely
// "is the package imported" (that is srcreach's Tier-1 job).
//
// It is one PARAMETERIZED analyzer over a per-language symbol-reference scanner and the shared symbolcanon
// canonicalizer: the same canonicalization runs on the observed reference and the advisory subject, so the
// two sides compare symmetrically. It is RAISE-ONLY by construction: it mints a reachable verdict only for a
// PROVEN qualified reference and is physically incapable of emitting a not-reachable one, so a symbol it
// cannot prove reached is simply absent from the output (the coordinator leaves the prior tier standing).
// Its worst case is over-prioritizing a finding, never hiding one, and its proof actors are excluded from
// the deterministic-reachability set so a verdict here can never become an OpenVEX not_affected.
package symreach

import (
	"context"
	"fmt"
	"slices"
	"sort"
	"strings"

	"github.com/KKloudTarus/synapse-ce/internal/domain/judgment"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/domain/symbolcanon"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/reachability"
)

// SymbolReferenceScanner observes fully-qualified symbol references in first-party source for one language.
// It is source-only and returns what it can PROVE a reference to (qualified calls / instantiations),
// omitting what it cannot (dynamic dispatch, reflection, string-built names) rather than guessing.
type SymbolReferenceScanner interface {
	ScanSymbolRefs(ctx context.Context, dir string) ([]string, error)
}

// SymbolReference identifies a source reference by its symbol and a location: the declaration for a
// ProvenanceSymbolReferenceScanner, the first use for an UnresolvedSymbolReferenceScanner.
// ModulePath must be slash-separated and relative to the scan root; Line is one-based.
type SymbolReference struct {
	Symbol     string
	ModulePath string
	Line       int
}

// ProvenanceSymbolReferenceScanner is an optional extension for scanners that can safely resolve a local
// bare reference to its declaration. The returned refs preserve legacy qualified-reference behavior; records
// carry only declaration provenance and never an invocation location.
type ProvenanceSymbolReferenceScanner interface {
	ScanSymbolRefsWithProvenance(ctx context.Context, dir string) ([]string, []SymbolReference, error)
}

// Reasons a scanner could not qualify a reference it saw. They name the missing compiler information, so a
// reader can tell "the source calls something by this name and the scanner could not tie it to an owner"
// apart from "the source does not reference this symbol".
const (
	// UnresolvedUnknownReceiver is a member call whose receiver's type is not declared in scope
	// (`auto s = make(); s.close()`).
	UnresolvedUnknownReceiver = judgment.UnresolvedUnknownReceiver
	// UnresolvedUsingNamespace is an unqualified call that only a `using namespace` directive could resolve.
	UnresolvedUsingNamespace = judgment.UnresolvedUsingNamespace
	// UnresolvedChainedMember is a member call reached through another member (`a.b.close()`).
	UnresolvedChainedMember = judgment.UnresolvedChainedMember
	// UnresolvedUnqualifiedCall is a call to a name the file neither declares nor defines, such as a C library
	// function from an included header (`deflateEnd(&strm)`). The source does not name the library.
	UnresolvedUnqualifiedCall = judgment.UnresolvedUnqualifiedCall
)

// UnresolvedReference is a call the scanner saw but could not qualify. Member is the called name as written.
// Namespaces lists the namespaces a `using namespace` directive opened in the same file, and is set only for
// UnresolvedUsingNamespace. ModulePath is slash-separated and relative to the scan root; Line is one-based and
// names the first occurrence of this reference in walk-independent order.
type UnresolvedReference struct {
	Member     string
	Namespaces []string
	Reason     string
	ModulePath string
	Line       int
}

// UnresolvedSymbolReferenceScanner is an optional extension for scanners that also report the references
// they saw but could not qualify. The refs are those of ScanSymbolRefs, each with its first use.
type UnresolvedSymbolReferenceScanner interface {
	ScanUnresolvedSymbolRefs(ctx context.Context, dir string) ([]SymbolReference, []UnresolvedReference, error)
}

// CoverageSymbolReferenceScanner is an optional extension for scanners that also say whether they read every source
// file. Without it a scan counts as partial, so nothing is concluded from a call that it did not see.
type CoverageSymbolReferenceScanner interface {
	ScanSymbolRefsWithCoverage(ctx context.Context, dir string) (refs []SymbolReference, unresolved []UnresolvedReference, complete bool, err error)
}

// unresolvedBlindConstruct is the blind-construct label a subject carries when it may sit behind an
// unresolved reference of the given reason.
func unresolvedBlindConstruct(lang symbolcanon.Language, reason string) string {
	return judgment.UnresolvedReferenceLabel(string(lang), reason)
}

// Analyzer is the parameterized raise-only symbol-reachability analyzer for one ecosystem.
type Analyzer struct {
	lang     symbolcanon.Language
	purlType string
	scanner  SymbolReferenceScanner
}

// New returns an analyzer for a purl type ("composer"/"gem"/"nuget") canonicalized under lang. A nil scanner
// or empty parameters are a programming error.
func New(purlType string, lang symbolcanon.Language, scanner SymbolReferenceScanner) (*Analyzer, error) {
	if scanner == nil {
		return nil, fmt.Errorf("%w: symreach analyzer needs a symbol scanner", shared.ErrValidation)
	}
	if strings.TrimSpace(purlType) == "" || strings.TrimSpace(string(lang)) == "" {
		return nil, fmt.Errorf("%w: symreach analyzer needs a purl type and language", shared.ErrValidation)
	}
	return &Analyzer{lang: lang, purlType: purlType, scanner: scanner}, nil
}

// Analyzeable reports the package-URL type this analyzer answers for.
func (a *Analyzer) Analyzeable() string { return a.purlType }

// Analyze reports, for each affected-symbol subject, whether first-party source references it. It returns a
// reachable verdict ONLY for a proven qualified reference (tail-matched by its immediate owner + member).
// When the scanner reports unresolved references, a subject that may sit behind one gets a not-reachable
// result carrying the reason as a blind construct, so the missing compiler information stays visible and no
// reader can take it as proof of absence. Every other subject is left out, which the raise-only coordinator
// treats as no verdict.
func (a *Analyzer) Analyze(ctx context.Context, dir string, subjects []string) (*reachability.Analysis, error) {
	if ctx == nil {
		return nil, fmt.Errorf("%w: symreach analysis requires a context", shared.ErrValidation)
	}
	if strings.TrimSpace(dir) == "" {
		return nil, fmt.Errorf("%w: symreach analysis requires a target directory", shared.ErrValidation)
	}
	refs, local, unresolved, complete, err := scanReferences(ctx, dir, a.scanner)
	if err != nil {
		return nil, fmt.Errorf("symreach: %s symbol scan (no coverage, prior tier stands): %w", a.purlType, err)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	observed := make([]observedReference, 0, len(refs)+len(local))
	for _, ref := range refs {
		canonical := symbolcanon.Canonicalize(a.lang, ref.Symbol)
		if len(canonical.Segments) < 2 { // an owner+member reference; a bare leaf is not a sound identity
			continue
		}
		reference := observedReference{symbol: canonical}
		if provenance, ok := reachability.NormalizeSourceProvenance(reachability.SourceProvenance{ModulePath: ref.ModulePath, Line: ref.Line}); ok {
			reference.provenance = &provenance
		}
		observed = append(observed, reference)
	}
	for _, ref := range local {
		provenance, ok := reachability.NormalizeSourceProvenance(reachability.SourceProvenance{
			ModulePath: ref.ModulePath,
			Line:       ref.Line,
		})
		canonical := symbolcanon.Canonicalize(a.lang, ref.Symbol)
		if !ok || len(canonical.Segments) != 1 {
			continue
		}
		observed = append(observed, observedReference{symbol: canonical, provenance: &provenance})
	}

	unresolvedByMember := a.indexUnresolved(unresolved)

	results := make([]reachability.Result, 0, len(subjects))
	seen := map[string]bool{}
	for _, subject := range subjects {
		if strings.TrimSpace(subject) == "" || seen[subject] {
			continue
		}
		seen[subject] = true
		want := symbolcanon.Canonicalize(a.lang, subject)
		if len(want.Segments) == 1 {
			if match, ok := localMatch(want, observed); ok {
				results = append(results, reachableLocalResult(subject, a.purlType, match))
			} else if reasons := a.unresolvedReasons(want, unresolvedByMember); len(reasons) > 0 {
				results = append(results, reachability.Result{Symbol: subject, Reachable: false, BlindConstructs: reasons})
			}
			continue
		}
		if len(want.Segments) < 2 {
			continue
		}
		if match, ok := tailMatchAny(want, observed); ok {
			results = append(results, reachability.Result{Symbol: subject, Reachable: true, Path: []string{a.purlType + " qualified reference " + match.symbol.String()}, Provenance: match.provenance})
			continue
		}
		if reasons := a.unresolvedReasons(want, unresolvedByMember); len(reasons) > 0 {
			results = append(results, reachability.Result{Symbol: subject, Reachable: false, BlindConstructs: reasons})
		}
	}
	return &reachability.Analysis{Results: results, SourceComplete: complete}, nil
}

// unresolvedReasons returns the blind-construct labels of every unresolved reference the subject could sit
// behind: one whose called name equals the subject's member and, for a using-namespace call, whose opened
// namespaces include a prefix of the subject's owner. A subject without an owner is a global function, which
// only an unqualified or using-namespace call can name; an unqualified call taints no subject with an owner.
// A C header often wraps `name_` in a macro `name` (zlib's deflateInit), so a call to `name` also marks a global
// function `name_`.
// The result is a not-reachable verdict that names what the scanner could not see, so a reader treats the
// subject as unknown. A raise-only coordinator records it as undecided, and it never displaces a proven reference,
// which the caller checks first.
func (a *Analyzer) unresolvedReasons(want symbolcanon.Symbol, byMember map[string][]UnresolvedReference) []string {
	if len(want.Segments) == 0 || len(byMember) == 0 {
		return nil
	}
	owner, member := want.Segments[:len(want.Segments)-1], want.Segments[len(want.Segments)-1]
	refs := byMember[member]
	if macro, ok := strings.CutSuffix(member, "_"); ok && len(owner) == 0 {
		refs = slices.Concat(refs, byMember[macro])
	}
	seen := map[string]bool{}
	var reasons []string
	for _, ref := range refs {
		switch {
		case len(owner) == 0: // a global function is never a member
			if ref.Reason != UnresolvedUnqualifiedCall && ref.Reason != UnresolvedUsingNamespace {
				continue
			}
		case ref.Reason == UnresolvedUnqualifiedCall:
			continue // the call names no owner, so it is no evidence for one
		case ref.Reason == UnresolvedUsingNamespace && !a.namespaceOpensOwner(ref.Namespaces, owner):
			continue
		}
		label := unresolvedBlindConstruct(a.lang, ref.Reason)
		if !seen[label] {
			seen[label] = true
			reasons = append(reasons, label)
		}
	}
	sort.Strings(reasons)
	return reasons
}

// indexUnresolved groups unresolved references by their canonical called name, so each subject looks up only
// the references that share its member: O(U) to build and O(k) per subject, where k is the number of
// references with that name.
func (a *Analyzer) indexUnresolved(unresolved []UnresolvedReference) map[string][]UnresolvedReference {
	if len(unresolved) == 0 {
		return nil
	}
	byMember := make(map[string][]UnresolvedReference, len(unresolved))
	for _, ref := range unresolved {
		called := symbolcanon.Canonicalize(a.lang, ref.Member)
		if len(called.Segments) != 1 {
			continue // a called name is a single segment; anything else is not a sound key
		}
		byMember[called.Segments[0]] = append(byMember[called.Segments[0]], ref)
	}
	return byMember
}

// namespaceOpensOwner reports whether any opened namespace is a leading run of the subject's owner segments,
// so `using namespace curl;` can resolve a call to `curl::easy::perform` but not to `boost::asio::perform`.
func (a *Analyzer) namespaceOpensOwner(namespaces []string, owner []string) bool {
	for _, ns := range namespaces {
		opened := symbolcanon.Canonicalize(a.lang, ns).Segments
		if len(opened) == 0 || len(opened) > len(owner) {
			continue
		}
		match := true
		for i := range opened {
			if opened[i] != owner[i] {
				match = false
				break
			}
		}
		if match {
			return true
		}
	}
	return false
}

type observedReference struct {
	symbol     symbolcanon.Symbol
	provenance *reachability.SourceProvenance
}

func scanReferences(ctx context.Context, dir string, scanner SymbolReferenceScanner) (located, local []SymbolReference, unresolved []UnresolvedReference, complete bool, err error) {
	if scannerWithProvenance, ok := scanner.(ProvenanceSymbolReferenceScanner); ok {
		refs, local, err := scannerWithProvenance.ScanSymbolRefsWithProvenance(ctx, dir)
		return withoutLocation(refs), local, nil, false, err
	}
	if scannerWithCoverage, ok := scanner.(CoverageSymbolReferenceScanner); ok {
		refs, unresolved, complete, err := scannerWithCoverage.ScanSymbolRefsWithCoverage(ctx, dir)
		return refs, nil, unresolved, complete, err
	}
	if scannerWithUnresolved, ok := scanner.(UnresolvedSymbolReferenceScanner); ok {
		refs, unresolved, err := scannerWithUnresolved.ScanUnresolvedSymbolRefs(ctx, dir)
		return refs, nil, unresolved, false, err
	}
	refs, err := scanner.ScanSymbolRefs(ctx, dir)
	return withoutLocation(refs), nil, nil, false, err
}

func withoutLocation(symbols []string) []SymbolReference {
	refs := make([]SymbolReference, 0, len(symbols))
	for _, symbol := range symbols {
		refs = append(refs, SymbolReference{Symbol: symbol})
	}
	return refs
}

func reachableLocalResult(subject, purlType string, match observedReference) reachability.Result {
	provenance := *match.provenance
	return reachability.Result{
		Symbol:     subject,
		Reachable:  true,
		Path:       []string{purlType + " local declaration " + match.symbol.String()},
		Provenance: &provenance,
	}
}

// localMatch reports a bare symbol match only when a provenance-aware scanner resolved that exact bare name to
// a local declaration. A legacy scanner's bare reference remains unmatched, preserving the no-global-bare-name
// safety rule.
func localMatch(want symbolcanon.Symbol, observed []observedReference) (observedReference, bool) {
	for _, candidate := range observed {
		if candidate.provenance != nil && symbolcanon.Equal(want, candidate.symbol) {
			return candidate, true
		}
	}
	return observedReference{}, false
}

// tailMatchAny reports whether any observed symbol shares the last TWO segments with want (a function
// qualified by its immediate owner), so a bare same-named local never matches. Canonicalization is
// symbolcanon's job and runs symmetrically on both sides. Matching the owner+member tail (rather than the
// full path) is a deliberate recall choice shared with rustsymreach: an observed reference and the advisory
// symbol often differ in leading namespace depth. Its cost is a possible cross-package collision (a local
// `App\Parser::parse` tail-matching a vulnerable `Vendor\Pkg\Parser::parse`), which is raise-only-safe: it
// can only over-raise urgency, never suppress a finding or emit a not_affected.
func tailMatchAny(want symbolcanon.Symbol, observed []observedReference) (observedReference, bool) {
	for _, candidate := range observed {
		if symbolcanon.TailMatch(want, candidate.symbol, 2) {
			return candidate, true
		}
	}
	return observedReference{}, false
}
