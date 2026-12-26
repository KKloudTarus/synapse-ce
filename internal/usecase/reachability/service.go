// Package reachability is the Tier-2 reachability query API: it wraps a
// ports.CallGraphBuilder + the deterministic callgraph domain queries into the service consumers
// use to turn "is this vulnerable symbol actually called?" into an evidence-backed reachability
// judgment. It is pure deterministic orchestration – no LLM, no persistence, no engagement state – so it
// is table-testable with a fake builder.
//
// COVERAGE vs NOT-REACHABLE (the load-bearing distinction): a build error from the builder means the
// target had NO call-graph coverage (un-buildable module, unsupported language) – the caller must fall
// back to a lower reachability tier, NEVER record a false "not reachable". A successful build that simply
// does not reach a symbol is a definitive "not reachable" for that symbol. Analyze surfaces the first as
// an error and the second as Result{Reachable:false}.
package reachability

import (
	"context"
	"fmt"
	"path"
	"strings"

	"github.com/KKloudTarus/synapse-ce/internal/domain/callgraph"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

// SourceProvenance identifies a declaration in source. ModulePath is a slash-separated path relative to the
// analyzed root and Line is one-based. It never carries an absolute or parent-traversing path into evidence.
type SourceProvenance struct {
	ModulePath string
	Line       int
}

// NormalizeSourceProvenance validates and normalizes a source declaration location before it reaches a
// reachability result or capture evidence. Invalid locations are omitted rather than exposing a private root.
func NormalizeSourceProvenance(value SourceProvenance) (SourceProvenance, bool) {
	modulePath := strings.TrimSpace(value.ModulePath)
	if value.Line < 1 || modulePath == "" || strings.Contains(modulePath, `\`) || strings.ContainsRune(modulePath, 0) {
		return SourceProvenance{}, false
	}
	for _, segment := range strings.Split(modulePath, "/") {
		if segment == ".." {
			return SourceProvenance{}, false
		}
	}
	cleaned := path.Clean(modulePath)
	if path.IsAbs(modulePath) || cleaned == "." || strings.HasPrefix(cleaned, "/") || strings.Contains(cleaned, ":") {
		return SourceProvenance{}, false
	}
	return SourceProvenance{ModulePath: cleaned, Line: value.Line}, true
}

// Result is one symbol's reachability verdict. Path is the proof – a shortest entrypoint→symbol call
// chain ("main → … → vulnFunc") – present only when Reachable. Provenance is an optional source location
// for a lexical proof (a local declaration, or the first use of a qualified symbol) and is never used as a substitute for Path. BlindConstructs names any
// reachable-surface construct the analysis could NOT follow while deciding THIS symbol (reflection, dynamic
// dispatch beyond its bound, cgo, generated code). A not_reachable Result carrying a blind construct is not a
// sound proof of absence: the coordinator folds it into the claim so it can never drive an OpenVEX not_affected.
//
// Path is the library-view proof: it may start at any conservative root, including an exported symbol no
// program in the module calls. RootKind says which kind of root Path starts at. ExecutablePath is set only
// when an executable root (program main or program initializer) reaches the symbol; it is evidence for an
// executable claim and is never used to decide Reachable.
type Result struct {
	Symbol          string
	Reachable       bool
	Path            []string
	RootKind        callgraph.RootKind
	ExecutablePath  []string
	Provenance      *SourceProvenance
	BlindConstructs []string
}

// Analysis is the outcome of a successful reachability run: the per-symbol verdicts plus the Entrypoints
// the graph was measured from. Entrypoints is the provenance sealed with the Tier-2 judgment ("proven
// reachable from these roots") – and a zero-entrypoint analysis is a soft no-coverage signal a consumer
// may choose to treat as inconclusive rather than definitive. BlindConstructs names analysis-WIDE blind
// spots (e.g. the target uses reflection anywhere on the reachable surface): they taint EVERY not_reachable
// verdict from this run, because any of them could be wrong for the same reason, so none may suppress.
//
// ExecutableView says whether executable paths could be computed: available when an executable root exists,
// unavailable when every declared root is classified and none is executable, unclassified when no executable
// root is known and some root has no usable kind. RootKinds is the builder's entrypoint → kind table for the
// library view.
type Analysis struct {
	Results         []Result
	Entrypoints     []string
	BlindConstructs []string
	ExecutableView  callgraph.ExecutableView
	RootKinds       map[string]callgraph.RootKind
	// SourceComplete is set by a source scanner that read every file. A call that a partial scan did not see may
	// still be there.
	SourceComplete bool
}

// Service answers reachability queries for a target by building its call graph once and querying it.
type Service struct {
	builder ports.CallGraphBuilder
}

// NewService validates and returns the reachability service.
func NewService(builder ports.CallGraphBuilder) (*Service, error) {
	if builder == nil {
		return nil, fmt.Errorf("%w: reachability service needs a call-graph builder", shared.ErrValidation)
	}
	return &Service{builder: builder}, nil
}

// Analyze builds the target's call graph ONCE, then resolves each symbol to a reachability Result. The
// symbols are vulnerability AffectedSymbols (the "importPath.Symbol" form the builder emits – no
// translation). Input order is preserved; duplicate symbols are de-duplicated.
//
// A builder error (or a nil graph from a misbehaving builder) means NO coverage and is returned as an
// error → the caller falls back to a lower tier, NOT a false "not reachable". A successful, non-nil graph
// is definitive: every queried symbol gets a Result (Reachable + Path when called).
func (s *Service) Analyze(ctx context.Context, targetRef string, symbols []string) (*Analysis, error) {
	g, err := s.builder.Build(ctx, targetRef)
	if err != nil {
		return nil, fmt.Errorf("build call graph for %q: %w", targetRef, err) // no coverage – caller falls back
	}
	if g == nil {
		// A builder must return an (empty) graph on success; a nil graph is a builder bug, treated as
		// no-coverage rather than dereferenced (callgraph.Graph has value receivers) or read as "nothing
		// reachable" – fail safe toward tier-fallback, never a false negative.
		return nil, fmt.Errorf("build call graph for %q: %w: builder returned no graph", targetRef, shared.ErrValidation)
	}
	reachable := g.Reachable() // build the reachable set once, query many symbols against it
	view := g.ExecutableView()
	out := make([]Result, 0, len(symbols))
	seen := map[string]bool{}
	for _, sym := range symbols {
		if sym == "" || seen[sym] {
			continue
		}
		seen[sym] = true
		r := Result{Symbol: sym}
		if reachable[sym] {
			r.Reachable = true
			r.Path = g.PathTo(sym) // the proof chain for the human-facing reachability judgment
			if len(r.Path) > 0 {
				r.RootKind = g.RootKindOf(r.Path[0])
			}
			if view == callgraph.ExecutableViewAvailable {
				r.ExecutablePath = g.ExecutablePathTo(sym)
			}
		}
		r.BlindConstructs = append([]string(nil), g.BlindSymbols[sym]...)
		out = append(out, r)
	}
	return &Analysis{Results: out, Entrypoints: g.Entrypoints, BlindConstructs: g.BlindConstructs, ExecutableView: view, RootKinds: entrypointKinds(g)}, nil
}

// entrypointKinds copies the graph's classified root kinds for its entrypoints, or nil when it has none.
func entrypointKinds(g *callgraph.Graph) map[string]callgraph.RootKind {
	var out map[string]callgraph.RootKind
	for _, e := range g.Entrypoints {
		k := g.RootKindOf(e)
		if k == callgraph.RootUnclassified {
			continue
		}
		if out == nil {
			out = map[string]callgraph.RootKind{}
		}
		out[e] = k
	}
	return out
}
