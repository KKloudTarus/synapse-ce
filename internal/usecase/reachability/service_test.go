package reachability

import (
	"context"
	"errors"
	"reflect"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/domain/callgraph"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
)

// fakeBuilder returns a fixed graph (or a fixed error to model a no-coverage / un-buildable target).
type fakeBuilder struct {
	g   *callgraph.Graph
	err error
}

func (f fakeBuilder) Build(context.Context, string) (*callgraph.Graph, error) {
	return f.g, f.err
}

// graph: main -> a -> vuln1; vuln2 is an isolated (declared-but-uncalled) symbol.
func sampleGraph() *callgraph.Graph {
	return &callgraph.Graph{
		Entrypoints: []string{"app.main"},
		Edges: []callgraph.Edge{
			{Caller: "app.main", Callees: []string{"app.a"}},
			{Caller: "app.a", Callees: []string{"dep.vuln1"}},
			{Caller: "other.x", Callees: []string{"dep.vuln2"}}, // not reachable from main
		},
	}
}

func TestAnalyze(t *testing.T) {
	svc, err := NewService(fakeBuilder{g: sampleGraph()})
	if err != nil {
		t.Fatal(err)
	}
	a, err := svc.Analyze(context.Background(), "/work", []string{"dep.vuln1", "dep.vuln2", "dep.vuln1", ""})
	if err != nil {
		t.Fatalf("analyze: %v", err)
	}
	// the analysis carries the entrypoints it was measured from (provenance)
	if !reflect.DeepEqual(a.Entrypoints, []string{"app.main"}) {
		t.Errorf("entrypoints = %v, want [app.main]", a.Entrypoints)
	}
	got := a.Results
	// dedup + drop empty -> exactly 2 results, input order preserved
	if len(got) != 2 {
		t.Fatalf("want 2 results (deduped, empty dropped), got %d: %+v", len(got), got)
	}
	// vuln1 reachable WITH a proof path
	if got[0].Symbol != "dep.vuln1" || !got[0].Reachable ||
		!reflect.DeepEqual(got[0].Path, []string{"app.main", "app.a", "dep.vuln1"}) {
		t.Errorf("vuln1 = %+v, want reachable with path [app.main app.a dep.vuln1]", got[0])
	}
	// vuln2 present in the graph but NOT reachable from an entrypoint -> definitive not-reachable, no path
	if got[1].Symbol != "dep.vuln2" || got[1].Reachable || got[1].Path != nil {
		t.Errorf("vuln2 = %+v, want not-reachable with nil path", got[1])
	}
}

func TestAnalyzeNilGraphIsNoCoverage(t *testing.T) {
	// a misbehaving builder returning (nil, nil) must be treated as NO coverage (error), never
	// dereferenced (panic) or read as "nothing reachable".
	svc, _ := NewService(fakeBuilder{g: nil, err: nil})
	a, err := svc.Analyze(context.Background(), "/work", []string{"dep.vuln1"})
	if err == nil || !errors.Is(err, shared.ErrValidation) {
		t.Fatalf("nil graph must be a no-coverage validation error, got %v", err)
	}
	if a != nil {
		t.Errorf("no analysis on a nil graph, got %+v", a)
	}
}

func TestAnalyzeNoCoverageIsError(t *testing.T) {
	// a build error (un-buildable module / unsupported language) = NO coverage -> error, so the caller
	// falls back to a lower tier and NEVER records a false "not reachable".
	buildErr := errors.New("go: cannot find main module")
	svc, _ := NewService(fakeBuilder{err: buildErr})
	a, err := svc.Analyze(context.Background(), "/work", []string{"dep.vuln1"})
	if err == nil {
		t.Fatal("a build failure must be an error (no coverage), not an empty/not-reachable result")
	}
	if !errors.Is(err, buildErr) {
		t.Errorf("error must wrap the builder error, got %v", err)
	}
	if a != nil {
		t.Errorf("no analysis on a build error, got %+v", a)
	}
}

func TestAnalyzeEmptyGraphIsDefinitiveNotReachable(t *testing.T) {
	// a SUCCESSFUL build with an empty graph = definitive "not reachable" for every symbol (distinct from
	// the no-coverage error case above).
	svc, _ := NewService(fakeBuilder{g: &callgraph.Graph{}})
	a, err := svc.Analyze(context.Background(), "/work", []string{"dep.vuln1"})
	if err != nil {
		t.Fatalf("empty graph is success, not error: %v", err)
	}
	if len(a.Results) != 1 || a.Results[0].Reachable {
		t.Errorf("empty graph -> not reachable, got %+v", a.Results)
	}
}

func TestNewServiceValidates(t *testing.T) {
	if _, err := NewService(nil); !errors.Is(err, shared.ErrValidation) {
		t.Errorf("nil builder must fail validation, got %v", err)
	}
}

func TestAnalyzePropagatesBlindConstructs(t *testing.T) {
	// A graph the builder flagged reflection-blind must carry that into the Analysis so the reachproof
	// coordinator refuses to suppress on any not_reachable it derives (EPIC #1042 #1065).
	g := &callgraph.Graph{Entrypoints: []string{"app.main"}, BlindConstructs: []string{"reflection"}}
	svc, err := NewService(fakeBuilder{g: g})
	if err != nil {
		t.Fatal(err)
	}
	a, err := svc.Analyze(context.Background(), "/work", []string{"dep.vuln"})
	if err != nil {
		t.Fatal(err)
	}
	if len(a.BlindConstructs) != 1 || a.BlindConstructs[0] != "reflection" {
		t.Fatalf("Analysis must carry the graph's blind constructs, got %v", a.BlindConstructs)
	}
}

func TestAnalyzeScopesBlindConstructsToSymbol(t *testing.T) {
	g := &callgraph.Graph{
		Entrypoints:  []string{"app.main"},
		Edges:        []callgraph.Edge{{Caller: "app.main", Callees: []string{"dep.opaque"}}},
		BlindSymbols: map[string][]string{"dep.opaque": {"dynamic_dispatch"}},
	}
	svc, err := NewService(fakeBuilder{g: g})
	if err != nil {
		t.Fatal(err)
	}
	analysis, err := svc.Analyze(context.Background(), "/work", []string{"dep.opaque", "dep.unrelated"})
	if err != nil {
		t.Fatal(err)
	}
	if len(analysis.Results) != 2 || len(analysis.Results[0].BlindConstructs) != 1 {
		t.Fatalf("opaque target must carry symbol-local blindness: %#v", analysis.Results)
	}
	if len(analysis.Results[1].BlindConstructs) != 0 {
		t.Fatalf("disjoint result must remain complete: %#v", analysis.Results[1])
	}
}

func TestNormalizeSourceProvenance(t *testing.T) {
	tests := []struct {
		name string
		in   SourceProvenance
		want SourceProvenance
		ok   bool
	}{
		{"normalizes relative slashes", SourceProvenance{ModulePath: "./fixtures//php/main.php", Line: 25}, SourceProvenance{ModulePath: "fixtures/php/main.php", Line: 25}, true},
		{"rejects absolute path", SourceProvenance{ModulePath: "/private/main.php", Line: 25}, SourceProvenance{}, false},
		{"rejects parent path", SourceProvenance{ModulePath: "../main.php", Line: 25}, SourceProvenance{}, false},
		{"rejects embedded parent path", SourceProvenance{ModulePath: "fixtures/../main.php", Line: 25}, SourceProvenance{}, false},
		{"rejects windows path", SourceProvenance{ModulePath: `C:\\private\\main.php`, Line: 25}, SourceProvenance{}, false},
		{"rejects zero line", SourceProvenance{ModulePath: "main.php"}, SourceProvenance{}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, ok := NormalizeSourceProvenance(tt.in)
			if ok != tt.ok || got != tt.want {
				t.Fatalf("NormalizeSourceProvenance(%#v) = (%#v, %v), want (%#v, %v)", tt.in, got, ok, tt.want, tt.ok)
			}
		})
	}
}

// TestAnalyzeReportsRootKindsAndExecutablePaths pins #2000: Reachable still follows the conservative library
// view, while RootKind explains where that path starts and ExecutablePath is set only for symbols an
// executable root reaches.
func TestAnalyzeReportsRootKindsAndExecutablePaths(t *testing.T) {
	g := &callgraph.Graph{
		Entrypoints: []string{"l.Unused", "l.Used", "m.main"},
		Edges: []callgraph.Edge{
			{Caller: "m.main", Callees: []string{"l.Used"}},
			{Caller: "l.Used", Callees: []string{"l.helper"}},
			{Caller: "l.Unused", Callees: []string{"l.other"}},
		},
		RootKinds: map[string]callgraph.RootKind{
			"m.main": callgraph.RootProgramMain, "l.Used": callgraph.RootExportedAPI, "l.Unused": callgraph.RootExportedAPI,
		},
	}
	svc, err := NewService(fakeBuilder{g: g})
	if err != nil {
		t.Fatal(err)
	}
	a, err := svc.Analyze(context.Background(), "t", []string{"l.helper", "l.other", "l.absent"})
	if err != nil {
		t.Fatal(err)
	}
	if a.ExecutableView != callgraph.ExecutableViewAvailable {
		t.Fatalf("executable view = %q", a.ExecutableView)
	}
	if !reflect.DeepEqual(a.RootKinds, g.RootKinds) {
		t.Errorf("root kinds = %v", a.RootKinds)
	}
	byName := map[string]Result{}
	for _, r := range a.Results {
		byName[r.Symbol] = r
	}
	helper, other, absent := byName["l.helper"], byName["l.other"], byName["l.absent"]
	if !helper.Reachable || helper.RootKind != callgraph.RootExportedAPI || !reflect.DeepEqual(helper.ExecutablePath, []string{"m.main", "l.Used", "l.helper"}) {
		t.Errorf("l.helper = %+v", helper)
	}
	if !other.Reachable || other.RootKind != callgraph.RootExportedAPI || other.ExecutablePath != nil {
		t.Errorf("l.other must stay reachable in the library view with no executable path: %+v", other)
	}
	if absent.Reachable || absent.RootKind != "" || absent.ExecutablePath != nil {
		t.Errorf("l.absent = %+v", absent)
	}
}

func TestAnalyzeWithoutRootKindsMakesNoExecutableClaim(t *testing.T) {
	svc, err := NewService(fakeBuilder{g: sampleGraph()})
	if err != nil {
		t.Fatal(err)
	}
	a, err := svc.Analyze(context.Background(), "t", []string{"dep.vuln1", "dep.vuln2"})
	if err != nil {
		t.Fatal(err)
	}
	if a.ExecutableView != callgraph.ExecutableViewUnclassified || a.RootKinds != nil {
		t.Fatalf("view = %q kinds = %v", a.ExecutableView, a.RootKinds)
	}
	for _, r := range a.Results {
		if r.ExecutablePath != nil {
			t.Errorf("%s has an executable path without classified roots", r.Symbol)
		}
		if r.Reachable && r.RootKind != callgraph.RootUnclassified {
			t.Errorf("%s root kind = %q, want unclassified", r.Symbol, r.RootKind)
		}
	}
}
