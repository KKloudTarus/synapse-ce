package symreach

import (
	"context"
	"reflect"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/domain/symbolcanon"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/reachability"
)

type fakeUnresolvedScanner struct {
	refs       []string
	unresolved []UnresolvedReference
}

func (f fakeUnresolvedScanner) ScanSymbolRefs(context.Context, string) ([]string, error) {
	return f.refs, nil
}

func (f fakeUnresolvedScanner) ScanUnresolvedSymbolRefs(context.Context, string) ([]SymbolReference, []UnresolvedReference, error) {
	var refs []SymbolReference
	for i, symbol := range f.refs {
		refs = append(refs, SymbolReference{Symbol: symbol, ModulePath: "a.cpp", Line: i + 1})
	}
	return refs, f.unresolved, nil
}

func analyzeCpp(t *testing.T, scanner SymbolReferenceScanner, subjects ...string) map[string]reachability.Result {
	t.Helper()
	analyzer, err := New("conan", symbolcanon.Cpp, scanner)
	if err != nil {
		t.Fatal(err)
	}
	analysis, err := analyzer.Analyze(context.Background(), "/src", subjects)
	if err != nil {
		t.Fatal(err)
	}
	if len(analysis.BlindConstructs) != 0 {
		t.Fatalf("analysis-wide blind constructs = %v, want none: an unresolved call taints only the subjects it could reach", analysis.BlindConstructs)
	}
	out := map[string]reachability.Result{}
	for _, r := range analysis.Results {
		out[r.Symbol] = r
	}
	return out
}

func TestUnresolvedReferenceMarksTheSubjectUnknown(t *testing.T) {
	scanner := fakeUnresolvedScanner{
		refs: []string{"curl::easy::Session::setopt"},
		unresolved: []UnresolvedReference{
			{Member: "close", Reason: UnresolvedUnknownReceiver, ModulePath: "a.cpp", Line: 3},
			{Member: "apply", Reason: UnresolvedChainedMember, ModulePath: "a.cpp", Line: 4},
			{Member: "perform", Namespaces: []string{"curl"}, Reason: UnresolvedUsingNamespace, ModulePath: "a.cpp", Line: 5},
			{Member: "setopt", Reason: UnresolvedUnknownReceiver, ModulePath: "b.cpp", Line: 9},
		},
	}
	got := analyzeCpp(t, scanner,
		"curl::easy::Session::close",   // behind an unknown receiver
		"sql::Options::apply",          // behind a chained member
		"curl::easy::perform",          // behind `using namespace curl`
		"boost::asio::perform",         // same name, but the opened namespace does not own it
		"curl::easy::Session::setopt",  // proven, and also seen behind an unknown receiver
		"curl::easy::Session::cleanup", // never called by any name
	)

	for _, tc := range []struct {
		symbol string
		blind  []string
	}{
		{"curl::easy::Session::close", []string{"cpp:unresolved_reference:unknown_receiver_type"}},
		{"sql::Options::apply", []string{"cpp:unresolved_reference:chained_member"}},
		{"curl::easy::perform", []string{"cpp:unresolved_reference:using_namespace_only"}},
	} {
		r, ok := got[tc.symbol]
		if !ok {
			t.Fatalf("%s: no result; an unresolved reference must stay visible", tc.symbol)
		}
		if r.Reachable {
			t.Fatalf("%s: reachable from an unresolved reference; matching must stay raise-only", tc.symbol)
		}
		if !reflect.DeepEqual(r.BlindConstructs, tc.blind) {
			t.Fatalf("%s: blind constructs = %v, want %v", tc.symbol, r.BlindConstructs, tc.blind)
		}
	}

	if r := got["curl::easy::Session::setopt"]; !r.Reachable || len(r.BlindConstructs) != 0 ||
		r.Provenance == nil || *r.Provenance != (reachability.SourceProvenance{ModulePath: "a.cpp", Line: 1}) {
		t.Fatalf("proven reference = %+v, want reachable at a.cpp:1 with no blind construct", r)
	}
	if _, ok := got["boost::asio::perform"]; ok {
		t.Fatal("a using-namespace call was tied to a subject in another namespace")
	}
	if _, ok := got["curl::easy::Session::cleanup"]; ok {
		t.Fatal("a subject no call names got a result; it must stay absent")
	}
}

// A subject without an owner is a global function: an unqualified call, or one under a using-directive, may
// reach it. Neither makes it reachable, and an unqualified call says nothing about a subject with an owner.
func TestUnqualifiedCallMarksOnlyAGlobalFunctionUnknown(t *testing.T) {
	scanner := fakeUnresolvedScanner{unresolved: []UnresolvedReference{
		{Member: "deflateEnd", Reason: UnresolvedUnqualifiedCall, ModulePath: "a.c", Line: 3},
		{Member: "inflateEnd", Namespaces: []string{"std"}, Reason: UnresolvedUsingNamespace, ModulePath: "a.cpp", Line: 4},
		{Member: "crc32", Reason: UnresolvedUnknownReceiver, ModulePath: "a.cpp", Line: 5},
		{Member: "deflateInit", Reason: UnresolvedUnqualifiedCall, ModulePath: "a.c", Line: 6},
	}}
	got := analyzeCpp(t, scanner, "deflateEnd", "inflateEnd", "crc32", "adler32", "zlib::Stream::deflateEnd",
		"deflateInit_", "deflateInit2_", "deflateInit__", "crc32_", "zlib::Stream::deflateInit_")
	want := map[string]reachability.Result{
		"deflateEnd": {Symbol: "deflateEnd", BlindConstructs: []string{"cpp:unresolved_reference:unqualified_call"}},
		"inflateEnd": {Symbol: "inflateEnd", BlindConstructs: []string{"cpp:unresolved_reference:using_namespace_only"}},
		// The macro a header puts before `deflateInit_` is named `deflateInit`.
		"deflateInit_": {Symbol: "deflateInit_", BlindConstructs: []string{"cpp:unresolved_reference:unqualified_call"}},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("results = %+v, want %+v", got, want)
	}
}

func TestUnresolvedReferenceCollectsEveryReasonOnce(t *testing.T) {
	scanner := fakeUnresolvedScanner{unresolved: []UnresolvedReference{
		{Member: "close", Reason: UnresolvedUnknownReceiver, ModulePath: "a.cpp", Line: 1},
		{Member: "close", Reason: UnresolvedChainedMember, ModulePath: "a.cpp", Line: 2},
		{Member: "close", Reason: UnresolvedUnknownReceiver, ModulePath: "b.cpp", Line: 7},
	}}
	got := analyzeCpp(t, scanner, "curl::easy::Session::close")
	want := []string{"cpp:unresolved_reference:chained_member", "cpp:unresolved_reference:unknown_receiver_type"}
	if r := got["curl::easy::Session::close"]; !reflect.DeepEqual(r.BlindConstructs, want) {
		t.Fatalf("blind constructs = %v, want %v", r.BlindConstructs, want)
	}
}

func TestNamespaceOpensOwnerOnlyAsALeadingRun(t *testing.T) {
	a := &Analyzer{lang: symbolcanon.Cpp}
	owner := []string{"curl", "easy"}
	for _, tc := range []struct {
		opened []string
		want   bool
	}{
		{[]string{"curl"}, true},
		{[]string{"curl::easy"}, true},
		{[]string{"easy"}, false},
		{[]string{"curl::easy::detail"}, false},
		{[]string{"boost", "curl"}, true},
		{nil, false},
	} {
		if got := a.namespaceOpensOwner(tc.opened, owner); got != tc.want {
			t.Errorf("opened %v: got %v, want %v", tc.opened, got, tc.want)
		}
	}
}

// A scanner without the unresolved extension behaves exactly as before.
func TestScannerWithoutUnresolvedSlotIsUnchanged(t *testing.T) {
	got := analyzeCpp(t, fakeScanner{refs: []string{"curl::easy::perform"}}, "curl::easy::perform", "curl::easy::cleanup")
	if r := got["curl::easy::perform"]; !r.Reachable {
		t.Fatalf("proven reference = %+v", r)
	}
	if _, ok := got["curl::easy::cleanup"]; ok {
		t.Fatal("an unreferenced subject got a result without any unresolved reference")
	}
}

type fakeCoverageScanner struct {
	fakeUnresolvedScanner
	complete bool
}

func (f fakeCoverageScanner) ScanSymbolRefsWithCoverage(ctx context.Context, dir string) ([]SymbolReference, []UnresolvedReference, bool, error) {
	refs, unresolved, err := f.ScanUnresolvedSymbolRefs(ctx, dir)
	return refs, unresolved, f.complete, err
}

// Only a scanner that says so has read every file.
func TestAnalysisSaysWhetherTheSourceWasComplete(t *testing.T) {
	for _, tc := range []struct {
		scanner SymbolReferenceScanner
		want    bool
	}{{fakeCoverageScanner{complete: true}, true}, {fakeCoverageScanner{}, false}, {fakeUnresolvedScanner{}, false}} {
		a, err := New("conan", symbolcanon.Cpp, tc.scanner)
		if err != nil {
			t.Fatal(err)
		}
		got, err := a.Analyze(context.Background(), "/src", []string{"a::b"})
		if err != nil || got.SourceComplete != tc.want {
			t.Fatalf("%+v: complete = %+v, want %v (err %v)", tc.scanner, got, tc.want, err)
		}
	}
}
