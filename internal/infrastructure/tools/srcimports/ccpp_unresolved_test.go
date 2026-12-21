package srcimports

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/usecase/symreach"
)

func writeCppTree(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	for name, body := range files {
		path := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func TestCppScannerReportsEachUnresolvedForm(t *testing.T) {
	for _, tc := range []struct {
		name string
		body string
		want []symreach.UnresolvedReference
	}{
		{
			name: "receiver of unknown type",
			body: "void f() {\n  auto s = make();\n  s.close();\n}\n",
			want: []symreach.UnresolvedReference{{Member: "close", Reason: symreach.UnresolvedUnknownReceiver, ModulePath: "a.cpp", Line: 3}},
		},
		{
			name: "pointer receiver of unknown type",
			body: "void f(Handle* h) {\n  h->reset();\n}\n",
			want: []symreach.UnresolvedReference{{Member: "reset", Reason: symreach.UnresolvedUnknownReceiver, ModulePath: "a.cpp", Line: 2}},
		},
		{
			name: "member reached through another member",
			body: "void f(curl::easy::Session s) {\n  s.opts.apply();\n}\n",
			want: []symreach.UnresolvedReference{{Member: "apply", Reason: symreach.UnresolvedChainedMember, ModulePath: "a.cpp", Line: 2}},
		},
		{
			name: "call only a using-directive resolves",
			body: "using namespace curl::easy;\nvoid f(void* h) {\n  perform(h);\n}\n",
			want: []symreach.UnresolvedReference{{Member: "perform", Namespaces: []string{"curl::easy"}, Reason: symreach.UnresolvedUsingNamespace, ModulePath: "a.cpp", Line: 3}},
		},
		{
			name: "using-directive through a namespace alias",
			body: "namespace ce = curl::easy;\nusing namespace ce;\nvoid f(void* h) { perform(h); }\n",
			want: []symreach.UnresolvedReference{{Member: "perform", Namespaces: []string{"curl::easy"}, Reason: symreach.UnresolvedUsingNamespace, ModulePath: "a.cpp", Line: 3}},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := writeCppTree(t, map[string]string{"a.cpp": tc.body})
			_, got, err := NewCppSymbolScanner().ScanUnresolvedSymbolRefs(context.Background(), dir)
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("unresolved = %+v, want %+v", got, tc.want)
			}
		})
	}
}

// Calls the scanner resolves, or that name nothing in a namespace, must not be reported as unresolved.
func TestCppScannerDoesNotReportResolvableCalls(t *testing.T) {
	for _, tc := range []struct {
		name string
		body string
		ref  string
	}{
		{"receiver bound to a qualified type", "void f() {\n  curl::easy::Session s;\n  s.setopt();\n}\n", "curl::easy::Session::setopt"},
		{"call through this", "struct W { void run(); void go() { this->run(); } };\n", ""},
		{"using-declared name", "using curl::easy::perform;\nvoid f(void* h) { perform(h); }\n", "curl::easy::perform"},
		{"bare call without a using-directive", "void f() { helper(); }\n", ""},
		{"function the file defines", "using namespace curl;\nstatic void helper() {}\nvoid f() { helper(); }\n", ""},
		{"keywords written like calls", "using namespace curl;\nvoid f(int x) { if (x) { while (x) { x = sizeof(x); } } }\n", ""},
		{"qualified call", "void f(void* h) { curl::easy::perform(h); }\n", "curl::easy::perform"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := writeCppTree(t, map[string]string{"a.cpp": tc.body})
			refs, got, err := NewCppSymbolScanner().ScanUnresolvedSymbolRefs(context.Background(), dir)
			if err != nil {
				t.Fatal(err)
			}
			if len(got) != 0 {
				t.Fatalf("unresolved = %+v, want none", got)
			}
			if tc.ref != "" && !contains(refs, tc.ref) {
				t.Fatalf("refs = %v, want %s", refs, tc.ref)
			}
		})
	}
}

// One unresolved call repeated across files is reported once, at its first location in path and line order,
// so the result does not depend on the walk.
func TestCppScannerUnresolvedIsDeduplicatedAndOrderFree(t *testing.T) {
	files := map[string]string{
		"src/b.cpp": "void g() {\n  auto s = make();\n  s.close();\n}\n",
		"src/a.cpp": "\n\nvoid f() {\n  auto s = make();\n  s.close();\n}\n",
	}
	dir := writeCppTree(t, files)
	_, got, err := NewCppSymbolScanner().ScanUnresolvedSymbolRefs(context.Background(), dir)
	if err != nil {
		t.Fatal(err)
	}
	want := []symreach.UnresolvedReference{{Member: "close", Reason: symreach.UnresolvedUnknownReceiver, ModulePath: "src/a.cpp", Line: 5}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("unresolved = %+v, want %+v", got, want)
	}
}

// ScanSymbolRefs keeps its contract: adding the unresolved slot changes no resolved reference.
func TestCppScanSymbolRefsMatchesTheUnresolvedScan(t *testing.T) {
	dir := writeCppTree(t, map[string]string{
		"a.cpp": "using namespace curl;\nvoid f(void* h) {\n  curl::easy::Session s;\n  s.setopt();\n  auto x = make();\n  x.close();\n  perform(h);\n}\n",
	})
	plain, err := NewCppSymbolScanner().ScanSymbolRefs(context.Background(), dir)
	if err != nil {
		t.Fatal(err)
	}
	withUnresolved, unresolved, err := NewCppSymbolScanner().ScanUnresolvedSymbolRefs(context.Background(), dir)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(plain, withUnresolved) {
		t.Fatalf("refs differ: %v vs %v", plain, withUnresolved)
	}
	if !reflect.DeepEqual(plain, []string{"curl::easy::Session::setopt"}) {
		t.Fatalf("refs = %v", plain)
	}
	// make() and perform() are both calls only `using namespace curl` could resolve; x.close() has a receiver
	// of unknown type.
	wantUnresolved := []symreach.UnresolvedReference{
		{Member: "close", Reason: symreach.UnresolvedUnknownReceiver, ModulePath: "a.cpp", Line: 6},
		{Member: "make", Namespaces: []string{"curl"}, Reason: symreach.UnresolvedUsingNamespace, ModulePath: "a.cpp", Line: 5},
		{Member: "perform", Namespaces: []string{"curl"}, Reason: symreach.UnresolvedUsingNamespace, ModulePath: "a.cpp", Line: 7},
	}
	if !reflect.DeepEqual(unresolved, wantUnresolved) {
		t.Fatalf("unresolved = %+v, want %+v", unresolved, wantUnresolved)
	}
}
