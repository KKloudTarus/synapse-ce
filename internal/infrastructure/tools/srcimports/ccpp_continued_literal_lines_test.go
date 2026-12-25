package srcimports

import (
	"context"
	"reflect"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/usecase/symreach"
)

// A backslash-newline inside a C/C++ string or character literal splices lines without deleting the
// newline from the file, so unresolved references after it keep their true line numbers.
func TestCppScannerLineNumbersAfterContinuedLiterals(t *testing.T) {
	for _, tc := range []struct {
		name string
		body string
		want []symreach.UnresolvedReference
	}{
		{
			name: "issue example string continuation",
			body: "const char *s = \"ab\\\ncd\";\nvoid f() { x.y.close(); }\n",
			want: []symreach.UnresolvedReference{{Member: "close", Reason: symreach.UnresolvedChainedMember, ModulePath: "a.cpp", Line: 3}},
		},
		{
			name: "two adjacent literals on two lines",
			body: "const char *s = \"ab\"\n\"cd\";\nvoid f() { x.y.close(); }\n",
			want: []symreach.UnresolvedReference{{Member: "close", Reason: symreach.UnresolvedChainedMember, ModulePath: "a.cpp", Line: 3}},
		},
		{
			name: "several continued strings in one file",
			body: "const char *a = \"one\\\ntwo\";\n" +
				"const char *b = \"three\\\nfour\\\nfive\";\n" +
				"void f() { x.y.close(); }\n" +
				"void g() { z.y.reset(); }\n",
			want: []symreach.UnresolvedReference{
				{Member: "close", Reason: symreach.UnresolvedChainedMember, ModulePath: "a.cpp", Line: 6},
				{Member: "reset", Reason: symreach.UnresolvedChainedMember, ModulePath: "a.cpp", Line: 7},
			},
		},
		{
			name: "CRLF line ends",
			body: "const char *s = \"ab\\\r\ncd\";\r\nvoid f() { x.y.close(); }\r\n",
			want: []symreach.UnresolvedReference{{Member: "close", Reason: symreach.UnresolvedChainedMember, ModulePath: "a.cpp", Line: 3}},
		},
		{
			name: "continued character literal",
			body: "const char c = 'a\\\nb';\nvoid f() { x.y.close(); }\n",
			want: []symreach.UnresolvedReference{{Member: "close", Reason: symreach.UnresolvedChainedMember, ModulePath: "a.cpp", Line: 3}},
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

// A continued literal still hides the qualified names it contains (also after an escaped quote and
// across a CRLF splice), and a real call after it is still reported with the same references as before.
func TestCppContinuedLiteralKeepsReferencesUnchanged(t *testing.T) {
	for _, tc := range []struct {
		name string
		body string
	}{
		{
			name: "LF",
			body: "const char *s = \"say \\\"ns::hidden(\\\nns::alsoFake(\";\nvoid f() { ns::real::go(); x.y.close(); }\n",
		},
		{
			name: "CRLF",
			body: "const char *s = \"say \\\"ns::hidden(\\\r\nns::alsoFake(\";\r\nvoid f() { ns::real::go(); x.y.close(); }\r\n",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := writeCppTree(t, map[string]string{"a.cpp": tc.body})
			refs, unresolved, err := NewCppSymbolScanner().ScanUnresolvedSymbolRefs(context.Background(), dir)
			if err != nil {
				t.Fatal(err)
			}
			if want := []symreach.SymbolReference{{Symbol: "ns::real::go", ModulePath: "a.cpp", Line: 3}}; !reflect.DeepEqual(refs, want) {
				t.Fatalf("refs = %v, want %v", refs, want)
			}
			want := []symreach.UnresolvedReference{{Member: "close", Reason: symreach.UnresolvedChainedMember, ModulePath: "a.cpp", Line: 3}}
			if !reflect.DeepEqual(unresolved, want) {
				t.Fatalf("unresolved = %+v, want %+v", unresolved, want)
			}
		})
	}
}

// A continued literal must preserve the location of resolved references too.
func TestCppResolvedReferenceLineAfterContinuedLiteral(t *testing.T) {
	for name, body := range map[string]string{
		"LF":   "const char *s = \"ab\\\ncd\";\n#include <algorithm>\nvoid f(int *a) { std::random_shuffle(a, a); }\n",
		"CRLF": "const char *s = \"ab\\\r\ncd\";\r\n#include <algorithm>\r\nvoid f(int *a) { std::random_shuffle(a, a); }\r\n",
	} {
		t.Run(name, func(t *testing.T) {
			dir := writeCppTree(t, map[string]string{"a.cpp": body})
			located, _, err := NewCppSymbolScanner().ScanUnresolvedSymbolRefs(context.Background(), dir)
			if err != nil {
				t.Fatal(err)
			}
			var lines []int
			for _, ref := range located {
				if ref.Symbol == "std::random_shuffle" {
					lines = append(lines, ref.Line)
				}
			}
			if !reflect.DeepEqual(lines, []int{4}) {
				t.Fatalf("std::random_shuffle lines = %v, want [4]; located = %+v", lines, located)
			}
		})
	}
}

func TestCppDirectiveContinuedLiteralKeepsTemplateReference(t *testing.T) {
	for _, newline := range []string{"\n", "\r\n"} {
		body := "#define LOG_MAX(T) printf(\"max:\\" + newline + "%d\", (int)std::numeric_limits<T>::max())" + newline
		dir := writeCppTree(t, map[string]string{"a.cpp": body})
		refs, _, err := NewCppSymbolScanner().ScanUnresolvedSymbolRefs(context.Background(), dir)
		if err != nil {
			t.Fatal(err)
		}
		found := false
		for _, ref := range refs {
			if ref.Symbol == "std::numeric_limits::max" && ref.Line == 2 {
				found = true
			}
		}
		if !found {
			t.Fatalf("refs = %+v, want std::numeric_limits::max on line 2", refs)
		}
	}
}
