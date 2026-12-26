package srcimports

import (
	"fmt"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// A tree of generated names must not fill the memory with records. The scan keeps what it has and says that it is
// partial.
func TestCppScanKeepsABoundedNumberOfRecords(t *testing.T) {
	for name, call := range map[string]string{"qualified": "  lib::f%d();\n", "unqualified": "  f%d(x);\n"} {
		t.Run(name, func(t *testing.T) {
			var body strings.Builder
			body.WriteString("void run(int x) {\n")
			for i := range 12 {
				fmt.Fprintf(&body, call, i)
			}
			body.WriteString("}\n")
			root := t.TempDir()
			writeFile(t, filepath.Join(root, "a.cc"), body.String())

			for limit, want := range map[int]int{5: 5, 12: 12, 100: 12} {
				scanner := NewCppSymbolScanner()
				scanner.maxRecords = limit
				refs, unresolved, complete, err := scanner.ScanSymbolRefsWithCoverage(t.Context(), root)
				if err != nil {
					t.Fatal(err)
				}
				got := len(refs)
				if name == "unqualified" {
					got = len(unresolved)
				}
				if got != want || complete != (limit >= 12) {
					t.Fatalf("limit %d: %d records, complete = %t, want %d records", limit, got, complete, want)
				}
			}
		})
	}
}

// The scan reads calls through a variable after the qualified calls, so an earlier line can come later.
func TestCppScanMovesAKeptRecordAtTheLimit(t *testing.T) {
	root := t.TempDir()
	writeFile(t, filepath.Join(root, "a.cc"), "using T = lib::T;\nvoid f() {\n  T s;\n  s.go();\n  lib::T::go();\n}\n")
	scanner := NewCppSymbolScanner()
	scanner.maxRecords = 1
	refs, _, _, err := scanner.ScanSymbolRefsWithCoverage(t.Context(), root)
	if err != nil || len(refs) != 1 || refs[0].Symbol != "lib::T::go" || refs[0].Line != 4 {
		t.Fatalf("references = %+v, %v, want lib::T::go at line 4", refs, err)
	}
}

// Each file can open other namespaces, and the scan keeps every distinct list. A list over the limit drops only the
// unqualified calls of its file.
func TestCppScanKeepsABoundedAmountOfNamespaces(t *testing.T) {
	root := t.TempDir()
	for _, name := range []string{"a", "b", "c"} {
		writeFile(t, filepath.Join(root, name+".cc"), "using namespace "+name+strings.Repeat("n", 99)+";\nvoid f(int x) { "+name+"(x); lib::"+name+"(); }\n")
	}
	for limit, want := range map[int]int{300: 3, 299: 2, 99: 0} {
		scanner := NewCppSymbolScanner()
		scanner.maxNamespaceBytes = limit
		refs, unresolved, complete, err := scanner.ScanSymbolRefsWithCoverage(t.Context(), root)
		if err != nil || len(refs) != 3 || len(unresolved) != want || complete != (want == 3) {
			t.Fatalf("limit %d: %d references, %d unresolved, complete = %t, %v, want %d unresolved", limit, len(refs), len(unresolved), complete, err, want)
		}
	}
}

// An alias or a nested namespace puts its whole text into every name that uses it. Each tree is about 100 KB of
// source and built 300 MB or more of names.
func TestCppScanDoesNotMultiplyLongNames(t *testing.T) {
	long := strings.Repeat("x::", 10_000) + "y"
	repeat := func(format string) string {
		var b strings.Builder
		for i := range 5_000 {
			fmt.Fprintf(&b, format, i)
		}
		return b.String()
	}
	for name, body := range map[string]string{
		"alias":        "namespace a = " + long + ";\nvoid f() {" + repeat("a::f%d();") + "}\n",
		"type":         "using T = " + long + ";\nvoid f() { T s;" + repeat("s.f%d();") + "}\n",
		"declarations": "using T = " + long + ";\nvoid f() {" + repeat("T s%d;") + "}\n",
		"directives":   "namespace a = " + long + ";\n" + repeat("using namespace a::n%d;\n") + "void f() { g(); }\n",
		"nesting": "namespace q = z;\n" + strings.Repeat("namespace "+strings.Repeat("n", 100)+" {", 200) +
			repeat("namespace b%d {}") + strings.Repeat("}", 200),
	} {
		t.Run(name, func(t *testing.T) {
			root := t.TempDir()
			writeFile(t, filepath.Join(root, "a.cc"), body)
			var before, after runtime.MemStats
			runtime.ReadMemStats(&before)
			_, _, complete, err := NewCppSymbolScanner().ScanSymbolRefsWithCoverage(t.Context(), root)
			runtime.ReadMemStats(&after)
			if err != nil || complete {
				t.Fatalf("complete = %t, %v, want a partial scan", complete, err)
			}
			if allocated := (after.TotalAlloc - before.TotalAlloc) >> 20; allocated > 100 {
				t.Fatalf("the scan allocated %d MiB", allocated)
			}
		})
	}
}

// Names of ordinary length resolve as before, up to the limit.
func TestCppNamesUpToTheLimitResolve(t *testing.T) {
	for size, resolves := range map[int]bool{cppMaxName: true, cppMaxName + 1: false} {
		target := strings.Repeat("n", size-len("::f"))
		root := t.TempDir()
		writeFile(t, filepath.Join(root, "a.cc"), "namespace a = "+target+";\nvoid g() { a::f(); lib::f(); }\n")
		refs, _, complete, err := NewCppSymbolScanner().ScanSymbolRefsWithCoverage(t.Context(), root)
		if err != nil || complete != resolves || (len(refs) == 2) != resolves {
			t.Fatalf("a name of %d bytes: %d references, complete = %t, %v", size, len(refs), complete, err)
		}
	}
}
