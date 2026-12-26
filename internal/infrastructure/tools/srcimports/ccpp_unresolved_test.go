package srcimports

import (
	"context"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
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

func refSymbols(refs []symreach.SymbolReference) []string {
	symbols := make([]string, 0, len(refs))
	for _, ref := range refs {
		symbols = append(symbols, ref.Symbol)
	}
	return symbols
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
			want: []symreach.UnresolvedReference{
				{Member: "close", Reason: symreach.UnresolvedUnknownReceiver, ModulePath: "a.cpp", Line: 3},
				{Member: "make", Reason: symreach.UnresolvedUnqualifiedCall, ModulePath: "a.cpp", Line: 2},
			},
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
			name: "element of a container",
			body: "void f(std::vector<Local> v) {\n  v[0].stop();\n  a.b[1].start();\n}\n",
			want: []symreach.UnresolvedReference{
				{Member: "start", Reason: symreach.UnresolvedChainedMember, ModulePath: "a.cpp", Line: 3},
				{Member: "stop", Reason: symreach.UnresolvedUnknownReceiver, ModulePath: "a.cpp", Line: 2},
			},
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
			if tc.ref != "" && !contains(refSymbols(refs), tc.ref) {
				t.Fatalf("refs = %v, want %s", refs, tc.ref)
			}
		})
	}
}

// One unresolved call repeated across files is reported once, at its first location in path and line order,
// so the result does not depend on the walk.
func TestCppScannerUnresolvedIsDeduplicatedAndOrderFree(t *testing.T) {
	files := map[string]string{
		"src/b.cpp": "void g() {\n  auto s = make();\n  s.close();\n  tls::init();\n}\n",
		"src/a.cpp": "\n\nvoid f() {\n  auto s = make();\n  s.close();\n  tls::init();\n  tls::init();\n}\n",
	}
	dir := writeCppTree(t, files)
	refs, got, err := NewCppSymbolScanner().ScanUnresolvedSymbolRefs(context.Background(), dir)
	if err != nil {
		t.Fatal(err)
	}
	if want := []symreach.SymbolReference{{Symbol: "tls::init", ModulePath: "src/a.cpp", Line: 6}}; !reflect.DeepEqual(refs, want) {
		t.Fatalf("refs = %+v, want %+v", refs, want)
	}
	want := []symreach.UnresolvedReference{
		{Member: "close", Reason: symreach.UnresolvedUnknownReceiver, ModulePath: "src/a.cpp", Line: 5},
		{Member: "make", Reason: symreach.UnresolvedUnqualifiedCall, ModulePath: "src/a.cpp", Line: 4},
	}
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
	if !reflect.DeepEqual(plain, refSymbols(withUnresolved)) {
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

// An unqualified call to a name the file does not explain is unresolved: the source names no library for it.
// A name the file declares, defines or shadows is not such a call.
func TestCppScannerUnqualifiedCalls(t *testing.T) {
	longHead := "#include <zlib.h>\n/*" + strings.Repeat(" note", 200) + " */\n"
	for _, tc := range []struct {
		name string
		body string
		want []string
	}{
		{"header function", "#include <zlib.h>\nint d(z_stream *s) { return deflateEnd(s); }\n", []string{"deflateEnd"}},
		{"first function after a long preamble", longHead + "int d(z_stream *s) { return deflateEnd(s); }\n", []string{"deflateEnd"}},
		{"after a cast", "void d(z_stream *s) { (void)deflateEnd(s); }\n", []string{"deflateEnd"}},
		{"after a condition", "void d(z_stream *s) { if (s) deflateEnd(s); }\n", []string{"deflateEnd"}},
		{"after a label", "void d(int n) { switch (n) { case 1: deflateEnd(0); } }\n", []string{"deflateEnd"}},
		{"after a logical and", "int d(z_stream *s) { return s && deflateEnd(s); }\n", []string{"deflateEnd"}},
		{"after a preprocessor line", "void d(z_stream *s) {\n#ifdef HAVE_Z\n  deflateEnd(s);\n#endif\n  inflateEnd(s);\n}\n", []string{"deflateEnd", "inflateEnd"}},
		{"after a continued preprocessor line", "void d(z_stream *s) {\n#if A && \\\n    B\n  deflateEnd(s);\n#endif\n}\n", []string{"deflateEnd"}},
		{"after a continued preprocessor line with CRLF", "void d(z_stream *s) {\r\n#if A && \\\r\n    B\r\n  deflateEnd(s);\r\n#endif\r\n}\r\n", []string{"deflateEnd"}},
		{"after a member and a logical and", "int d(z_stream *s) { return s->state && deflateEnd(s); }\n", []string{"deflateEnd"}},
		{"statement with a logical and", "void d(z_stream *s) { ok && deflateEnd(s); }\n", []string{"deflateEnd"}},
		{"product with a member", "int d(z_stream *s) { return s->n * deflateEnd(s); }\n", []string{"deflateEnd"}},
		{"operand of a bitwise and", "int d(z_stream *s) { return mask & deflateEnd(s); }\n", []string{"deflateEnd"}},
		{"bitwise use beside a plain call", "int d(z_stream *s) { int c = mask & crc32(0, s, 1); return crc32(1, s, 2); }\n", []string{"crc32"}},
		{"product beside a plain call", "int d(int n, char *s) { if (n * strlen(s)) return 1; return strlen(s); }\n", []string{"strlen"}},
		{"after a preprocessor line ending in a word", "void d() {\n#if OPENSSL_VERSION_NUMBER < 0x10100000L\n  OPENSSL_config(NULL);\n#endif\n}\n", []string{"OPENSSL_config"}},
		{"operand in a macro body", "#define VALID(s) (ok && deflateEnd(s))\nvoid d(z_stream *s) { deflateEnd(s); }\n", []string{"deflateEnd"}},
		{"class inside a function body", "void d() { struct L { L(); int go() { return deflateEnd(0); } }; }\n", []string{"deflateEnd"}},
		{"lambda passed to a call", "static int x = each(v, [] { deflateEnd(0); });\n", []string{"deflateEnd"}},
		{"plain block", "void d() { { deflateEnd(0); } }\n", []string{"deflateEnd"}},
		{"enumerator value", "enum E { a = f(1) };\n", nil},
		{"initializer with a long head", longHead + "int t[sizeof(int)] = {\n  MAKE(1),\n};\n", nil},
		{"macro from a header keeps its source name", "void d(z_stream *s) { deflateInit(s, 1); }\n", []string{"deflateInit"}},
		{"defined in the file", "static int deflateEnd(z_stream *s) { return 0; }\nint d(z_stream *s) { return deflateEnd(s); }\n", nil},
		{"defined with a template return type", "std::vector<int> deflateEnd(int n) { }\nvoid d() { deflateEnd(1); }\n", nil},
		{"defined in an earlier namespace block", "namespace a { std::vector<int> deflateEnd(int n) { } }\nnamespace a { void d() { deflateEnd(1); } }\n", nil},
		{"rvalue reference variable", "void d() { Local&& deflateEnd(1); deflateEnd(2); }\n", nil},
		{"pointer declared in the body", "void d() { Local *deflateEnd(0); deflateEnd(2); }\n", nil},
		{"loop variable", "void d() { for (z_iter deflateEnd(0); ; ) { } }\n", nil},
		{"class with a long head", "/*" + strings.Repeat(" note", 200) + " */\nclass S ATTR(1) { public: S(int n); S(); };\n", nil},
		{"namespace with an attribute", "namespace n VISIBLE(default) {\nMODULE(name);\n}\n", nil},
		{"declared in the file", "int deflateEnd(z_stream *s);\nint d(z_stream *s) { return deflateEnd(s); }\n", nil},
		{"member defined later in the class", "struct S { int go() { return deflateEnd(); } int deflateEnd(); };\n", nil},
		{"function pointer parameter", "int d(int (*deflateEnd)(void)) { return deflateEnd(); }\n", nil},
		{"function pointer variable", "int (*deflateEnd)(void);\nint d(void) { return deflateEnd(); }\n", nil},
		{"shadowed by a local", "int d(end_fn fn) { end_fn deflateEnd = fn; return deflateEnd(); }\n", nil},
		{"function-like macro", "#define deflateEnd(s) my_end(s)\nint d(z_stream *s) { return deflateEnd(s); }\n", nil},
		{"object-like macro", "#define deflateEnd my_end\nint d(z_stream *s) { return deflateEnd(s); }\n", nil},
		{"address taken", "void d(void) { end_fn fn = deflateEnd; fn(); }\n", nil},
		{"comment and string", "void d(void) { /* deflateEnd(s) */ const char *s = \"deflateEnd(s)\"; }\n", nil},
		{"outside a function", "deflateEnd(1);\nMODULE(name)\n", nil},
		{"keywords and casts to a built-in type", "int d(double x) { if (x) { return int(x) + sizeof(x); } return 0; }\n", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := writeCppTree(t, map[string]string{"a.cpp": tc.body})
			refs, got, err := NewCppSymbolScanner().ScanUnresolvedSymbolRefs(context.Background(), dir)
			if err != nil {
				t.Fatal(err)
			}
			if len(refs) != 0 {
				t.Errorf("refs = %v, want none: an unqualified call names no owner", refs)
			}
			var members []string
			for _, u := range got {
				if u.Reason != symreach.UnresolvedUnqualifiedCall {
					t.Errorf("unexpected reason in %+v", u)
				}
				members = append(members, u.Member)
			}
			if !reflect.DeepEqual(members, tc.want) {
				t.Fatalf("unqualified calls = %v, want %v", members, tc.want)
			}
		})
	}
}

// The same call under different using-directives gives one record each, ordered by the namespace list.
func TestCppUnresolvedRecordsPerNamespaceList(t *testing.T) {
	const curl = "using namespace curl;\nvoid f() { perform(1); }\n"
	const boost = "using namespace boost;\nvoid f() { perform(1); }\n"
	for _, tree := range []map[string]string{{"a.cpp": curl, "b.cpp": boost}, {"a.cpp": boost, "b.cpp": curl}} {
		dir := writeCppTree(t, tree)
		// Repeated because records are collected from a map, whose order changes between scans.
		for range 100 {
			_, got, err := NewCppSymbolScanner().ScanUnresolvedSymbolRefs(context.Background(), dir)
			if err != nil {
				t.Fatal(err)
			}
			var namespaces []string
			for _, u := range got {
				namespaces = append(namespaces, strings.Join(u.Namespaces, ","))
			}
			if want := []string{"boost", "curl"}; !reflect.DeepEqual(namespaces, want) {
				t.Fatalf("namespaces = %v, want %v", namespaces, want)
			}
		}
	}
}

// A record names the line of the call, not of the preprocessor line before it.
func TestCppUnresolvedCallAfterDirectiveLine(t *testing.T) {
	dir := writeCppTree(t, map[string]string{"a.c": "void d() {\n#if OPENSSL_VERSION_NUMBER < 0x10100000L\n  OPENSSL_config(NULL);\n#endif\n}\n"})
	_, got, err := NewCppSymbolScanner().ScanUnresolvedSymbolRefs(context.Background(), dir)
	if err != nil {
		t.Fatal(err)
	}
	want := []symreach.UnresolvedReference{{Member: "OPENSSL_config", Reason: symreach.UnresolvedUnqualifiedCall, ModulePath: "a.c", Line: 3}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("unresolved = %+v, want %+v", got, want)
	}
}

// Each call is passed to miss once, whether or not the file has a using-directive.
func TestCppUnresolvedCallIsReportedOnce(t *testing.T) {
	const calls = "void f() {\n  g(1);\n  (void)g(2);\n  if (m & g(3)) g(4);\n}\n"
	for _, prefix := range []string{"", "using namespace std;\n"} {
		seen := map[int]int{}
		cppFileRefs(prefix+calls, func(string, int) {}, func(member, _ string, _ []string, pos int) {
			if member == "g" {
				seen[pos]++
			}
		})
		if len(seen) != 4 {
			t.Errorf("%q: %d calls reported, want 4", prefix, len(seen))
		}
		for pos, n := range seen {
			if n != 1 {
				t.Errorf("%q: the call at offset %d was reported %d times", prefix, pos, n)
			}
		}
	}
}

// Records must not keep the scanned text in memory, and many opened namespaces must not be joined per call.
func TestCppUnresolvedRecordsStaySmall(t *testing.T) {
	const files, size = 8, 1 << 20
	tree := map[string]string{}
	for i := 0; i < files; i++ {
		tree[fmt.Sprintf("f%d.cpp", i)] = fmt.Sprintf("using namespace std;\nvoid f() { g%d(1); }\n", i) + strings.Repeat("\n", size)
	}
	dir := writeCppTree(t, tree)
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	_, got, err := NewCppSymbolScanner().ScanUnresolvedSymbolRefs(context.Background(), dir)
	runtime.GC()
	runtime.ReadMemStats(&after)
	if err != nil || len(got) != files {
		t.Fatalf("%d records, error %v", len(got), err)
	}
	if held := int64(after.HeapAlloc) - int64(before.HeapAlloc); held > size {
		t.Errorf("%d records keep %d bytes", files, held)
	}
	runtime.KeepAlive(got)
	runtime.KeepAlive(tree)

	var b strings.Builder
	for i := 0; i < 8000; i++ {
		fmt.Fprintf(&b, "using namespace n%d;\n", i)
	}
	b.WriteString("void f() {\n")
	for i := 0; i < 16000; i++ {
		fmt.Fprintf(&b, "g%d();\n", i)
	}
	b.WriteString("}\n")
	dir = writeCppTree(t, map[string]string{"a.cpp": b.String()})
	runtime.ReadMemStats(&before)
	if _, _, err := NewCppSymbolScanner().ScanUnresolvedSymbolRefs(context.Background(), dir); err != nil {
		t.Fatal(err)
	}
	runtime.ReadMemStats(&after)
	if used := after.TotalAlloc - before.TotalAlloc; used > 256<<20 {
		t.Errorf("scanning %d bytes allocated %d MiB", b.Len(), used>>20)
	}
}

// With a using-directive in the file the same call keeps the using-namespace reason, also after a cast.
func TestCppScannerCastCallUnderUsingDirective(t *testing.T) {
	dir := writeCppTree(t, map[string]string{"a.cpp": "using namespace curl;\nvoid f(void* h) {\n  (void)perform(h);\n}\n"})
	_, got, err := NewCppSymbolScanner().ScanUnresolvedSymbolRefs(context.Background(), dir)
	if err != nil {
		t.Fatal(err)
	}
	want := []symreach.UnresolvedReference{{Member: "perform", Namespaces: []string{"curl"}, Reason: symreach.UnresolvedUsingNamespace, ModulePath: "a.cpp", Line: 3}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("unresolved = %+v, want %+v", got, want)
	}
}

// A call that a partial scan did not see may still be there, so the scanner says when it left a file out.
func TestCppScanSaysWhetherItReadEveryFile(t *testing.T) {
	for _, tc := range []struct {
		name, file, body string
		complete         bool
	}{
		{"parser limit", "b.cpp", strings.Repeat("{", cppMaxNesting+1) + strings.Repeat("}", cppMaxNesting+1), false},
		{"every file", "b.cpp", "int b;\n", true},
		{"a file of another language", "b.py", "\xe9", true},
		{"not UTF-8", "b.cpp", "// caf\xe9\nint b;\n", false},
		{"too large", "b.cpp", strings.Repeat("//\n", int(defaultScanLimits().maxFileBytes)/3+1), false},
		{"in an excluded directory", "out/b.cpp", "int b;\n", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			for name, body := range map[string]string{"a.cpp": "void f() { auto p = make(); p.close(); }\n", tc.file: tc.body} {
				path := filepath.Join(dir, filepath.FromSlash(name))
				if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			_, unresolved, complete, err := NewCppSymbolScanner().ScanSymbolRefsWithCoverage(context.Background(), dir)
			if err != nil || complete != tc.complete || len(unresolved) == 0 {
				t.Fatalf("complete = %v, want %v (%d unresolved, err %v)", complete, tc.complete, len(unresolved), err)
			}
		})
	}
}

// The walk stops at the nesting bound. A call after it stays visible as unresolved.
func TestCppCallsAfterTheNestingBoundStayUnresolved(t *testing.T) {
	deep := strings.Repeat("{", cppMaxNesting) + strings.Repeat("}", cppMaxNesting)
	misses := map[string]string{}
	const calls = " int r = deflateEnd(0); z.close(); return crc32(0); }\nint inflateEnd(z_stream *s);\nstatic int adler32(int s) { return s; }\nint * adler32(int);\nBox<int> inflateEnd(int);\n"
	complete := cppFileRefs("void f() { "+deep+calls, func(string, int) {}, func(member, reason string, _ []string, _ int) {
		misses[member] = reason
	})
	want := map[string]string{"deflateEnd": symreach.UnresolvedUnqualifiedCall, "crc32": symreach.UnresolvedUnqualifiedCall, "close": symreach.UnresolvedUnknownReceiver}
	if complete || !maps.Equal(misses, want) {
		t.Fatalf("complete=%t misses=%v, want a partial scan with %v", complete, misses, want)
	}
}

func TestCppUsingCallAfterTheNestingBoundStaysUnresolved(t *testing.T) {
	deep := strings.Repeat("{", cppMaxNesting) + strings.Repeat("}", cppMaxNesting)
	body := "using lib::process;\nvoid f() { " + deep + " process(0); }\nint process(int);\nint process(int n) { return n; }\n"
	misses := map[string]string{}
	count := 0
	complete := cppFileRefs(body, func(string, int) {}, func(member, reason string, _ []string, _ int) {
		misses[member] = reason
		count++
	})
	want := map[string]string{"process": symreach.UnresolvedUnqualifiedCall}
	if complete || count != 1 || !maps.Equal(misses, want) {
		t.Fatalf("complete=%t misses=%v, want a partial scan with %v", complete, misses, want)
	}
}

func TestCppCallsAfterNestingBoundAcrossScopes(t *testing.T) {
	deep := strings.Repeat("{", cppMaxNesting) + strings.Repeat("}", cppMaxNesting)
	body := "namespace n { void first() { " + deep + " mask * firstCall(); } int * prototype(int); Box<int> other(int); auto v = initializer(); void next() { mask * secondCall(); } }"
	misses := map[string]string{}
	cppFileRefs(body, func(string, int) {}, func(member, reason string, _ []string, _ int) { misses[member] = reason })
	for _, name := range []string{"firstCall", "initializer", "secondCall"} {
		if misses[name] != symreach.UnresolvedUnqualifiedCall {
			t.Errorf("missing %s: %v", name, misses)
		}
	}
	for _, name := range []string{"prototype", "other"} {
		if _, ok := misses[name]; ok {
			t.Errorf("prototype %s reported: %v", name, misses)
		}
	}
}
