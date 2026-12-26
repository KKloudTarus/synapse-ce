package srcimports

import (
	"context"
	"strings"
	"testing"
	"time"
)

func cppSymbolRefsForTest(t *testing.T, body string) []string {
	t.Helper()
	refs, err := NewCppSymbolScanner().ScanSymbolRefs(context.Background(), writeTemp(t, "a.cpp", body))
	if err != nil {
		t.Fatal(err)
	}
	return refs
}

func rustSymbolQualifiedForTest(t *testing.T, body string) []string {
	t.Helper()
	idx, err := NewRustSymbolScanner().ScanSymbols(context.Background(), writeTemp(t, "a.rs", body))
	if err != nil {
		t.Fatal(err)
	}
	return idx.Qualified
}

func dotNetSymbolRefsForTest(t *testing.T, body string) []string {
	t.Helper()
	refs, err := NewDotNetSymbolScanner().ScanSymbolRefs(context.Background(), writeTemp(t, "a.cs", body))
	if err != nil {
		t.Fatal(err)
	}
	return refs
}

func dotNetImportedForTest(t *testing.T, files map[string]string) map[string]bool {
	t.Helper()
	dir := t.TempDir()
	for name, body := range files {
		writeDotNetFile(t, dir, name, body)
	}
	graph, err := NewDotNetScanner().ScanImports(context.Background(), dir)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]bool{}
	for _, pkg := range graph.ImportedPackages {
		out[pkg] = true
	}
	return out
}

func rustImportedForTest(t *testing.T, body string) map[string]bool {
	t.Helper()
	dir := t.TempDir()
	writeFile(t, dir+"/Cargo.toml", "[package]\nname = \"app\"\n")
	writeFile(t, dir+"/src/main.rs", body)
	graph, err := NewRustScanner().ScanImports(context.Background(), dir)
	if err != nil {
		t.Fatal(err)
	}
	return imported(graph)
}

func TestCppCommentStrippingKeepsCodeAfterCommentMarkers(t *testing.T) {
	for _, tc := range []struct {
		name string
		body string
		want []string
		bad  []string
	}{
		{
			name: "url inside block comment before code",
			body: "/* see http://zlib.net */\nvoid f() { curl::easy::perform(1); }\n",
			want: []string{"curl::easy::perform"},
		},
		{
			name: "block opener inside line comment",
			body: "// /* not a block comment\nvoid f() { curl::easy::post(1); }\n",
			want: []string{"curl::easy::post"},
		},
		{
			name: "line marker inside block comment",
			body: "/* // not a line comment */\nvoid f() { curl::easy::get(1); }\n",
			want: []string{"curl::easy::get"},
		},
		{
			name: "both markers inside string literals",
			body: "void f() { const char* a = \"/*\"; const char* b = \"//\"; curl::easy::init(1); }\n",
			want: []string{"curl::easy::init"},
		},
		{
			name: "both markers inside raw string literal",
			body: "void f() { auto s = R\"(/* //)\"; curl::easy::perform(1); }\n",
			want: []string{"curl::easy::perform"},
		},
		{
			name: "both markers inside raw string after embedded quote",
			body: "void f() { auto s = R\"(a \" /* // b)\"; curl::easy::perform(1); }\n",
			want: []string{"curl::easy::perform"},
		},
		{
			name: "comment markers in char literals",
			body: "void f() { char a = '/'; char b = '*'; char q = '\"'; curl::easy::perform(1); }\n",
			want: []string{"curl::easy::perform"},
		},
		{
			name: "commented references stay out",
			body: "/* curl::easy::reset(1) */\n// curl::easy::abort(1)\nvoid f() { curl::easy::perform(1); }\n",
			want: []string{"curl::easy::perform"},
			bad:  []string{"curl::easy::reset", "curl::easy::abort"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			refs := cppSymbolRefsForTest(t, tc.body)
			for _, want := range tc.want {
				if !contains(refs, want) {
					t.Errorf("missing %q in %v", want, refs)
				}
			}
			for _, bad := range tc.bad {
				if contains(refs, bad) {
					t.Errorf("commented reference %q reported in %v", bad, refs)
				}
			}
		})
	}
}

func TestCppCommentStrippingKeepsLineNumbers(t *testing.T) {
	body := "/*\n * licence text\n * see http://zlib.net */\nvoid f() { missing_call(1); }\n"
	_, unresolved, err := NewCppSymbolScanner().ScanUnresolvedSymbolRefs(context.Background(), writeTemp(t, "a.cpp", body))
	if err != nil {
		t.Fatal(err)
	}
	if len(unresolved) != 1 || unresolved[0].Member != "missing_call" || unresolved[0].Line != 4 {
		t.Errorf("unresolved = %+v, want missing_call on line 4", unresolved)
	}
}

func TestRustCommentStrippingKeepsCodeAfterCommentMarkers(t *testing.T) {
	for _, tc := range []struct {
		name string
		body string
		want []string
		bad  []string
	}{
		{
			name: "url inside block comment before code",
			body: "/* see http://zlib.net */\nfn f() { time::at(0); }\n",
			want: []string{"time::at"},
		},
		{
			name: "block opener inside line comment",
			body: "// /* not a block comment\nfn f() { time::at(0); }\n",
			want: []string{"time::at"},
		},
		{
			name: "line marker inside block comment",
			body: "/* // not a line comment */\nfn f() { time::at(0); }\n",
			want: []string{"time::at"},
		},
		{
			name: "both markers inside string literals",
			body: "fn f() { let s = \"/* //\"; time::at(0); }\n",
			want: []string{"time::at"},
		},
		{
			name: "both markers inside raw string literal",
			body: "fn f() { let s = r#\"/* //\"#; time::at(0); }\n",
			want: []string{"time::at"},
		},
		{
			name: "line marker inside raw string after an embedded quote",
			body: "fn f() { let s = r#\"a\"//b\"#; time::at(0); }\n",
			want: []string{"time::at"},
		},
		{
			name: "block opener inside a string literal that spans lines",
			body: "fn f() {\n    let s = \"first line\nsecond /* not a comment\";\n    time::at(0);\n}\n",
			want: []string{"time::at"},
		},
		{
			name: "nested block comments",
			body: "/* outer /* inner */ ignored::call(0); */\nfn f() { kept::call(1); }\n",
			want: []string{"kept::call"},
			bad:  []string{"ignored::call"},
		},
		{
			name: "nested block comments with url",
			body: "/* outer /* inner */ see http://zlib.net ignored::call(0); */\nfn f() { kept::call(1); }\n",
			want: []string{"kept::call"},
			bad:  []string{"ignored::call"},
		},
		{
			name: "lifetimes and char literals",
			body: "fn f<'a>(s: &'a str) -> char { let q = '\"'; let slash = '/'; time::at(0); }\n",
			want: []string{"time::at"},
		},
		{
			name: "commented references stay out",
			body: "/* time::reset(0); */\n// time::abort(0);\nfn f() { time::at(0); }\n",
			want: []string{"time::at"},
			bad:  []string{"time::reset", "time::abort"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			refs := rustSymbolQualifiedForTest(t, tc.body)
			for _, want := range tc.want {
				if !contains(refs, want) {
					t.Errorf("missing %q in %v", want, refs)
				}
			}
			for _, bad := range tc.bad {
				if contains(refs, bad) {
					t.Errorf("commented reference %q reported in %v", bad, refs)
				}
			}
		})
	}
}

func TestDotNetCommentStrippingKeepsCodeAfterCommentMarkers(t *testing.T) {
	for _, tc := range []struct {
		name string
		body string
		want []string
		bad  []string
	}{
		{
			name: "url inside block comment before code",
			body: "/* see http://zlib.net */\nSystem.IO.File.ReadAllText(p);\n",
			want: []string{"System.IO.File.ReadAllText"},
		},
		{
			name: "block opener inside line comment",
			body: "// /* not a block comment\nSystem.IO.File.ReadAllText(p);\n",
			want: []string{"System.IO.File.ReadAllText"},
		},
		{
			name: "line marker inside block comment",
			body: "/* // not a line comment */\nSystem.IO.File.ReadAllText(p);\n",
			want: []string{"System.IO.File.ReadAllText"},
		},
		{
			name: "both markers inside string literals",
			body: "var s = \"/* //\"; System.IO.File.ReadAllText(p);\n",
			want: []string{"System.IO.File.ReadAllText"},
		},
		{
			name: "both markers inside verbatim string",
			body: "var s = @\"/*\n//\"; System.IO.File.ReadAllText(p);\n",
			want: []string{"System.IO.File.ReadAllText"},
		},
		{
			name: "both markers inside interpolated string",
			body: "var s = $\"/* //\"; System.IO.File.ReadAllText(p);\n",
			want: []string{"System.IO.File.ReadAllText"},
		},
		{
			name: "comment markers in char literals",
			body: "char a = '/'; char b = '*'; char q = '\"'; System.IO.File.ReadAllText(p);\n",
			want: []string{"System.IO.File.ReadAllText"},
		},
		{
			name: "commented references stay out",
			body: "/* System.Bad.Reset(p); */\n// System.Bad.Abort(p);\nSystem.IO.File.ReadAllText(p);\n",
			want: []string{"System.IO.File.ReadAllText"},
			bad:  []string{"System.Bad.Reset", "System.Bad.Abort"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			refs := dotNetSymbolRefsForTest(t, tc.body)
			for _, want := range tc.want {
				if !contains(refs, want) {
					t.Errorf("missing %q in %v", want, refs)
				}
			}
			for _, bad := range tc.bad {
				if contains(refs, bad) {
					t.Errorf("commented reference %q reported in %v", bad, refs)
				}
			}
		})
	}
}

func TestDotNetImportScannerStripsComments(t *testing.T) {
	for _, tc := range []struct {
		name string
		body string
		want []string
		bad  []string
	}{
		{
			name: "url inside block comment before using",
			body: "/* see http://zlib.net */ using Newtonsoft.Json;\nclass P {}\n",
			want: []string{"newtonsoft.json"},
		},
		{
			name: "block opener inside line comment",
			body: "// /* not a block comment\nusing Serilog;\nclass P {}\n",
			want: []string{"serilog"},
		},
		{
			name: "line marker inside block comment",
			body: "/* // not a line comment */\nusing Dapper;\nclass P {}\n",
			want: []string{"dapper"},
		},
		{
			name: "block comment reference stays out",
			body: "/* using Ghost.Package; */ using Dapper;\nclass P {}\n",
			want: []string{"dapper"},
			bad:  []string{"ghost.package"},
		},
		{
			name: "comment markers inside string literals",
			body: "var q = '\"'; var b = \"//\"; var c = new Newtonsoft.Json.JsonSerializer();\nclass P {}\n",
			want: []string{"newtonsoft.json.jsonserializer"},
		},
		{
			name: "escaped quote before line marker in string",
			body: "var x = \"\\\"//\"; var c = new Newtonsoft.Json.JsonSerializer();\nclass P {}\n",
			want: []string{"newtonsoft.json.jsonserializer"},
		},
		{
			name: "verbatim string with url",
			body: "var s = @\"http://zlib.net\"; var c = new Newtonsoft.Json.JsonSerializer();\nclass P {}\n",
			want: []string{"newtonsoft.json.jsonserializer"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			refs := dotNetImportedForTest(t, map[string]string{"Program.cs": tc.body})
			for _, want := range tc.want {
				if !refs[want] {
					t.Errorf("missing %q in %v", want, refs)
				}
			}
			for _, bad := range tc.bad {
				if refs[bad] {
					t.Errorf("commented reference %q reported in %v", bad, refs)
				}
			}
		})
	}
}

func TestCommentStrippersPreserveNewlinesAndLength(t *testing.T) {
	for _, tc := range []struct {
		name  string
		strip func(string) string
		body  string
		code  string
	}{
		{
			name:  "cpp",
			strip: stripCppComments,
			body:  "/*\n * see http://zlib.net\n */\nvoid f() { curl::easy::perform(1); }\n",
			code:  "void f() { curl::easy::perform(1); }\n",
		},
		{
			name:  "rust",
			strip: stripRustComments,
			body:  "/* outer /* inner */ see http://zlib.net */\nfn f() { time::at(0); }\n",
			code:  "fn f() { time::at(0); }\n",
		},
		{
			name:  "dotnet",
			strip: stripDotNetComments,
			body:  "/*\n * see http://zlib.net\n */\n// trailing\nSystem.IO.File.ReadAllText(p);\n",
			code:  "System.IO.File.ReadAllText(p);\n",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := tc.strip(tc.body)
			if len(got) != len(tc.body) {
				t.Fatalf("length changed: %d -> %d", len(tc.body), len(got))
			}
			for i := range tc.body {
				if tc.body[i] == '\n' && got[i] != '\n' {
					t.Fatalf("newline at byte %d moved (got %q)", i, got[i])
				}
			}
			if !strings.HasSuffix(got, tc.code) {
				t.Fatalf("code after comment not preserved at the same offsets: %q", got)
			}
		})
	}
}

// Comment stripping must stay linear on adversarial input: unterminated block comments, nested openers,
// repeated string/character openers and raw-string prefixes.
func TestCommentStrippersAdversarialInputStaysLinear(t *testing.T) {
	const size = 2 << 20
	for _, tc := range []struct {
		name  string
		unit  string
		strip func(string) string
	}{
		{"cpp block comment", "/* /* ", stripCppComments},
		{"cpp raw string openers", `R"(`, stripCppComments},
		{"rust nested block comment", "/* /* ", stripRustComments},
		{"rust char unicode attempt", `'\u{`, stripRustComments},
		{"dotnet verbatim string openers", `@"`, stripDotNetComments},
	} {
		t.Run(tc.name, func(t *testing.T) {
			body := strings.Repeat(tc.unit, size/len(tc.unit))
			start := time.Now()
			out := tc.strip(body)
			if elapsed := time.Since(start); elapsed > 5*time.Second {
				t.Fatalf("stripping %d bytes took %s, want well under 5s", len(body), elapsed)
			}
			if len(out) != len(body) {
				t.Fatalf("stripping changed the length: %d, want %d", len(out), len(body))
			}
		})
	}
}

func TestRustImportScannerStripsComments(t *testing.T) {
	for _, tc := range []struct {
		name string
		body string
		want []string
		bad  []string
	}{
		{
			name: "url inside block comment before use",
			body: "/* see http://zlib.net */\nuse serde::Serialize;\n",
			want: []string{"serde"},
		},
		{
			name: "commented reference in block comment stays out",
			body: "/* use ghost::Thing; */\nuse serde::Serialize;\n",
			want: []string{"serde"},
			bad:  []string{"ghost"},
		},
		{
			name: "comment markers inside string literals after char quote",
			body: "fn main() { let q = '\"'; let b = \"//\"; } use serde::Serialize;\n",
			want: []string{"serde"},
		},
		{
			name: "comment markers inside raw string literal",
			body: "fn main() { let q = r#\"a\"/*b\"#; } use serde::Serialize;\n",
			want: []string{"serde"},
		},
		{
			name: "nested block comment with url",
			body: "/* outer /* inner */ see http://zlib.net */\nuse serde::Serialize;\n",
			want: []string{"serde"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			refs := rustImportedForTest(t, tc.body)
			for _, want := range tc.want {
				if !refs[want] {
					t.Errorf("missing %q in %v", want, refs)
				}
			}
			for _, bad := range tc.bad {
				if refs[bad] {
					t.Errorf("commented reference %q reported in %v", bad, refs)
				}
			}
		})
	}
}

func TestDotNetVBCommentDoesNotHideFollowingImports(t *testing.T) {
	for _, name := range []string{"Code.vb", "obj/Debug/Generated.vb"} {
		t.Run(name, func(t *testing.T) {
			got := dotNetImportedForTest(t, map[string]string{"Placeholder.cs": "class Placeholder {}\n", name: "' /*\r\nImports Newtonsoft.Json\r\n"})
			if !got["newtonsoft.json"] {
				t.Fatalf("import after VB comment was lost: %v", got)
			}
		})
	}
}

func TestDotNetVBSymbolAfterComment(t *testing.T) {
	dir := writeTemp(t, "Code.vb", "' /*\nSystem.IO.File.ReadAllText(path)\n")
	got, err := NewDotNetSymbolScanner().ScanSymbolRefs(context.Background(), dir)
	if err != nil {
		t.Fatal(err)
	}
	if !contains(got, "System.IO.File.ReadAllText") {
		t.Fatalf("symbol after VB comment was lost: %v", got)
	}
}

func TestDotNetVBCommentPreservesStringsAndLines(t *testing.T) {
	input := "Dim s = \"a\"\"'b\" ' System.Fake.Call()\r\nImports Real.Package\r\n"
	got := stripDotNetSourceComments("a.VB", input)
	if len(got) != len(input) || strings.Count(got, "\n") != strings.Count(input, "\n") {
		t.Fatalf("comment stripping moved source offsets: %q", got)
	}
	if !strings.Contains(got, "Dim s = \"a\"\"'b\"") || strings.Contains(got, "System.Fake.Call") || !strings.Contains(got, "Imports Real.Package") {
		t.Fatalf("incorrect VB comment stripping: %q", got)
	}
}
func TestCSharpRawStringPreservesFollowingCode(t *testing.T) {
	for _, delim := range []string{`"""`, `""""`} {
		body := "class C { const string s = " + delim + "\n/*\n" + delim + "; void F() { Newtonsoft.Json.JsonConvert.SerializeObject(1); } }"
		if got := stripDotNetComments(body + "// end"); got != body+"      " {
			t.Fatalf("raw string changed code or hid trailing comment: %q", got)
		}
	}
}
