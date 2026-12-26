package srcimports

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strconv"
	"strings"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/usecase/symreach"
)

// maskNamedCallArgumentsSink keeps the masking result alive so the allocation check cannot be optimised away.
var maskNamedCallArgumentsSink string

// TestMaskNamedCallArgumentsSkipsParenthesisFreeInput pins that a masked file with no "(" is returned
// unchanged without copying it. Such a body can hold no parenthesised dynamic-dispatch argument to blank.
func TestMaskNamedCallArgumentsSkipsParenthesisFreeInput(t *testing.T) {
	body := maskRubySource(`# Foo::Bar.baz is a comment
def ready?; end
def bang!; end
obj = Foo::Bar.new
message = "Foo::Quoted.method"
ready?
bang!
`)
	if strings.ContainsRune(body, '(') {
		t.Fatalf("fixture must have no parenthesis: %q", body)
	}
	allocs := testing.AllocsPerRun(100, func() {
		maskNamedCallArgumentsSink = maskNamedCallArguments(body, rubyDynamicNames, isRubyIdentByte)
	})
	if allocs != 0 {
		t.Fatalf("masking a parenthesis-free body allocated %v times per run, want 0", allocs)
	}
	if maskNamedCallArgumentsSink != body {
		t.Fatalf("masking changed a parenthesis-free body: %q", maskNamedCallArgumentsSink)
	}
}

type tempSourceFile struct {
	name string
	body string
}

func writeTempTree(t *testing.T, files []tempSourceFile) string {
	t.Helper()
	dir := t.TempDir()
	for _, file := range files {
		if err := os.WriteFile(filepath.Join(dir, file.name), []byte(file.body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

// TestLocalSymbolProvenanceOutputIsPinned fixes the complete ordered output of every Ruby and PHP provenance
// case the curated scanner tests cover, plus multiline, tab, trailing-comment, CRLF and cross-file cases. The
// scan-cost work must not change a single reference or declaration location.
func TestLocalSymbolProvenanceOutputIsPinned(t *testing.T) {
	emptyRefs := []string{}
	emptyLocal := []symreach.SymbolReference{}
	cases := []struct {
		name      string
		files     []tempSourceFile
		scan      func(context.Context, string) ([]string, []symreach.SymbolReference, error)
		wantRefs  []string
		wantLocal []symreach.SymbolReference
	}{
		{
			name: "php existing scanner fixture",
			files: []tempSourceFile{{name: "x.php", body: `<?php
// a comment mentioning Ignored\Class::method should be stripped
# a hash comment mentioning Hashed\Class::method should be stripped
#[Route("/x")]
$h = new \Monolog\Handler\StreamHandler("php://stderr");
\Monolog\Handler\StreamHandler::write($record);
$quoted = "StringOnly\\Class::method()";
$local = foo(); // unqualified -> omitted
`}},
			scan:      NewPHPSymbolScanner().ScanSymbolRefsWithProvenance,
			wantRefs:  []string{`Monolog\Handler\StreamHandler`, `Monolog\Handler\StreamHandler::write`},
			wantLocal: emptyLocal,
		},
		{
			name: "php local provenance fixture",
			files: []tempSourceFile{{name: "main.php", body: `<?php
function beta(): void {}
function local_target(): void {}
// local_target();
local_target();
"local_target();";
$handler = "local_target";
$handler();
call_user_func(local_target);
new ReflectionFunction("local_target");
missing_target();
beta();
`}},
			scan:     NewPHPSymbolScanner().ScanSymbolRefsWithProvenance,
			wantRefs: emptyRefs,
			wantLocal: []symreach.SymbolReference{
				{Symbol: "beta", ModulePath: "main.php", Line: 2},
				{Symbol: "local_target", ModulePath: "main.php", Line: 3},
			},
		},
		{
			name: "php duplicate declarations",
			files: []tempSourceFile{
				{name: "main.php", body: "<?php\nfunction target(): void {}\ntarget();\n"},
				{name: "other.php", body: "<?php\nfunction target(): void {}\n"},
			},
			scan:      NewPHPSymbolScanner().ScanSymbolRefsWithProvenance,
			wantRefs:  emptyRefs,
			wantLocal: emptyLocal,
		},
		{
			name: "php mixed qualified declaration and dynamic",
			files: []tempSourceFile{{name: "main.php", body: `<?php
// Vendor\Commented::run() stripped
$q = "Vendor\Quoted::run()";
#[Route("/x")]
function alpha(): void {}
function beta(): void {}
alpha();
beta ();
$handler = "beta";
$handler();
call_user_func(beta);
\Monolog\Handler\StreamHandler::write($r);
new \Monolog\Handler\StreamHandler("php://stderr");
new ReflectionFunction("alpha");
missing();
`}},
			scan:     NewPHPSymbolScanner().ScanSymbolRefsWithProvenance,
			wantRefs: []string{`Monolog\Handler\StreamHandler`, `Monolog\Handler\StreamHandler::write`},
			wantLocal: []symreach.SymbolReference{
				{Symbol: "alpha", ModulePath: "main.php", Line: 5},
				{Symbol: "beta", ModulePath: "main.php", Line: 6},
			},
		},
		{
			name:      "php multiline tab and trailing comment",
			files:     []tempSourceFile{{name: "multi.php", body: "<?php\n\tfunction spaced_tab(\n\t): void {}\nspaced_tab\n\t();\nspaced_tab(); // trailing comment\n"}},
			scan:      NewPHPSymbolScanner().ScanSymbolRefsWithProvenance,
			wantRefs:  emptyRefs,
			wantLocal: []symreach.SymbolReference{{Symbol: "spaced_tab", ModulePath: "multi.php", Line: 2}},
		},
		{
			name:      "php crlf",
			files:     []tempSourceFile{{name: "crlf.php", body: "<?php\r\nfunction crlf_target(): void {}\r\ncrlf_target();\r\n"}},
			scan:      NewPHPSymbolScanner().ScanSymbolRefsWithProvenance,
			wantRefs:  emptyRefs,
			wantLocal: []symreach.SymbolReference{{Symbol: "crlf_target", ModulePath: "crlf.php", Line: 2}},
		},
		{
			name: "php comments and strings only",
			files: []tempSourceFile{{name: "empty.php", body: `<?php
// Vendor\Commented::run()
$q = "Vendor\Quoted::run()";
`}},
			scan:      NewPHPSymbolScanner().ScanSymbolRefsWithProvenance,
			wantRefs:  emptyRefs,
			wantLocal: emptyLocal,
		},
		{
			name: "ruby existing scanner fixture",
			files: []tempSourceFile{{name: "x.rb", body: `# Foo::Commented.method is a comment
=begin
Foo::Blocked.method should be stripped as a block comment
=end
obj = Foo::Bar.new
Foo::Bar.baz(arg)
message = "Foo::Quoted.method"
plain_call(x)
`}},
			scan:      NewRubySymbolScanner().ScanSymbolRefsWithProvenance,
			wantRefs:  []string{"Foo::Bar", "Foo::Bar#baz"},
			wantLocal: emptyLocal,
		},
		{
			name: "ruby local provenance fixture",
			files: []tempSourceFile{{name: "main.rb", body: `def beta; end
def local_target; end
# local_target
local_target
local_target()
message = "local_target"
send(:local_target)
public_send(local_target)
method(:local_target)
missing_target
beta
`}},
			scan:     NewRubySymbolScanner().ScanSymbolRefsWithProvenance,
			wantRefs: emptyRefs,
			wantLocal: []symreach.SymbolReference{
				{Symbol: "beta", ModulePath: "main.rb", Line: 1},
				{Symbol: "local_target", ModulePath: "main.rb", Line: 2},
			},
		},
		{
			name: "ruby duplicate declarations",
			files: []tempSourceFile{
				{name: "main.rb", body: "def target; end\ntarget\n"},
				{name: "other.rb", body: "def target; end\n"},
			},
			scan:      NewRubySymbolScanner().ScanSymbolRefsWithProvenance,
			wantRefs:  emptyRefs,
			wantLocal: emptyLocal,
		},
		{
			name: "ruby mixed qualified new bare and dynamic",
			files: []tempSourceFile{{name: "main.rb", body: `# Foo::Commented.method
=begin
Foo::Blocked.method
=end
def alpha; end
def ready?
end
def bang!; end
obj = Foo::Bar.new
Foo::Bar.baz(arg)
Foo::Bar.ready?
msg = "Foo::Quoted.method"
alpha()
ready?
bang!
assigned = 1
assigned
`}},
			scan:     NewRubySymbolScanner().ScanSymbolRefsWithProvenance,
			wantRefs: []string{"Foo::Bar", "Foo::Bar#baz", "Foo::Bar#ready?"},
			wantLocal: []symreach.SymbolReference{
				{Symbol: "alpha", ModulePath: "main.rb", Line: 5},
				{Symbol: "bang!", ModulePath: "main.rb", Line: 8},
				{Symbol: "ready?", ModulePath: "main.rb", Line: 6},
			},
		},
		{
			name:     "ruby bare only with punctuation",
			files:    []tempSourceFile{{name: "bare.rb", body: "def ready?\nend\ndef bang!; end\nready?\nbang!\n"}},
			scan:     NewRubySymbolScanner().ScanSymbolRefsWithProvenance,
			wantRefs: emptyRefs,
			wantLocal: []symreach.SymbolReference{
				{Symbol: "bang!", ModulePath: "bare.rb", Line: 3},
				{Symbol: "ready?", ModulePath: "bare.rb", Line: 1},
			},
		},
		{
			name:      "ruby tabs and trailing comment",
			files:     []tempSourceFile{{name: "tabs.rb", body: "\tdef tabbed; end # trailing comment\n\ttabbed\n"}},
			scan:      NewRubySymbolScanner().ScanSymbolRefsWithProvenance,
			wantRefs:  emptyRefs,
			wantLocal: []symreach.SymbolReference{{Symbol: "tabbed", ModulePath: "tabs.rb", Line: 1}},
		},
		{
			name: "ruby cross file declarations and assignments",
			files: []tempSourceFile{
				{name: "a.rb", body: "def only_a; end\nonly_a\n"},
				{name: "b.rb", body: "only_a\n"},
				{name: "c.rb", body: "def dup; end\ndup\n"},
				{name: "d.rb", body: "def dup; end\n"},
				{name: "e.rb", body: "def shared; end\nshared\n"},
				{name: "f.rb", body: "shared = 1\n"},
			},
			scan:      NewRubySymbolScanner().ScanSymbolRefsWithProvenance,
			wantRefs:  emptyRefs,
			wantLocal: []symreach.SymbolReference{{Symbol: "only_a", ModulePath: "a.rb", Line: 1}},
		},
		{
			name:      "ruby crlf",
			files:     []tempSourceFile{{name: "crlf.rb", body: "Foo::Bar.baz\r\ndef crlf_target\r\ncrlf_target\r\n"}},
			scan:      NewRubySymbolScanner().ScanSymbolRefsWithProvenance,
			wantRefs:  []string{"Foo::Bar#baz"},
			wantLocal: emptyLocal,
		},
		{
			name:      "ruby comments only",
			files:     []tempSourceFile{{name: "empty.rb", body: "# Foo::Commented.method\nmessage = \"Foo::Quoted.method\"\n"}},
			scan:      NewRubySymbolScanner().ScanSymbolRefsWithProvenance,
			wantRefs:  emptyRefs,
			wantLocal: emptyLocal,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := writeTempTree(t, tc.files)
			refs, local, err := tc.scan(context.Background(), dir)
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(refs, tc.wantRefs) {
				t.Fatalf("refs = %#v, want %#v", refs, tc.wantRefs)
			}
			if !reflect.DeepEqual(local, tc.wantLocal) {
				t.Fatalf("local provenance = %#v, want %#v", local, tc.wantLocal)
			}
		})
	}
}

// TestLocalSymbolSecondPassFailurePropagatesWithoutMatches pins that a second-pass read/size failure is
// returned even when the file holds no declaration or call to resolve, so skipping regex work can never skip
// the error.
func TestLocalSymbolSecondPassFailurePropagatesWithoutMatches(t *testing.T) {
	const body = "<?php\n// no declarations or calls\n"
	dir := writeTemp(t, "x.php", body)
	walker := newSourceWalker(defaultScanLimits(), []string{".php"}, skipRules{})
	metadata := newLocalSymbolMetadata()
	metadata.addFile("x.php", []byte(body+"\n")) // one byte more than the file on disk
	_, err := resolveLocalCalls(context.Background(), dir, walker, metadata, maskPHPSource, phpBareCallRE, phpDynamicNames)
	if err == nil || !strings.Contains(err.Error(), "source changed between scan passes") {
		t.Fatalf("php second-pass size failure = %v, want a source-changed error", err)
	}
}

func TestRubyLocalSymbolSecondPassFailurePropagatesWithoutMatches(t *testing.T) {
	const body = "# no declarations or calls\n"
	dir := writeTemp(t, "x.rb", body)
	walker := newSourceWalker(defaultScanLimits(), []string{".rb"}, skipRules{})
	metadata := newLocalSymbolMetadata()
	metadata.addFile("x.rb", []byte(body+"\n"))
	_, err := resolveRubyLocalCalls(context.Background(), dir, walker, metadata, map[string]bool{})
	if err == nil || !strings.Contains(err.Error(), "source changed between scan passes") {
		t.Fatalf("ruby second-pass size failure = %v, want a source-changed error", err)
	}
}

// TestLocalSymbolResultsDoNotRetainSourceBodies pins that the names a scan returns are copies, not slices of
// a masked file body: holding the results must not keep megabytes of scanned source reachable.
func TestLocalSymbolResultsDoNotRetainSourceBodies(t *testing.T) {
	const files, fileBytes = 4, 1 << 20
	cases := []struct {
		name, ext, comment string
		code               func(int) string
		scan               func(context.Context, string) ([]string, []symreach.SymbolReference, error)
	}{
		{"php", ".php", "//", func(index int) string {
			return "<?php\nfunction keep_" + strconv.Itoa(index) + "() {}\nkeep_" + strconv.Itoa(index) + "();\nnew Vendor\\Pkg" + strconv.Itoa(index) + "\\Thing();\n"
		}, NewPHPSymbolScanner().ScanSymbolRefsWithProvenance},
		{"ruby", ".rb", "#", func(index int) string {
			return "def keep_" + strconv.Itoa(index) + "; end\nkeep_" + strconv.Itoa(index) + "\nVendor" + strconv.Itoa(index) + "::Thing.new\n"
		}, NewRubySymbolScanner().ScanSymbolRefsWithProvenance},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tree := make([]tempSourceFile, 0, files)
			for index := range files {
				code := tc.code(index)
				padding := strings.Repeat(tc.comment+" padding line\n", (fileBytes-len(code))/len(tc.comment+" padding line\n"))
				tree = append(tree, tempSourceFile{name: "f" + strconv.Itoa(index) + tc.ext, body: code + padding})
			}
			dir := writeTempTree(t, tree)
			var before, after runtime.MemStats
			runtime.GC()
			runtime.ReadMemStats(&before)
			refs, local, err := tc.scan(context.Background(), dir)
			if err != nil {
				t.Fatal(err)
			}
			runtime.GC()
			runtime.ReadMemStats(&after)
			if len(refs) != files || len(local) != files {
				t.Fatalf("scan found %d refs and %d local refs, want %d each", len(refs), len(local), files)
			}
			// Each aliased name would pin a whole masked body, so retention would reach files*fileBytes.
			if retained := int64(after.HeapAlloc) - int64(before.HeapAlloc); retained > fileBytes/2 {
				t.Fatalf("results retain %d heap bytes after GC, want under %d", retained, fileBytes/2)
			}
			runtime.KeepAlive(refs)
			runtime.KeepAlive(local)
		})
	}
}

// densePHPSource returns a file with many distinct declarations, local calls, qualified calls and assignments.
func densePHPSource(index int) string {
	var body strings.Builder
	for declaration := range 8 {
		body.WriteString("function dense_" + strconv.Itoa(index) + "_" + strconv.Itoa(declaration) + "(): void {}\n")
		body.WriteString("dense_" + strconv.Itoa(index) + "_" + strconv.Itoa(declaration) + "();\n")
	}
	for call := range 4 {
		body.WriteString("Vendor\\Pkg" + strconv.Itoa(index) + "\\Thing" + strconv.Itoa(call) + "::run(" + strconv.Itoa(call) + ");\n")
		body.WriteString("new Vendor\\Pkg" + strconv.Itoa(index) + "\\Thing" + strconv.Itoa(call) + "(" + strconv.Itoa(call) + ");\n")
	}
	for assigned := range 4 {
		body.WriteString("$assigned_" + strconv.Itoa(index) + "_" + strconv.Itoa(assigned) + " = " + strconv.Itoa(assigned) + ";\n")
	}
	return body.String()
}

// denseRubySource returns a file with many distinct declarations, local calls, qualified calls and assignments.
func denseRubySource(index int) string {
	var body strings.Builder
	for declaration := range 8 {
		body.WriteString("def dense_" + strconv.Itoa(index) + "_" + strconv.Itoa(declaration) + "; end\n")
		body.WriteString("dense_" + strconv.Itoa(index) + "_" + strconv.Itoa(declaration) + "\n")
	}
	for call := range 4 {
		body.WriteString("Vendor" + strconv.Itoa(index) + "::Thing" + strconv.Itoa(call) + ".run(" + strconv.Itoa(call) + ")\n")
		body.WriteString("Vendor" + strconv.Itoa(index) + "::Thing" + strconv.Itoa(call) + ".new(" + strconv.Itoa(call) + ")\n")
	}
	for assigned := range 4 {
		body.WriteString("assigned_" + strconv.Itoa(index) + "_" + strconv.Itoa(assigned) + " = " + strconv.Itoa(assigned) + "\n")
	}
	return body.String()
}

func BenchmarkPHPSymbolScannerProvenanceDense(b *testing.B) {
	benchmarkLocalSymbolScanner(b, ".php", "//", densePHPSource, NewPHPSymbolScanner().ScanSymbolRefsWithProvenance)
}

func BenchmarkRubySymbolScannerProvenanceDense(b *testing.B) {
	benchmarkLocalSymbolScanner(b, ".rb", "#", denseRubySource, NewRubySymbolScanner().ScanSymbolRefsWithProvenance)
}
