package srcimports

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestCppSymbolScanner(t *testing.T) {
	dir := writeTemp(t, "main.cpp", `#include <string>
// a comment mentioning Ignored::Class::method should be stripped
/* block comment mentioning Blocked::Class::method */
namespace app {
  void run() {
    curl::easy::Curl c;                       // declaration, not a call -> omitted
    curl::easy::perform(c);                   // qualified call -> curl::easy::perform
    auto v = std::vector<int>();              // template -> std::vector
    auto h = new nginx::http::Handler();      // instantiation -> nginx::http::Handler
    boost::regex::match<char>(s);             // templated qualified call -> boost::regex::match
    local();                                  // unqualified -> omitted
    obj.method();                             // member call, no scope -> omitted
    obj->ptrmethod();                         // member call, no scope -> omitted
  }
}
`)
	refs, err := NewCppSymbolScanner().ScanSymbolRefs(context.Background(), dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"curl::easy::perform", "nginx::http::Handler", "boost::regex::match", "std::vector"} {
		if !contains(refs, want) {
			t.Fatalf("missing expected qualified ref %q in %v", want, refs)
		}
	}
	for _, bad := range []string{"Ignored::Class::method", "Blocked::Class::method"} {
		if contains(refs, bad) {
			t.Fatalf("a commented reference must be stripped: %q in %v", bad, refs)
		}
	}
	// unqualified / member calls are omitted (raise-only tolerates the miss)
	for _, bad := range []string{"local", "method", "ptrmethod"} {
		if contains(refs, bad) {
			t.Fatalf("an unqualified/member call must be omitted: %q in %v", bad, refs)
		}
	}
}

// A build/third-party directory must be skipped (it holds dependency source, not first-party).
func TestCppSymbolScannerSkipsBuildDirs(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "build"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "build", "gen.cpp"), []byte("void f(){ vendor::internal::secret(); }"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "app.cpp"), []byte("void g(){ app::mod::use(); }"), 0o600); err != nil {
		t.Fatal(err)
	}
	refs, err := NewCppSymbolScanner().ScanSymbolRefs(context.Background(), dir)
	if err != nil {
		t.Fatal(err)
	}
	if !contains(refs, "app::mod::use") {
		t.Fatalf("first-party ref missing: %v", refs)
	}
	if contains(refs, "vendor::internal::secret") {
		t.Fatalf("a build/ directory must be skipped: %v", refs)
	}
}

// cppTwoUnitNet and cppTwoUnitDB are a sanitized two-translation-unit fixture. Each positive is a reference
// a compiler resolves to one qualified symbol; each negative control is a spelling the scanner must not
// turn into a reference.
const cppTwoUnitNet = `#include "net.h"
namespace ce = curl::easy;
using curl::easy::init;
using namespace curl::easy;

namespace app {
void transfer(void* h) {
  curl::easy::perform(h);                          // P1 qualified call
  auto* handler = new nginx::http::Handler();      // P2 qualified instantiation
  ce::cleanup(h);                                  // P3 namespace alias
  init();                                          // P4 using-declaration
  curl::easy::Session s;
  s.setopt(1);                                     // P5 value receiver
  handler->handle();                               // P6 pointer receiver from new
  auto r = nginx::http::Request{};
  r.send();                                        // P7 brace-initialized auto receiver
  std::unique_ptr<tls::Context> ctx = make_ctx();
  ctx->load();                                     // P8 unique_ptr receiver
  auto k = std::make_shared<tls::Key>();
  k->rotate();                                     // P9 make_shared receiver

  // curl::easy::reset(h);                         N1 line comment
  /* curl::easy::abort(h); */                      // N2 block comment
  const char* doc = "curl::easy::pause(h)";        // N3 string literal
  void* sym = dlsym(lib, "SSL_read");              // N4 dlsym by name
  auto x = make_conn();
  x.close();                                       // N5 receiver type unknown
  pausex(h);                                       // N6 needs using namespace, stays unresolved
  curl::easy::Options opts;                        // N7 declaration names a type, no call
  { sql::Cursor cur; }
  cur.fetch();                                     // N8 receiver out of scope
  auto fp = &curl::easy::perform_async;            // N9 function pointer
  fp(h);
}
}
`

const cppTwoUnitDB = `#include "db.h"
namespace dbq = sql::query;
using sql::Statement;
typedef sql::Result Res;
using Pool = sql::Pool;

void use(const sql::Connection& conn) {
  conn.query();                                    // P10 parameter receiver
}
void stmt() {
  Statement st;
  st.execute();                                    // P11 using-declared type
  Res res;
  res.next();                                      // P12 typedef
  Pool p;
  p.acquire();                                     // P13 alias declaration
  dbq::Builder b;
  b.build();                                       // P14 namespace alias in a type
}
void cache_path() {
  cache::Store s;
  s.flush();                                       // same name as the Session above, other receiver
  holder.inner.close();                            // N10 field reached through another member
}
void begin(sql::Txn t) {}
void after() {
  t.commit();                                      // N11 parameter of a finished function
}
`

var (
	cppTwoUnitPositives = []string{
		"curl::easy::perform", "nginx::http::Handler", "curl::easy::cleanup", "curl::easy::init",
		"curl::easy::Session::setopt", "nginx::http::Handler::handle", "nginx::http::Request::send",
		"tls::Context::load", "tls::Key::rotate", "sql::Connection::query", "sql::Statement::execute",
		"sql::Result::next", "sql::Pool::acquire", "sql::query::Builder::build",
	}
	cppTwoUnitNegatives = []string{
		"curl::easy::reset", "curl::easy::abort", "curl::easy::pause", "SSL_read", "close",
		"curl::easy::pausex", "curl::easy::Options", "sql::Cursor::fetch", "curl::easy::perform_async",
		"curl::easy::Session::flush", "cache::Store::setopt", "sql::Txn::commit", "inner::close",
	}
)

func scanCppTwoUnits(t *testing.T, netName, dbName string) []string {
	t.Helper()
	dir := t.TempDir()
	for name, body := range map[string]string{netName: cppTwoUnitNet, dbName: cppTwoUnitDB} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	refs, err := NewCppSymbolScanner().ScanSymbolRefs(context.Background(), dir)
	if err != nil {
		t.Fatal(err)
	}
	return refs
}

func TestCppSymbolScannerTwoUnitPanel(t *testing.T) {
	refs := scanCppTwoUnits(t, "a_net.cpp", "b_db.cpp")
	for _, want := range cppTwoUnitPositives {
		if !contains(refs, want) {
			t.Errorf("positive %q missing from %v", want, refs)
		}
	}
	for _, bad := range cppTwoUnitNegatives {
		if contains(refs, bad) {
			t.Errorf("negative control %q reported in %v", bad, refs)
		}
	}
	for _, ref := range refs {
		if strings.HasSuffix(ref, "::close") || strings.HasSuffix(ref, "::fetch") || strings.HasSuffix(ref, "::commit") {
			t.Errorf("an unresolved member call was given an owner: %q", ref)
		}
	}
	if !contains(refs, "cache::Store::flush") {
		t.Errorf("the second receiver named s lost its own type: %v", refs)
	}
}

// Swapping which unit the walk reads first must not change the result.
func TestCppSymbolScannerTwoUnitPanelOrderIndependent(t *testing.T) {
	first := scanCppTwoUnits(t, "a_net.cpp", "b_db.cpp")
	second := scanCppTwoUnits(t, "b_net.cpp", "a_db.cpp")
	if strings.Join(first, "\n") != strings.Join(second, "\n") {
		t.Fatalf("file order changed the references:\n%v\n%v", first, second)
	}
}

// cppLibraryUnitC and cppLibraryUnitCpp are written for this test. They hold the two call forms a public
// compiler panel (zlib's zpipe.c and a NumPy test-data generator) showed missing: unqualified calls to C
// functions from an included header, and static members of a template class, some inside macros.
const cppLibraryUnitC = `#include <stdio.h>
#include "zlib.h"

#define BLOCK 4096

int pack(FILE *in, z_stream *zs)
{
    unsigned char buf[BLOCK];
    int rc = deflateInit(zs, 6);
    if (rc != Z_OK)
        return rc;
    while (fread(buf, 1, BLOCK, in) > 0) {
        rc = deflate(zs, Z_NO_FLUSH);
        if (rc == Z_STREAM_ERROR) {
            (void)deflateEnd(zs);
            return rc;
        }
    }
    /* crc32(0, buf, 1) is not called */
    puts("adler32(0)");
    return deflateEnd(zs);
}

int unpack(z_stream *zs, int (*compress2)(void))
{
    int rc = inflateInit(zs);
    if (rc == Z_OK && inflate(zs, Z_FINISH) != Z_STREAM_END)
        rc = compress2();
    (void)inflateEnd(zs);
    return rc;
}
`

const cppLibraryUnitCpp = `#include <algorithm>
#include <limits>
#include <vector>

#define LOWEST std::numeric_limits<T>::min()
#define TINIEST std::numeric_limits<T>::denorm_min()

template <typename T>
std::vector<T> samples(T step)
{
    std::vector<T> out = {LOWEST, TINIEST};
    out.emplace_back(std::numeric_limits<T>::max());
    // std::numeric_limits<T>::epsilon() is not called
    auto round = &std::numeric_limits<T>::round_error;
    std::random_shuffle(out.begin(), out.end());
    int n = out.size();
    other.reserve(n);
    return out;
}
`

func scanCppLibraryUnits(t *testing.T, cName, cppName string) ([]string, []string) {
	t.Helper()
	dir := writeCppTree(t, map[string]string{cName: cppLibraryUnitC, cppName: cppLibraryUnitCpp})
	located, unresolved, err := NewCppSymbolScanner().ScanUnresolvedSymbolRefs(context.Background(), dir)
	if err != nil {
		t.Fatal(err)
	}
	var refs, missed []string
	for _, ref := range located {
		refs = append(refs, fmt.Sprintf("%s:%d", ref.Symbol, ref.Line))
	}
	for _, u := range unresolved {
		missed = append(missed, fmt.Sprintf("%s:%s:%d", u.Reason, u.Member, u.Line))
	}
	return refs, missed
}

func TestCppSymbolScannerLibraryUnits(t *testing.T) {
	refs, missed := scanCppLibraryUnits(t, "a_pack.c", "b_samples.cpp")
	wantRefs := []string{
		"std::numeric_limits::denorm_min:6", "std::numeric_limits::max:12", "std::numeric_limits::min:5",
		"std::random_shuffle:15", "std::vector::begin:15", "std::vector::emplace_back:12", "std::vector::end:15", "std::vector::size:16",
	}
	if !reflect.DeepEqual(refs, wantRefs) {
		t.Errorf("refs = %v, want %v", refs, wantRefs)
	}
	// deflateInit and inflateInit are macros in zlib.h, so only their source names are visible.
	wantMissed := []string{
		"unknown_receiver_type:reserve:17",
		"unqualified_call:deflate:13", "unqualified_call:deflateEnd:15", "unqualified_call:deflateInit:9",
		"unqualified_call:fread:12", "unqualified_call:inflate:27", "unqualified_call:inflateEnd:29",
		"unqualified_call:inflateInit:26", "unqualified_call:puts:20",
	}
	if !reflect.DeepEqual(missed, wantMissed) {
		t.Errorf("unresolved = %v, want %v", missed, wantMissed)
	}

	swappedRefs, swappedMissed := scanCppLibraryUnits(t, "b_pack.c", "a_samples.cpp")
	if !reflect.DeepEqual(swappedRefs, refs) || !reflect.DeepEqual(swappedMissed, missed) {
		t.Errorf("file order changed the result:\n%v %v\n%v %v", refs, missed, swappedRefs, swappedMissed)
	}
}

// A template argument list in a qualifier is dropped from the reported name, and only a call is reported.
func TestCppTemplateQualifiedCalls(t *testing.T) {
	for _, tc := range []struct {
		body string
		want []string
	}{
		{"double a() { return std::numeric_limits<double>::max(); }", []string{"std::numeric_limits::max"}},
		{"#define TOP std::numeric_limits<T>::max()\n", []string{"std::numeric_limits::max"}},
		{"using std::numeric_limits;\ndouble a() { return numeric_limits<double>::max(); }", []string{"std::numeric_limits::max"}},
		{"namespace n = std;\nvoid a() { n::numeric_limits<std::vector<int>>::max(); }", []string{"std::numeric_limits::max"}},
		{"void a() { ns::A<int>::B<char>::go(1); }", []string{"ns::A::B::go"}},
		{"void a() { if (ok && ns::A<int>::go(1)) {} }", []string{"ns::A::go"}},
		{"void a() { if (ns::A<int>::go() && g()) {} }", []string{"ns::A::go"}},
		{"void a() { int b = ns::A<int>::go() & mask; }", []string{"ns::A::go"}},
		{"void a() { int b = ns::A<int>::go() ? 1 : 2; }", []string{"ns::A::go"}},
		{"void a() { ns::A<int>::go(); }", []string{"ns::A::go"}},
		{"struct S { static const int top = std::numeric_limits<int>::max(); };", []string{"std::numeric_limits::max"}},
		{"S::S() : top_(std::numeric_limits<int>::max()) {}", []string{"std::numeric_limits::max"}},
		{"#define TOP(T) std::numeric_limits<T>::max()\n", []string{"std::numeric_limits::max"}},
		{"#define TOP(T) \\\n  std::numeric_limits<T>::max()\n", []string{"std::numeric_limits::max"}},
		{"#define TOP(T) \\\r\n  std::numeric_limits<T>::max()\r\n", []string{"std::numeric_limits::max"}},
		// An earlier template type does not lend its name to a later call.
		{"void a(std::vector<int> v, double d = std::numeric_limits<T>::max()) {}", []string{"std::numeric_limits::max"}},
		{"void a() { std::vector<int> v = ns::A<int>::make(); }", []string{"ns::A::make"}},
		// Definitions, uses without a call, and comparisons are not references.
		{"template <class T> A<T>::A(int n) : n_(n) {}", nil},
		{"template <class T> void ns::A<T>::go() {}", nil},
		{"template <class T> std::vector<T> A<T>::items() const { }", nil},
		{"template <class T> ns::A<T>::A() = default;", nil},
		{"template <class T> A<T>::A(A&&) noexcept = default;", nil},
		{"template <class T> A<T>::A(int n) noexcept(sizeof(T) > 1) : n_(n) {}", nil},
		{"template <class T> std::vector<T> ns::A<T>::items() const& {}", nil},
		{"template <class T> std::vector<T> ns::A<T>::items() && {}", nil},
		{"template <class T> std::vector<T> A<T>::items() const -> int {}", nil},
		{"template <class T> [[nodiscard]] A<T>::A() try : n_(1) {} catch (...) {}", nil},
		{"template <class T> A<T>::A() requires D<T> {}", nil},
		{"template <> std::vector<int> A<int>::items();", nil},
		{"#endif\nA<int>::A() = default;", nil},
		{"namespace n VISIBLE(default) {\ntemplate <class T> std::vector<T> A<T>::items() const& {}\n}", nil},
		{"void a() { auto p = &std::numeric_limits<int>::max; ns::A<int>::Inner x; }", nil},
		{"void a() { if (i<n && m>::go(x)) {} }", nil},
		{"#define MAKE(T) A<T>::A() : n_(1) {}\n", nil},
		{"S::S() : n_(1), A<int>::type(2) {}", nil},
		{"void a() { if (i<n || m>::go(x)) {} }", nil},
		{"void a() { x = i < n; y = m > ::go(1); }", nil},
		{"#define X(a) a\nextern \"C++\" {\ntemplate <class T> std::vector<T> A<T>::it() const& {}\n}\n", nil},
		{"void f() { typename A<int>::type (*fp)(int); }", nil},
		{"int x = g(1, A<int>::go());", []string{"A::go"}},
		{"template <class T> T* A<T>::go() {}", nil},
	} {
		refs, err := NewCppSymbolScanner().ScanSymbolRefs(context.Background(), writeTemp(t, "a.cpp", tc.body))
		if err != nil {
			t.Fatal(err)
		}
		if len(refs) != len(tc.want) || len(refs) > 0 && !reflect.DeepEqual(refs, tc.want) {
			t.Errorf("%q: refs = %v, want %v", tc.body, refs, tc.want)
		}
	}
}

// References that do not involve a template qualifier are decided as before: the additions for unqualified and
// template-qualified calls must neither hide nor invent one.
func TestCppQualifiedReferencesAreUnchanged(t *testing.T) {
	preamble := "/*" + strings.Repeat(" licence", 100) + " */\n"
	for _, tc := range []struct {
		body string
		want []string
	}{
		{preamble + "namespace lib __attribute__((visibility(\"default\")))\n{\nFoo::Foo(curl::easy::Session s)\n{ s.setopt(); }\n}\n", []string{"curl::easy::Session::setopt"}},
		{preamble + "class Foo ATTR(1)\n{\n  Foo(curl::easy::Session s) { s.setopt(); }\n};\n", []string{"curl::easy::Session::setopt"}},
		{"void f() {\n#pragma omp parallel for num_threads(lib::pool::size())\n  for (;;) {}\n}\n", []string{"lib::pool::size"}},
		{"Foo && ns::Bar::take() && { }\n", nil},
	} {
		refs, err := NewCppSymbolScanner().ScanSymbolRefs(context.Background(), writeTemp(t, "a.cpp", tc.body))
		if err != nil {
			t.Fatal(err)
		}
		if len(refs) != len(tc.want) || len(refs) > 0 && !reflect.DeepEqual(refs, tc.want) {
			t.Errorf("%q: refs = %v, want %v", tc.body, refs, tc.want)
		}
	}
}

func TestBlankCppLiterals(t *testing.T) {
	for _, tc := range []struct{ in, want string }{
		{`f("a::b(");`, `f("     ");`},
		{`c = 'x';`, `c = ' ';`},
		{`s = "esc\"aped::f(";`, `s = "             ";`},
		// An unterminated literal ends at the newline; the next quote opens a new one.
		{"a(\"x\ny\");", "a(\" \ny\"  "},
		// Digit separators open no literal, so the rest of the line stays.
		{`n = 1'000; ns::f(`, `n = 1'000; ns::f(`},
		{`m = 0xFF'FF'FF; ns::f(`, `m = 0xFF'FF'FF; ns::f(`},
		{`d = 3.141'592; ns::f(`, `d = 3.141'592; ns::f(`},
		// A prefixed character literal is still a literal.
		{`c = u8'a'; d = L'b';`, `c = u8' '; d = L' ';`},
		// A raw string ends at its own delimiter, across quotes and lines.
		{`r = R"(a " ns::f( b)"; x`, `r = R"` + strings.Repeat(" ", len(`(a " ns::f( b)`)) + `"; x`},
		{"r = R\"xy(a\n)\" ns::g()xy\"; ns::f(", "r = R\"    \n            \"; ns::f("},
		{`r = u8R"(q)"; ns::f(`, `r = u8R"   "; ns::f(`},
		// FOOR is an identifier, not a raw-string prefix.
		{`FOOR"x"`, `FOOR" "`},
		// An unterminated raw string runs to the end of the file, as a compiler lexes it.
		{"r = R\"(a\nns::f( b\n", "r = R\"  \n        \n"},
		// A separator after a token that starts with '.' or a letter is not a digit separator.
		{`x = .5'0'; y`, `x = .5' '; y`},
	} {
		if got := blankCppLiterals(tc.in); got != tc.want {
			t.Errorf("blankCppLiterals(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

// Literal forms that the blanking must not mistake for an unterminated string: a digit separator or a raw
// string with an embedded quote must leave the call after it on the same line, and a raw string holding a
// qualified call must not report it.
func TestCppSymbolScannerLiteralForms(t *testing.T) {
	dir := writeTemp(t, "lit.cpp", `void f(void* h) {
  long n = 1'000; curl::easy::perform(h);
  auto mask = 0xFF'FF; curl::easy::cleanup(h);
  auto q = R"(select "x" from t)"; curl::easy::init();
  auto doc = R"sql(curl::easy::reset(h) {)sql";
  curl::easy::Session s;
  s.setopt(1);
}
`)
	refs, err := NewCppSymbolScanner().ScanSymbolRefs(context.Background(), dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"curl::easy::perform", "curl::easy::cleanup", "curl::easy::init", "curl::easy::Session::setopt"} {
		if !contains(refs, want) {
			t.Errorf("missing %q in %v", want, refs)
		}
	}
	if contains(refs, "curl::easy::reset") {
		t.Errorf("a call inside a raw string was reported: %v", refs)
	}
}

// A using-declared name that the file defines or declares is not a call; the same name called through
// return, assignment or as a statement still is.
func TestCppUsingDeclaredNameDefinitionIsNotACall(t *testing.T) {
	for _, tc := range []struct {
		body string
		want bool
	}{
		{"using curl::easy::init;\nnamespace app { void init() { } }\n", false},
		{"using curl::easy::init;\nnamespace app { int* init(int n); }\n", false},
		{"using curl::easy::init;\nvoid f() { init(); }\n", true},
		{"using curl::easy::init;\nvoid f() { return init(); }\n", true},
		{"using curl::easy::init;\nvoid f() { int x = init(); }\n", true},
		{"using curl::easy::init;\nvoid f(bool b) { if (b) init(); else init(); }\n", true},
	} {
		var got []string
		cppFileRefs(stripCppSource(tc.body), func(s string, _ int) { got = append(got, s) }, func(string, string, []string, int) {})
		if contains(got, "curl::easy::init") != tc.want {
			t.Errorf("%q: refs %v, want call reported = %v", tc.body, got, tc.want)
		}
	}
}

// Literal blanking must stay linear on adversarial input: a run of digit separators and a run of raw-string
// openers that never close each used to cost a walk or a copy per quote.
func TestBlankCppLiteralsAdversarialInputStaysLinear(t *testing.T) {
	const size = 2 << 20
	for _, tc := range []struct{ name, unit string }{
		{"digit separators", "1'2'"},
		{"unterminated raw-string openers", `R"a(`},
		{"mixed openers and separators", `9'R"b(x'`},
		{"closed raw strings", `R"(x)" `},
	} {
		t.Run(tc.name, func(t *testing.T) {
			body := strings.Repeat(tc.unit, size/len(tc.unit))
			start := time.Now()
			out := blankCppLiterals(body)
			if elapsed := time.Since(start); elapsed > 5*time.Second {
				t.Fatalf("blanking %d bytes took %s, want well under 5s", len(body), elapsed)
			}
			if len(out) != len(body) {
				t.Fatalf("blanking changed the length: %d, want %d", len(out), len(body))
			}
		})
	}
}

// A local whose type does not resolve shadows an outer variable of the same name: the call through it must
// not borrow the outer type, and it is reported as unresolved instead. Keywords before a name (return,
// throw) declare nothing, so they leave the outer binding in place.
func TestCppShadowedReceiverKeepsNoOuterType(t *testing.T) {
	const outer = "curl::easy::Session s;\n"
	for _, tc := range []struct {
		name   string
		body   string
		borrow bool // whether curl::easy::Session::close must be reported
	}{
		{"unresolved local type", outer + "void f() {\n  Local s;\n  s.close();\n}\n", false},
		{"unresolved parameter type", outer + "void f(Local s) {\n  s.close();\n}\n", false},
		{"auto from an unknown call", outer + "void f() {\n  auto s = make();\n  s.close();\n}\n", false},
		{"auto from a value", outer + "void f() {\n  auto s = 5;\n  s.close();\n}\n", false},
		{"smart pointer to an unresolved type", outer + "void f() {\n  std::unique_ptr<Local> s;\n  s->close();\n}\n", false},
		{"outer binding in scope", outer + "void f() {\n  s.close();\n}\n", true},
		{"inner binding of a resolved type", "Local s;\nvoid f() {\n  curl::easy::Session s;\n  s.close();\n}\n", true},
		{"auto from a resolved new", outer + "void f() {\n  auto s = new curl::easy::Session();\n  s->close();\n}\n", true},
		{"return and throw declare nothing", outer + "void f(bool b) {\n  if (b) return s;\n  if (!b) throw s;\n  s.close();\n}\n", true},
		{"shadow ends with its block", outer + "void f() {\n  { Local s; }\n  s.close();\n}\n", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := writeTemp(t, "a.cpp", tc.body)
			located, unresolved, err := NewCppSymbolScanner().ScanUnresolvedSymbolRefs(context.Background(), dir)
			if err != nil {
				t.Fatal(err)
			}
			refs := refSymbols(located)
			if got := contains(refs, "curl::easy::Session::close"); got != tc.borrow {
				t.Fatalf("refs %v: curl::easy::Session::close reported = %v, want %v", refs, got, tc.borrow)
			}
			missed := false
			for _, u := range unresolved {
				if u.Member == "close" {
					missed = true
				}
			}
			if missed == tc.borrow {
				t.Fatalf("unresolved %+v: close reported unresolved = %v, want %v", unresolved, missed, !tc.borrow)
			}
		})
	}
}

// cppFileRefs on shapes that keep a regex attempt alive (a template list crossing commas, unclosed
// initializers, comma lists) must stay linear.
func TestCppFileRefsAdversarialInputStaysLinear(t *testing.T) {
	const size = 256 << 10
	for _, unit := range []string{"T<x y,", "a::b<c d,", "auto a = ns::T(", "[s = a, ", ", x;", "a.b<c d,", "decltype(a) b,",
		"a<b<c>", "a<b>::", "a<b>::c<", "x && f(a)", "(*f)(", "f(a){"} {
		in := strings.Repeat(unit, size/len(unit))
		start := time.Now()
		cppFileRefs(in, func(string, int) {}, func(string, string, []string, int) {})
		if d := time.Since(start); d > 30*time.Second {
			t.Errorf("scanning %d bytes of %q took %v", len(in), unit, d)
		}
	}
}

// Brace and semicolon floods must not allocate in proportion to their punctuation.
func TestCppFileRefsPunctuationFloodAllocation(t *testing.T) {
	const size = 1 << 20
	for _, unit := range []string{"{", ";", "{}", "()"} {
		in := strings.Repeat(unit, size/len(unit))
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		cppFileRefs(in, func(string, int) {}, func(string, string, []string, int) {})
		runtime.ReadMemStats(&after)
		if got := after.TotalAlloc - before.TotalAlloc; got > 64<<20 {
			t.Errorf("scanning %d bytes of %q allocated %d MiB", len(in), unit, got>>20)
		}
	}
}

// Declaration shapes whose receiver type is ambiguous must not attribute a member or using-declared call to a
// type or name the call does not reach. Each file goes through the full scanner.
func TestCppAmbiguousShapesReportNoWrongReference(t *testing.T) {
	for _, tc := range []struct {
		body      string
		forbidden string
		want      string
	}{
		// Smart pointers: `.` reaches the wrapper, `->` the pointee.
		{"void f(){ std::unique_ptr<curl::easy::Session> s = open(); s.reset(); s->setopt(1); }", "curl::easy::Session::reset", "curl::easy::Session::setopt"},
		{"void f(){ auto k = std::make_shared<tls::Key>(); k.get(); k->rotate(); }", "tls::Key::get", "tls::Key::rotate"},
		// Shadowing by names without a stated type.
		{"ns::A s;\nvoid g(V v){ for (auto& s : v) { s.close(); } }", "ns::A::close", ""},
		{"ns::A s;\nvoid g(){ auto [s, t] = pair(); s.close(); }", "ns::A::close", ""},
		{"ns::A s;\nvoid g(){ const auto& [s, t] = pair(); s.close(); }", "ns::A::close", ""},
		{"ns::A t;\nvoid g(){ Other s, t; t.close(); }", "ns::A::close", ""},
		{"ns::A s;\nvoid g(){ auto f = [s = other()]{ s.close(); }; }", "ns::A::close", ""},
		{"ns::A a; void g(){ ns::B a, b; a.close(); }", "ns::A::close", ""},
		// Init-statements and conditions bind only in their own statement.
		{"void g(Other s){ for (ns::A s = mk(); ok(); ) {} s.close(); }", "ns::A::close", ""},
		{"void g(Other s){ if (ns::A s = mk(); ok()) {} s.close(); }", "ns::A::close", ""},
		{"void g(Other s){ while (ns::A* s = next()) {} s.close(); }", "ns::A::close", ""},
		{"void g(){ while (ns::A* s = next()) { s->close(); } }", "", "ns::A::close"},
		{"void g(V v){ for (ns::A& s : v) { s.close(); } }", "", "ns::A::close"},
		// A using-declared name shadowed by a variable or a local function.
		{"using curl::easy::init;\nvoid f(Fn init){ init(); }", "curl::easy::init", ""},
		{"using curl::easy::init;\nvoid f(){ auto init = make(); init(); }", "curl::easy::init", ""},
		{"using curl::easy::init;\nnamespace b { void init(); void g(){ init(); } }", "curl::easy::init", ""},
		// The initializer continues past the constructed value, and an expression is not a declaration.
		{"void f(){ auto c = sql::Builder{}.build(); c.close(); }", "sql::Builder::close", ""},
		{"void f(){ if (ns::kMask & s) { s.close(); } }", "ns::kMask::close", ""},
		{"void g(ns::A s, int n){ auto y = ns::kScale * s; s.close(); }", "ns::kScale::close", "ns::A::close"},
		// Declarators whose type the file does not spell still shadow.
		{"ns::A s;\nvoid g(){ decltype(other) s; s.close(); }", "ns::A::close", ""},
		{"ns::A s;\nvoid g(void (*s)(int)){ s.close(); }", "ns::A::close", ""},
		{"ns::A s;\nvoid g(std::function<void()> s){ s.close(); }", "ns::A::close", "std::function::close"},
		// A using-declaration ends with its scope, and does not reach into a class or out-of-line member body.
		{"struct Sock : net::Socket { using net::Socket::close; };\nvoid cleanup(int fd) { close(fd); }", "net::Socket::close", ""},
		{"struct Sock : net::Socket { using net::Socket::close; void m(int fd) { close(fd); } };", "", "net::Socket::close"},
		{"void f(){ using curl::easy::init; } void g(){ init(); }", "curl::easy::init", ""},
		{"void f(){ using curl::easy::init; init(); }", "", "curl::easy::init"},
		{"using curl::easy::init;\nvoid S::go(){ init(); }", "curl::easy::init", ""},
		{"using curl::easy::init;\nstruct S { void go(){ init(); } };", "curl::easy::init", ""},
		{"namespace a { using curl::easy::init; }\nvoid g(){ init(); }", "curl::easy::init", ""},
		// An operand spaced like an expression is not a declarator.
		{"Foo::Foo(Other s) : rate_(ns::kRate * s) { s.close(); }", "ns::kRate::close", ""},
		{"void f(){ run(ns::kFlags & s, [&]{ s.close(); }); }", "ns::kFlags::close", ""},
		// A pointer to a smart pointer reaches the wrapper through ->; a reference still reaches the pointee.
		{"void f(){ std::unique_ptr<curl::easy::Session>* pp = get(); pp->reset(); }", "curl::easy::Session::reset", ""},
		{"void f(const std::shared_ptr<tls::Key>& k){ k->rotate(); k.reset(); }", "tls::Key::reset", "tls::Key::rotate"},
		// A brace-less control body ends its declaration with the statement.
		{"void g(Other s, bool x){ if (x) ns::A s = mk(); s.close(); }", "ns::A::close", ""},
	} {
		refs, err := NewCppSymbolScanner().ScanSymbolRefs(context.Background(), writeTemp(t, "shape.cpp", tc.body))
		if err != nil {
			t.Fatal(err)
		}
		if tc.forbidden != "" && contains(refs, tc.forbidden) {
			t.Errorf("%q: reported %q in %v", tc.body, tc.forbidden, refs)
		}
		if tc.want != "" && !contains(refs, tc.want) {
			t.Errorf("%q: missing %q in %v", tc.body, tc.want, refs)
		}
		for _, ref := range refs {
			if tc.want == "" && strings.HasSuffix(ref, "::close") {
				t.Errorf("%q: an ambiguous receiver was given an owner: %q", tc.body, ref)
			}
		}
	}
}
