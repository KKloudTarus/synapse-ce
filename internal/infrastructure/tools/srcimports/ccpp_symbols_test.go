package srcimports

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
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
		cppFileRefs(stripCppSource(tc.body), func(s string) { got = append(got, s) }, func(string, string, []string, int) {})
		if contains(got, "curl::easy::init") != tc.want {
			t.Errorf("%q: refs %v, want call reported = %v", tc.body, got, tc.want)
		}
	}
}
