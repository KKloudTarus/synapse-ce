package srcimports

import (
	"context"
	"runtime"
	"strings"
	"testing"
	"time"
)

// A namespace alias, using-declaration, alias declaration or typedef applies only in the class, namespace or
// block that declares it. Each body goes through the full scanner.
func TestCppAliasesResolveInTheirOwnScope(t *testing.T) {
	for _, tc := range []struct {
		name   string
		body   string
		want   []string
		forbid []string
	}{
		{
			name: "two classes reuse an alias name",
			body: "struct A { using T = x::One; void f(){ T t; t.a(); } };\nstruct B { using T = y::Two; void g(){ T t; t.b(); } };",
			want: []string{"x::One::a", "y::Two::b"}, forbid: []string{"y::Two::a", "x::One::b"},
		},
		{
			name: "two classes reuse a typedef name",
			body: "struct A { typedef x::One T; void f(){ T t; t.a(); } };\nstruct B { typedef y::Two T; void g(){ T t; t.b(); } };",
			want: []string{"x::One::a", "y::Two::b"}, forbid: []string{"y::Two::a", "x::One::b"},
		},
		{
			name: "namespace alias inside a namespace stays there",
			body: "namespace n { namespace ce = curl::easy; void f(){ ce::init(); } }\nvoid g(){ ce::perform(); }",
			want: []string{"curl::easy::init"}, forbid: []string{"curl::easy::perform"},
		},
		{
			name:   "typedef inside a namespace stays there",
			body:   "namespace n { typedef sql::Result Res; }\nvoid g(){ Res r; r.next(); }",
			forbid: []string{"sql::Result::next"},
		},
		{
			name: "reopened namespace sees its earlier alias",
			body: "namespace n { namespace ce = curl::easy; }\nnamespace n { void g(){ ce::perform(); } }",
			want: []string{"curl::easy::perform"},
		},
		{
			name: "nested namespace path",
			body: "namespace a::b { namespace ce = curl::easy; void f(){ ce::perform(); } }",
			want: []string{"curl::easy::perform"},
		},
		{
			name: "anonymous namespace adds no scope",
			body: "namespace { namespace ce = curl::easy; }\nvoid g(){ ce::perform(); }",
			want: []string{"curl::easy::perform"},
		},
		{
			name: "inline namespace adds no scope",
			body: "namespace lib { inline namespace v1 { using T = x::One; } void f(){ T t; t.a(); } }",
			want: []string{"x::One::a"},
		},
		{
			name: "out-of-line member body sees its class alias",
			body: "struct S { using T = x::One; void go(); };\nvoid S::go(){ T t; t.run(); }",
			want: []string{"x::One::run"},
		},
		{
			name: "namespace-qualified definition sees the namespace alias",
			body: "namespace ns { using T = x::One; }\nvoid ns::f(){ T t; t.run(); }",
			want: []string{"x::One::run"},
		},
		{
			name:   "class alias declared after a use does not fall back to file scope",
			body:   "using T = y::Two;\nstruct S { void f(){ T t; t.run(); } using T = x::One; };",
			forbid: []string{"y::Two::run", "x::One::run"},
		},
		{
			name:   "two classes of one name disagree for an out-of-line body",
			body:   "namespace a { struct S { using T = x::One; }; }\nnamespace b { struct S { using T = y::Two; }; }\nvoid S::go(){ T t; t.run(); }",
			forbid: []string{"x::One::run", "y::Two::run"},
		},
		{
			name: "function-local alias ends with its function",
			body: "void f(){ using T = ns::X; T t; t.a(); } void g(){ T t; t.b(); }",
			want: []string{"ns::X::a"}, forbid: []string{"ns::X::b"},
		},
		{
			name: "file-scope alias applies inside a namespace that does not redeclare it",
			body: "using Pool = sql::Pool;\nnamespace app { void f(){ Pool p; p.acquire(); } }",
			want: []string{"sql::Pool::acquire"},
		},
		{
			name: "lambda passed to a qualified call is not a member of its qualifier",
			body: "namespace ns { namespace ce = curl::easy; using T = x::One; }\nusing T = y::Two;\nvoid f(){ ns::run([&]{ ce::perform(); T t; t.go(); }); }",
			want: []string{"y::Two::go"}, forbid: []string{"curl::easy::perform", "x::One::go"},
		},
		{
			name: "constructor body after a braced member initializer sees its class alias",
			body: "using T = y::Two;\nstruct F { using T = x::One; F(); int b_; };\nF::F() : b_{1} { T u; u.b(); }",
			want: []string{"x::One::b"}, forbid: []string{"y::Two::b"},
		},
		{
			name: "constructor body after mixed member initializers sees its class alias",
			body: "using T = y::Two;\nstruct F { using T = x::One; F(); int b_, c_; };\nF::F() : b_(1), c_{2} { T u; u.b(); }",
			want: []string{"x::One::b"}, forbid: []string{"y::Two::b"},
		},
		{
			name: "constructor body after a lambda member initializer sees its class alias",
			body: "using T = y::Two;\nstruct F { using T = x::One; F(); int b_; };\nF::F() : b_([]{ return 1; }()) { T u; u.b(); }",
			want: []string{"x::One::b"}, forbid: []string{"y::Two::b"},
		},
		{
			name: "namespace-qualified constructor after a braced member initializer sees its class alias",
			body: "using T = y::Two;\nnamespace ns { struct F { using T = x::One; F(); int b_; }; }\nns::F::F() : b_{1} { T u; u.b(); }",
			want: []string{"x::One::b"}, forbid: []string{"y::Two::b"},
		},
		{
			name:   "class with a base clause does not fall back to a file alias",
			body:   "using T = y::Two;\nstruct Base { using T = x::One; };\nstruct D : Base { void f(){ T t; t.run(); } };",
			forbid: []string{"y::Two::run"},
		},
		{
			name:   "out-of-line member of a class with a base clause does not fall back to a file alias",
			body:   "using T = y::Two;\nstruct Base { using T = x::One; };\nstruct D : Base { void f(); };\nvoid D::f(){ T t; t.run(); }",
			forbid: []string{"y::Two::run"},
		},
		{
			name: "namespace alias still applies inside a class with a base clause",
			body: "namespace ce = curl::easy;\nstruct D : Base { void f(){ ce::perform(); } };",
			want: []string{"curl::easy::perform"},
		},
		{
			name: "nested out-of-line member sees its enclosing class alias",
			body: "using T = y::Two;\nstruct A { using T = x::One; struct B { void f(); }; };\nvoid A::B::f(){ T t; t.run(); }",
			want: []string{"x::One::run"}, forbid: []string{"y::Two::run"},
		},
		{
			name: "namespace-qualified member sees its namespace alias",
			body: "using T = y::Two;\nnamespace ns { using T = x::One; struct S { void go(); }; }\nvoid ns::S::go(){ T t; t.run(); }",
			want: []string{"x::One::run"}, forbid: []string{"y::Two::run"},
		},
		{
			name: "call before a braced declarator is not a member definition",
			body: "namespace ns { using T = x::One; }\nusing T = y::Two;\nvoid f(){ auto a = ns::make(1), b{ [&]{ T t; t.a(); }() }; }",
			want: []string{"y::Two::a"}, forbid: []string{"x::One::a"},
		},
		{
			name: "lambda passed to a member call on a qualified call result is not a member definition",
			body: "namespace ns { using T = x::One; namespace ce = curl::easy; }\nusing T = y::Two;\nvoid f(){ ns::async(job).then([&]{ T t; t.a(); ce::perform(); }); }",
			want: []string{"y::Two::a"}, forbid: []string{"x::One::a", "curl::easy::perform"},
		},
		{
			name: "lambda passed through a qualified call's arrow or call result is not a member definition",
			body: "namespace ns { using T = x::One; }\nusing T = y::Two;\nvoid f(){ ns::get(x)->on([&]{ T t; t.a(); }); ns::run(1)([&]{ T u; u.b(); }); ns::Thread(cfg).start([&](int e){ T v; v.c(); }); }",
			want: []string{"y::Two::a", "y::Two::b", "y::Two::c"}, forbid: []string{"x::One::a", "x::One::b", "x::One::c"},
		},
		{
			name: "case label with a qualified call is not a member definition",
			body: "namespace ns { using T = x::One; }\nusing T = y::Two;\nvoid f(int k){ switch (k) { case ns::kind(): { T t; t.a(); } case ns::other(): if (k) { T u; u.b(); } } }",
			want: []string{"y::Two::a", "y::Two::b"}, forbid: []string{"x::One::a", "x::One::b"},
		},
		{
			name: "conditional operator before a qualified call is not a member definition",
			body: "namespace ns { using T = x::One; }\nusing T = y::Two;\nvoid f(bool c){ auto l = c ? ns::pick() : [&](int a){ T t; t.a(); }; auto m = ns::ok(1) ? [&]{ T u; u.b(); } : nullptr; }",
			want: []string{"y::Two::a", "y::Two::b"}, forbid: []string{"x::One::a", "x::One::b"},
		},
		{
			name:   "nested qualifier does not borrow an unrelated top-level class of the inner name",
			body:   "using T = y::Two;\nstruct B { using T = x::One; };\nstruct A { struct B { void f(); }; };\nvoid A::B::f(){ T t; t.run(); }",
			forbid: []string{"x::One::run"},
		},
		{
			name: "nested namespace path qualifies a member definition",
			body: "using T = y::Two;\nnamespace a::b { using T = x::One; struct S { void go(); }; }\nvoid a::b::S::go(){ T t; t.run(); }",
			want: []string{"x::One::run"}, forbid: []string{"y::Two::run"},
		},
		{
			name: "class template member whose return type is qualified keeps its own qualifier",
			body: "namespace ns { struct Result { using T = x::One; }; }\nusing T = y::Two;\ntemplate<class X> struct S { ns::Result go(); };\ntemplate<class X> ns::Result S<X>::go(){ T t; t.run(); return {}; }",
			want: []string{"y::Two::run"}, forbid: []string{"x::One::run"},
		},
		{
			name: "class template member returning a qualified pointer keeps its own qualifier",
			body: "namespace ns { struct Result { using T = x::One; }; }\nusing T = y::Two;\ntemplate<class X> struct S { ns::Result* go(); };\ntemplate<class X> ns::Result* S<X>::go(){ T t; t.run(); return nullptr; }",
			want: []string{"y::Two::run"}, forbid: []string{"x::One::run"},
		},
		{
			name: "class template member returning a template type keeps its own qualifier",
			body: "using T = y::Two;\ntemplate<class X> struct S { using T = x::One; std::vector<X> go(); };\ntemplate<class X> std::vector<X> S<X>::go(){ T t; t.run(); return {}; }",
			want: []string{"x::One::run"}, forbid: []string{"y::Two::run"},
		},
		{
			name: "class template member sees its class alias",
			body: "using T = y::Two;\ntemplate<class X> struct S { using T = x::One; void f(); };\ntemplate<class X> void S<X>::f(){ T t; t.run(); }",
			want: []string{"x::One::run"}, forbid: []string{"y::Two::run"},
		},
		{
			name: "class template member with a parenthesized default template argument sees its class alias",
			body: "using T = y::Two;\ntemplate<int N> struct S { using T = x::One; void f(); };\ntemplate<int N = (A ? 1 : 2)> void S<N>::f(){ T t; t.run(); }",
			want: []string{"x::One::run"}, forbid: []string{"y::Two::run"},
		},
		{
			name: "member with a decltype return type sees its class alias",
			body: "using T = y::Two;\nstruct S { using T = x::One; };\ndecltype(x) S::h(){ T t; t.run(); }",
			want: []string{"x::One::run"}, forbid: []string{"y::Two::run"},
		},
		{
			name: "member with a decltype(auto) return type sees its class alias",
			body: "using T = y::Two;\nstruct S { using T = x::One; };\ndecltype(auto) S::get(){ T t; t.run(); return 0; }",
			want: []string{"x::One::run"}, forbid: []string{"y::Two::run"},
		},
		{
			name: "member returning a function type sees its class alias",
			body: "using T = y::Two;\nstruct S { using T = x::One; };\nstd::function<void(int)> S::handler(){ T t; t.run(); return {}; }",
			want: []string{"x::One::run"}, forbid: []string{"y::Two::run"},
		},
		{
			name: "member after a parenthesized attribute sees its class alias",
			body: "using T = y::Two;\nstruct S { using T = x::One; };\n__attribute__((visibility(\"default\"))) void S::f(){ T t; t.run(); }",
			want: []string{"x::One::run"}, forbid: []string{"y::Two::run"},
		},
		{
			name: "class template member with a decltype ternary return type sees its class alias",
			body: "using T = y::Two;\nstruct S { using T = x::One; };\ntemplate<class X> decltype(c ? a : b) S<X>::h(){ T t; t.run(); }",
			want: []string{"x::One::run"}, forbid: []string{"y::Two::run"},
		},
		{
			name: "operator with a decltype(auto) return type sees its class alias",
			body: "using T = y::Two;\nstruct S { using T = x::One; };\ndecltype(auto) S::operator+(const S& o){ T t; t.run(); return o; }",
			want: []string{"x::One::run"}, forbid: []string{"y::Two::run"},
		},
		{
			name: "qualified call after a stream operator is not a member definition",
			body: "namespace ns { using T = x::One; }\nusing T = y::Two;\nvoid f(){ ASSERT_TRUE(ok) << ns::f() { T t; t.a(); } }",
			want: []string{"y::Two::a"}, forbid: []string{"x::One::a"},
		},
		{
			name: "qualified call after a loop condition is not a member definition",
			body: "namespace ns { using T = x::One; }\nusing T = y::Two;\nvoid f(){ while (x) ns::g() { T t; t.a(); } }",
			want: []string{"y::Two::a"}, forbid: []string{"x::One::a"},
		},
		{
			name: "qualified call in a macro definition is not a member definition",
			body: "namespace ns { using T = x::One; }\nusing T = y::Two;\n#define BEGIN(x) ns::f(x) {\nT t; t.a();\n#define END }\n",
			want: []string{"y::Two::a"}, forbid: []string{"x::One::a"},
		},
		{
			name: "qualified call in an array bound is not a member definition",
			body: "namespace ns { using T = x::One; }\nusing T = y::Two;\nvoid f(){ alignas(8) int buf[ns::size()] { T::zero() }; }",
			want: []string{"y::Two::zero"}, forbid: []string{"x::One::zero"},
		},
		{
			name: "lambda passed to a qualified call after a condition keeps an outer using-declaration",
			body: "using curl::easy::init;\nvoid f(bool c){ if (c) ns::f([&]{ init(); }); }",
			want: []string{"curl::easy::init"},
		},
		{
			name: "specialization qualifier with one nested template level sees its class alias",
			body: "using T = y::Two;\ntemplate<class X> struct S { using T = x::One; void f(); };\ntemplate<> void S<std::vector<int>>::f(){ T t; t.run(); }",
			want: []string{"x::One::run"}, forbid: []string{"y::Two::run"},
		},
		{
			name:   "specialization qualifier nested deeper than one level withholds",
			body:   "using T = y::Two;\ntemplate<class X> struct S { using T = x::One; void f(); };\ntemplate<> void S<std::map<int, std::pair<a, b>>>::f(){ T t; t.run(); }",
			forbid: []string{"y::Two::run", "x::One::run"},
		},
		{
			name: "template class head names the class, not the parameter",
			body: "template <class T> struct S { using U = ns::X; void f(){ U u; u.go(); } };",
			want: []string{"ns::X::go"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			refs, err := NewCppSymbolScanner().ScanSymbolRefs(context.Background(), writeTemp(t, "scope.cpp", tc.body))
			if err != nil {
				t.Fatal(err)
			}
			for _, want := range tc.want {
				if !contains(refs, want) {
					t.Errorf("missing %q in %v", want, refs)
				}
			}
			for _, bad := range tc.forbid {
				if contains(refs, bad) {
					t.Errorf("reported %q in %v", bad, refs)
				}
			}
		})
	}
}

// Each shape below used to produce a wrong reference. Each must now resolve to the right owner or be recorded
// as unresolved, and none may borrow an owner the call does not reach.
func TestCppConstructorOperatorAndArrayShapes(t *testing.T) {
	for _, tc := range []struct {
		name       string
		body       string
		want       []string
		forbid     []string
		unresolved []string // members that must be recorded as unresolved
	}{
		{
			name:   "operand in a member initializer is not a declaration",
			body:   "ns::A s;\nFoo::Foo(Other s) : rate_(ns::kRate *s) { s.close(); }",
			forbid: []string{"ns::kRate::close", "ns::A::close"}, unresolved: []string{"close"},
		},
		{
			name:   "braced member initializer keeps the constructor parameters",
			body:   "ns::A s;\nFoo::Foo(Other s) : b_{s} { s.close(); }",
			forbid: []string{"ns::A::close"}, unresolved: []string{"close"},
		},
		{
			name: "typed constructor parameter after member initializers",
			body: "Foo::Foo(ns::A s) : b_{s}, c_(2) { s.close(); }",
			want: []string{"ns::A::close"},
		},
		{
			name: "in-class constructor with member initializers",
			body: "struct F { public: F(ns::A s) noexcept : b_(s) { s.close(); } };",
			want: []string{"ns::A::close"},
		},
		{
			name: "out-of-line operator body withholds an outer using-declaration",
			body: "using curl::easy::init;\nns::A Foo::operator+(const ns::A& o) const { init(); o.merge(); return o; }",
			want: []string{"ns::A::merge"}, forbid: []string{"curl::easy::init"},
		},
		{
			name:   "constructor body after a braced member initializer withholds an outer using-declaration",
			body:   "using curl::easy::init;\nstruct F { F(); int b_; };\nF::F() : b_{1} { init(); }",
			forbid: []string{"curl::easy::init"},
		},
		{
			name:   "out-of-line comparison and conversion operators",
			body:   "using curl::easy::init;\nbool Foo::operator==(const Foo& o) const { init(); return true; }\nFoo::operator bool() const { init(); return true; }",
			forbid: []string{"curl::easy::init"},
		},
		{
			name:   "asymmetric operand spacing in call arguments",
			body:   "void f(Other s){ run(ns::kRate *s, [&]{ s.close(); }); }",
			forbid: []string{"ns::kRate::close"}, unresolved: []string{"close"},
		},
		{
			name: "template lambda parameter declares",
			body: "ns::B s;\nvoid f(){ auto l = []<class T>(ns::A s){ s.close(); }; }",
			want: []string{"ns::A::close"}, forbid: []string{"ns::B::close"},
		},
		{
			name: "lambda parameter inside call arguments still declares",
			body: "void f(){ run([&](ns::A* p){ p->close(); }); }",
			want: []string{"ns::A::close"},
		},
		{
			name: "array of smart pointers reaches the pointee only through an element",
			body: "void f(){ std::unique_ptr<ns::A> arr[4]; arr->reset(); arr[0].release(); arr[1]->go(); }",
			want: []string{"ns::A::go"}, forbid: []string{"ns::A::reset", "ns::A::release"}, unresolved: []string{"reset", "release"},
		},
		{
			name: "plain and pointer arrays",
			body: "void f(){ ns::A vals[4]; vals[0].a(); vals->b(); ns::B* ptrs[2]; ptrs[0]->c(); ptrs[1].d(); }",
			want: []string{"ns::A::a", "ns::A::b", "ns::B::c"}, forbid: []string{"ns::B::d"}, unresolved: []string{"d"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			located, unresolved, err := NewCppSymbolScanner().ScanUnresolvedSymbolRefs(context.Background(), writeTemp(t, "shape.cpp", tc.body))
			if err != nil {
				t.Fatal(err)
			}
			refs := refSymbols(located)
			for _, want := range tc.want {
				if !contains(refs, want) {
					t.Errorf("missing %q in %v", want, refs)
				}
			}
			for _, bad := range tc.forbid {
				if contains(refs, bad) {
					t.Errorf("reported %q in %v", bad, refs)
				}
			}
			for _, member := range tc.unresolved {
				found := false
				for _, u := range unresolved {
					found = found || u.Member == member
				}
				if !found {
					t.Errorf("%q not recorded as unresolved: %+v", member, unresolved)
				}
			}
		})
	}
}

// A function being declared or defined is not a call into it; a call keeps its reference.
func TestCppDefinitionIsNotAReference(t *testing.T) {
	for _, tc := range []struct {
		body   string
		want   []string
		forbid []string
	}{
		{"void S::go(){}\nns::A ns::make(){ return {}; }", nil, []string{"S::go", "ns::make"}},
		{"Foo::Foo() : a_(1) {}\nFoo::Foo(int) {}\nFoo::~Foo() noexcept {}", nil, []string{"Foo::Foo"}},
		{"void f(bool c){ int x = c ? ns::first() : ns::second(); ns::third(); }", []string{"ns::first", "ns::second", "ns::third"}, nil},
		{"ns::A f(){ return ns::make(); }", []string{"ns::make"}, nil},
		{"#define OPEN_SESSION curl::easy::init()\nvoid f(){ OPEN_SESSION; }", []string{"curl::easy::init"}, nil},
	} {
		refs, err := NewCppSymbolScanner().ScanSymbolRefs(context.Background(), writeTemp(t, "def.cpp", tc.body))
		if err != nil {
			t.Fatal(err)
		}
		for _, want := range tc.want {
			if !contains(refs, want) {
				t.Errorf("%q: missing %q in %v", tc.body, want, refs)
			}
		}
		for _, bad := range tc.forbid {
			if contains(refs, bad) {
				t.Errorf("%q: reported %q in %v", tc.body, bad, refs)
			}
		}
	}
}

// Scoped lookups stay linear on input built to make them expensive: deep nesting of alias-declaring
// namespaces, many classes of one name, and a flood of reopened namespaces.
func TestCppScopedNamesAdversarialInputStaysLinear(t *testing.T) {
	const size = 256 << 10
	for _, unit := range []string{
		"namespace n { using T = a::B; T t; t.go(); ",
		"struct S { using T = a::B; }; void S::f(){ T t; t.go(); } ",
		"namespace n { namespace ce = a::b; } namespace n { ce::f(); } ",
		"{ using T = a::B; T t; t.go(); ",
	} {
		in := strings.Repeat(unit, size/len(unit))
		start := time.Now()
		cppFileRefs(in, func(string, int) {}, func(string, string, []string, int) {})
		if d := time.Since(start); d > 30*time.Second {
			t.Errorf("scanning %d bytes of %q took %v", len(in), unit, d)
		}
	}
}

// Brace floods inside an alias-declaring namespace, where the scope record is built, must neither allocate per
// brace nor slow down; a `>(` flood exercises the lambda template-head check.
func TestCppScopedNamesBraceFloodAllocation(t *testing.T) {
	const size = 2 << 20
	for _, unit := range []string{"{", "{}", "a{}", ">("} {
		in := "namespace n { using T = a::B; " + strings.Repeat(unit, size/len(unit)) + " T t; t.go();"
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		start := time.Now()
		cppFileRefs(in, func(string, int) {}, func(string, string, []string, int) {})
		elapsed := time.Since(start)
		runtime.ReadMemStats(&after)
		if got := after.TotalAlloc - before.TotalAlloc; got > 64<<20 {
			t.Errorf("scanning %d bytes of %q allocated %d MiB", len(in), unit, got>>20)
		}
		if elapsed > 30*time.Second {
			t.Errorf("scanning %d bytes of %q took %v", len(in), unit, elapsed)
		}
	}
}
