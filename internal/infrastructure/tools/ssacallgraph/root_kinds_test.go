package ssacallgraph

import (
	"context"
	"reflect"
	"testing"

	domaincg "github.com/KKloudTarus/synapse-ce/internal/domain/callgraph"
)

// rootFixture is a sanitized program module: package main calls into lib and svc, registers one route
// handler, and lib's initializer calls a helper. lib and svc also export symbols nothing calls. reversed
// writes the same program with imports, declarations and files in the opposite order.
func rootFixture(reversed bool) map[string]string {
	mainGo := `package main

import (
	"net/http"

	"rootfix/lib"
	"rootfix/svc"
)

func main() {
	lib.A()
	lib.B()
	svc.Run()
	http.HandleFunc("/x", handle)
}

func handle(w http.ResponseWriter, r *http.Request) {}
`
	libA := `package lib

func A()       { helperA() }
func helperA() {}
func B()       { mid() }
func mid()     { deep() }
func deep()    {}
`
	libB := `package lib

var initialized bool

func init() { initOnly() }

func initOnly() { initialized = true }

// Unused is exported but nothing in the module calls it.
func Unused()       { unusedHelper() }
func unusedHelper() {}
func dead()         {}
`
	svcGo := `package svc

func Run()   {}
func Extra() {}
func dead()  {}
`
	if reversed {
		mainGo = `package main

import (
	"rootfix/svc"
	"rootfix/lib"
	"net/http"
)

func handle(w http.ResponseWriter, r *http.Request) {}

func main() {
	lib.A()
	lib.B()
	svc.Run()
	http.HandleFunc("/x", handle)
}
`
		libA, libB = `package lib

func deep()    {}
func mid()     { deep() }
func B()       { mid() }
func helperA() {}
func A()       { helperA() }
`, `package lib

func dead()         {}
func unusedHelper() {}

// Unused is exported but nothing in the module calls it.
func Unused() { unusedHelper() }

func initOnly() { initialized = true }

func init() { initOnly() }

var initialized bool
`
		return map[string]string{
			"go.mod": "module rootfix\n\ngo 1.21\n", "main.go": mainGo,
			"lib/z_first.go": libA, "lib/a_second.go": libB, "svc/svc.go": svcGo,
		}
	}
	return map[string]string{
		"go.mod": "module rootfix\n\ngo 1.21\n", "main.go": mainGo,
		"lib/a.go": libA, "lib/b.go": libB, "svc/svc.go": svcGo,
	}
}

// libraryOnlyFixture has no package main: every root is library surface, so no executable claim is possible.
func libraryOnlyFixture() map[string]string {
	return map[string]string{
		"go.mod": "module libonly\n\ngo 1.21\n",
		"pkg/pkg.go": `package pkg

func init() { initHelper() }

func initHelper() {}

func Exported() { inner() }
func inner()    {}
`,
	}
}

// rootLabel is one adjudicated symbol: whether the library view reaches it and from which root kind, and
// whether an executable root reaches it and from which executable kind.
type rootLabel struct {
	symbol      string
	library     bool
	libraryRoot domaincg.RootKind
	executable  bool
	execRoot    domaincg.RootKind
}

type rootObservation struct {
	library     bool
	libraryRoot domaincg.RootKind
	executable  bool
	execRoot    domaincg.RootKind
	path        []string
	execPath    []string
}

func observeRoot(g *domaincg.Graph, symbol string) rootObservation {
	o := rootObservation{path: g.PathTo(symbol), execPath: g.ExecutablePathTo(symbol)}
	if len(o.path) > 0 {
		o.library, o.libraryRoot = true, g.RootKindOf(o.path[0])
	}
	if len(o.execPath) > 0 {
		o.executable, o.execRoot = true, g.RootKindOf(o.execPath[0])
	}
	return o
}

// TestRootKindsSeparateExecutableFromLibraryRoots reconciles 16 labels across a program module and a
// library-only module (#2000): the eight symbols the program calls (including one reached only through a
// package initializer and one only through a registered route handler) have executable paths; uncalled
// exports stay reachable in the library view with their exported_api reason but get no executable path;
// uncalled unexported symbols are unreachable; and a module without package main reports the executable
// view as unavailable while keeping its library-view roots and reasons.
func TestRootKindsSeparateExecutableFromLibraryRoots(t *testing.T) {
	const (
		main    = domaincg.RootProgramMain
		pinit   = domaincg.RootProgramInit
		pkgInit = domaincg.RootPackageInit
		api     = domaincg.RootExportedAPI
		route   = domaincg.RootRouteHandler
	)
	program := []rootLabel{
		{"rootfix/lib.A", true, api, true, main},
		{"rootfix/lib.helperA", true, api, true, main},
		{"rootfix/lib.B", true, api, true, main},
		{"rootfix/lib.mid", true, api, true, main},
		{"rootfix/lib.deep", true, api, true, main},
		{"rootfix/svc.Run", true, api, true, main},
		{"rootfix/lib.initOnly", true, pkgInit, true, pinit},
		{"rootfix.handle", true, route, true, main},
		{"rootfix/lib.Unused", true, api, false, ""},
		{"rootfix/lib.unusedHelper", true, api, false, ""},
		{"rootfix/svc.Extra", true, api, false, ""},
		{"rootfix/lib.dead", false, "", false, ""},
		{"rootfix/svc.dead", false, "", false, ""},
	}
	library := []rootLabel{
		{"libonly/pkg.Exported", true, api, false, ""},
		{"libonly/pkg.inner", true, api, false, ""},
		{"libonly/pkg.initHelper", true, pkgInit, false, ""},
	}
	if total := len(program) + len(library); total != 16 {
		t.Fatalf("fixture must adjudicate 16 labels, has %d", total)
	}
	executable := 0
	for _, l := range program {
		if l.executable {
			executable++
		}
	}
	if executable != 8 {
		t.Fatalf("fixture must have 8 executable labels, has %d", executable)
	}

	ctx := context.Background()
	forward, err := BuildGraph(ctx, writeModule(t, rootFixture(false)))
	if err != nil {
		t.Fatalf("build program fixture: %v", err)
	}
	reordered, err := BuildGraph(ctx, writeModule(t, rootFixture(true)))
	if err != nil {
		t.Fatalf("build reordered program fixture: %v", err)
	}
	libOnly, err := BuildGraph(ctx, writeModule(t, libraryOnlyFixture()))
	if err != nil {
		t.Fatalf("build library-only fixture: %v", err)
	}

	if v := forward.ExecutableView(); v != domaincg.ExecutableViewAvailable {
		t.Fatalf("program fixture executable view = %q, want available", v)
	}
	if v := libOnly.ExecutableView(); v != domaincg.ExecutableViewUnavailable {
		t.Fatalf("library-only fixture executable view = %q, want unavailable", v)
	}

	check := func(t *testing.T, g *domaincg.Graph, labels []rootLabel) {
		t.Helper()
		for _, l := range labels {
			o := observeRoot(g, l.symbol)
			if o.library != l.library || o.libraryRoot != l.libraryRoot {
				t.Errorf("%s library view = (%v, %q) path %v, want (%v, %q)", l.symbol, o.library, o.libraryRoot, o.path, l.library, l.libraryRoot)
			}
			if o.executable != l.executable || o.execRoot != l.execRoot {
				t.Errorf("%s executable view = (%v, %q) path %v, want (%v, %q)", l.symbol, o.executable, o.execRoot, o.execPath, l.executable, l.execRoot)
			}
			if o.executable && o.execPath[len(o.execPath)-1] != l.symbol {
				t.Errorf("%s executable path %v does not end at the symbol", l.symbol, o.execPath)
			}
		}
	}
	check(t, forward, program)
	check(t, libOnly, library)

	// Stable explanations: the reordered program yields the same paths, executable paths and root kinds.
	for _, l := range program {
		a, b := observeRoot(forward, l.symbol), observeRoot(reordered, l.symbol)
		if !reflect.DeepEqual(a, b) {
			t.Errorf("%s changed under reordering: %+v vs %+v", l.symbol, a, b)
		}
	}
	if !reflect.DeepEqual(forward.RootKinds, reordered.RootKinds) {
		t.Errorf("root kinds changed under reordering")
	}
}

// TestRootKindsKeepConservativeRootSet pins that classification did not shrink the library-view root set:
// every exported first-party symbol and every initializer is still an entrypoint, and every entrypoint has a
// recorded kind.
func TestRootKindsKeepConservativeRootSet(t *testing.T) {
	g, err := BuildGraph(context.Background(), writeModule(t, rootFixture(false)))
	if err != nil {
		t.Fatalf("build: %v", err)
	}
	for _, want := range []string{"rootfix.main", "rootfix.init", "rootfix/lib.init", "rootfix/lib.A", "rootfix/lib.Unused", "rootfix/svc.Extra", "rootfix.handle"} {
		if !contains(g.Entrypoints, want) {
			t.Errorf("entrypoint %s missing; got %v", want, g.Entrypoints)
		}
	}
	for _, e := range g.Entrypoints {
		if g.RootKindOf(e) == domaincg.RootUnclassified {
			t.Errorf("entrypoint %s has no root kind", e)
		}
	}
	if got := g.RootKindOf("rootfix.main"); got != domaincg.RootProgramMain {
		t.Errorf("rootfix.main kind = %q, want program_main", got)
	}
	if got := g.RootKindOf("rootfix.init"); got != domaincg.RootProgramInit {
		t.Errorf("rootfix.init kind = %q, want program_init", got)
	}
	if !hasEdge(g, "rootfix.main", "rootfix.handle") {
		t.Errorf("registering function must lead to the registered handler")
	}
}
