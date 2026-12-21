package callgraph

import (
	"reflect"
	"testing"
)

func TestRootKindProperties(t *testing.T) {
	tests := []struct {
		kind       RootKind
		valid      bool
		executable bool
	}{
		{RootProgramMain, true, true},
		{RootProgramInit, true, true},
		{RootPackageInit, true, false},
		{RootRouteHandler, true, false},
		{RootExportedAPI, true, false},
		{RootUnclassified, false, false},
		{"", false, false},
		{"program-main", false, false},
	}
	reasons := map[string]RootKind{}
	for _, tt := range tests {
		if got := tt.kind.Valid(); got != tt.valid {
			t.Errorf("%q.Valid() = %v, want %v", tt.kind, got, tt.valid)
		}
		if got := tt.kind.Executable(); got != tt.executable {
			t.Errorf("%q.Executable() = %v, want %v", tt.kind, got, tt.executable)
		}
		if tt.valid {
			r := tt.kind.Reason()
			if prev, dup := reasons[r]; dup {
				t.Errorf("%q and %q share reason %q", tt.kind, prev, r)
			}
			reasons[r] = tt.kind
		}
	}
	if !RootProgramMain.Stronger(RootExportedAPI) || RootExportedAPI.Stronger(RootRouteHandler) || !RootRouteHandler.Stronger(RootExportedAPI) {
		t.Errorf("rank order wrong")
	}
	if RootKind("bogus").Stronger(RootExportedAPI) || !RootExportedAPI.Stronger("bogus") {
		t.Errorf("an invalid kind must never be stronger and always be weaker")
	}
}

func TestExecutableView(t *testing.T) {
	tests := []struct {
		name  string
		graph Graph
		want  ExecutableView
	}{
		{"no kinds", Graph{Entrypoints: []string{"m.main", "m.Exported"}}, ExecutableViewUnclassified},
		{"only invalid kinds", Graph{Entrypoints: []string{"m.X"}, RootKinds: map[string]RootKind{"m.X": "bogus"}}, ExecutableViewUnclassified},
		{"kinds only for non-entrypoints", Graph{Entrypoints: []string{"m.X"}, RootKinds: map[string]RootKind{"m.main": RootProgramMain}}, ExecutableViewUnclassified},
		{"library only", Graph{Entrypoints: []string{"m.X", "m.init"}, RootKinds: map[string]RootKind{"m.X": RootExportedAPI, "m.init": RootPackageInit}}, ExecutableViewUnavailable},
		{"program", Graph{Entrypoints: []string{"m.main", "m.X"}, RootKinds: map[string]RootKind{"m.main": RootProgramMain, "m.X": RootExportedAPI}}, ExecutableViewAvailable},
		{"program initializer only", Graph{Entrypoints: []string{"m.init"}, RootKinds: map[string]RootKind{"m.init": RootProgramInit}}, ExecutableViewAvailable},
		// One classified export does not prove the unclassified main is non-executable.
		{"mixed known and unknown", Graph{Entrypoints: []string{"app.main", "lib.Public"}, RootKinds: map[string]RootKind{"lib.Public": RootExportedAPI}}, ExecutableViewUnclassified},
		// A kind the reader does not recognize counts as unknown, not as non-executable.
		{"known export beside an unrecognized kind", Graph{Entrypoints: []string{"app.main", "lib.Public"}, RootKinds: map[string]RootKind{"app.main": "future_kind", "lib.Public": RootExportedAPI}}, ExecutableViewUnclassified},
		// A known executable root makes the view available even when another root is unknown.
		{"executable beside unknown", Graph{Entrypoints: []string{"app.main", "lib.X"}, RootKinds: map[string]RootKind{"app.main": RootProgramMain}}, ExecutableViewAvailable},
		{"no entrypoints", Graph{}, ExecutableViewUnclassified},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := tt.graph.ExecutableView(); got != tt.want {
				t.Errorf("ExecutableView() = %q, want %q", got, tt.want)
			}
		})
	}
}

func rootGraph(entrypoints []string, edges []Edge) Graph {
	return Graph{
		Entrypoints: entrypoints,
		Edges:       edges,
		RootKinds: map[string]RootKind{
			"m.main": RootProgramMain, "m.init": RootProgramInit,
			"l.Used": RootExportedAPI, "l.Unused": RootExportedAPI, "l.init": RootPackageInit,
		},
	}
}

func TestExecutablePathTo(t *testing.T) {
	edges := []Edge{
		{Caller: "m.main", Callees: []string{"l.Used"}},
		{Caller: "l.Used", Callees: []string{"l.helper"}},
		{Caller: "l.Unused", Callees: []string{"l.other"}},
		{Caller: "m.init", Callees: []string{"l.init"}},
		{Caller: "l.init", Callees: []string{"l.initOnly"}},
	}
	g := rootGraph([]string{"l.Unused", "l.Used", "l.init", "m.init", "m.main"}, edges)
	tests := []struct {
		target   string
		libRoot  RootKind
		execPath []string
	}{
		{"l.helper", RootExportedAPI, []string{"m.main", "l.Used", "l.helper"}},
		{"l.Used", RootExportedAPI, []string{"m.main", "l.Used"}},
		{"l.other", RootExportedAPI, nil},
		{"l.Unused", RootExportedAPI, nil},
		{"l.initOnly", RootPackageInit, []string{"m.init", "l.init", "l.initOnly"}},
		{"m.main", RootProgramMain, []string{"m.main"}},
		{"missing", "", nil},
		{"", "", nil},
	}
	for _, tt := range tests {
		t.Run(tt.target, func(t *testing.T) {
			got := g.ExecutablePathTo(tt.target)
			if !reflect.DeepEqual(got, tt.execPath) {
				t.Errorf("ExecutablePathTo(%q) = %v, want %v", tt.target, got, tt.execPath)
			}
			var libRoot RootKind
			if p := g.PathTo(tt.target); len(p) > 0 {
				libRoot = g.RootKindOf(p[0])
			}
			if libRoot != tt.libRoot {
				t.Errorf("library root kind for %q = %q, want %q", tt.target, libRoot, tt.libRoot)
			}
		})
	}
	// The library view keeps the uncalled export reachable; only the executable claim drops it.
	if !g.Reaches("l.other") {
		t.Errorf("library view must still reach l.other through the exported root")
	}
}

func TestExecutablePathStableUnderEntrypointOrder(t *testing.T) {
	// Two equal-length executable paths reach l.shared: the result must not depend on entrypoint order.
	edges := []Edge{
		{Caller: "m.main", Callees: []string{"l.shared"}},
		{Caller: "m.init", Callees: []string{"l.shared"}},
	}
	a := rootGraph([]string{"m.main", "m.init"}, edges)
	b := rootGraph([]string{"m.init", "m.main"}, edges)
	pa, pb := a.ExecutablePathTo("l.shared"), b.ExecutablePathTo("l.shared")
	if !reflect.DeepEqual(pa, pb) || len(pa) != 2 {
		t.Fatalf("executable path changed with entrypoint order: %v vs %v", pa, pb)
	}
	if !reflect.DeepEqual(a.ExecutableRoots(), []string{"m.init", "m.main"}) {
		t.Errorf("ExecutableRoots() = %v, want sorted executable roots", a.ExecutableRoots())
	}
}

func TestRootKindOfIgnoresInvalidKinds(t *testing.T) {
	g := Graph{Entrypoints: []string{"m.main"}, RootKinds: map[string]RootKind{"m.main": "main"}}
	if got := g.RootKindOf("m.main"); got != RootUnclassified {
		t.Errorf("RootKindOf with an invalid kind = %q, want unclassified", got)
	}
	if g.ExecutablePathTo("m.main") != nil {
		t.Errorf("an invalid kind must not create an executable root")
	}
}
