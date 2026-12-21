package taintcallgraph

import (
	"bytes"
	"reflect"
	"strings"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/domain/callgraph"
)

func TestEncodeParseCarriesRootKinds(t *testing.T) {
	g := &callgraph.Graph{
		Entrypoints: []string{"m.main", "m.init", "l.Unused"},
		Edges:       []callgraph.Edge{{Caller: "m.main", Callees: []string{"l.Used"}}},
		RootKinds: map[string]callgraph.RootKind{
			"m.main": callgraph.RootProgramMain, "m.init": callgraph.RootProgramInit, "l.Unused": callgraph.RootExportedAPI,
		},
	}
	var buf bytes.Buffer
	if err := EncodeGraph(&buf, g); err != nil {
		t.Fatal(err)
	}
	got, _, err := parseCallgraph(buf.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got.RootKinds, g.RootKinds) {
		t.Fatalf("root kinds = %v, want %v", got.RootKinds, g.RootKinds)
	}
	if got.ExecutableView() != callgraph.ExecutableViewAvailable {
		t.Errorf("executable view after round trip = %q", got.ExecutableView())
	}
}

// TestParseRootKindsDropsUntrustedEntries pins the fail-safe parse: a kind for a symbol that is not a
// declared entrypoint, or a kind the server does not know, never creates an executable root. The
// discarded kind leaves its entrypoint unclassified, so one classified export does not make the view
// unavailable.
func TestParseRootKindsDropsUntrustedEntries(t *testing.T) {
	raw := `{"protocol_version":"` + protocolVersion + `","entrypoints":["l.X","l.Y"],` +
		`"root_kinds":{"l.X":"exported_api","l.Y":"main","m.main":"program_main","":"program_main"}}`
	g, _, err := parseCallgraph([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]callgraph.RootKind{"l.X": callgraph.RootExportedAPI}
	if !reflect.DeepEqual(g.RootKinds, want) {
		t.Fatalf("root kinds = %v, want %v", g.RootKinds, want)
	}
	if g.ExecutableView() != callgraph.ExecutableViewUnclassified {
		t.Errorf("executable view = %q, want unclassified", g.ExecutableView())
	}
}

// TestParseWithoutRootKindsIsUnclassified pins compatibility with a producer that predates root kinds.
func TestParseWithoutRootKindsIsUnclassified(t *testing.T) {
	raw := `{"protocol_version":"` + protocolVersion + `","entrypoints":["m.main"]}`
	g, _, err := parseCallgraph([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	if g.RootKinds != nil || g.ExecutableView() != callgraph.ExecutableViewUnclassified {
		t.Fatalf("missing root_kinds must read as unclassified, got %v / %q", g.RootKinds, g.ExecutableView())
	}
	var buf bytes.Buffer
	if err := EncodeGraph(&buf, &callgraph.Graph{Entrypoints: []string{"m.main"}}); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(buf.String(), "root_kinds") {
		t.Errorf("a graph without kinds must not emit a root_kinds key: %s", buf.String())
	}
}
