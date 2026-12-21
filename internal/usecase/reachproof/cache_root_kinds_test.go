package reachproof

import (
	"context"
	"reflect"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/domain/callgraph"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/reachability"
)

// TestCacheKeepsRootKindsAndExecutablePaths pins that a cached Analysis returns the root-kind fields intact and
// shares no mutable slice or map with the stored copy.
func TestCacheKeepsRootKindsAndExecutablePaths(t *testing.T) {
	stored := &reachability.Analysis{
		Results: []reachability.Result{{
			Symbol: "l.helper", Reachable: true, Path: []string{"l.Used", "l.helper"},
			RootKind: callgraph.RootExportedAPI, ExecutablePath: []string{"m.main", "l.Used", "l.helper"},
		}},
		Entrypoints:    []string{"l.Used", "m.main"},
		ExecutableView: callgraph.ExecutableViewAvailable,
		RootKinds:      map[string]callgraph.RootKind{"m.main": callgraph.RootProgramMain, "l.Used": callgraph.RootExportedAPI},
	}
	ctx := context.Background()
	c := NewInMemoryCache()
	if err := c.Put(ctx, "fp", stored); err != nil {
		t.Fatal(err)
	}
	got, hit, err := c.Get(ctx, "fp")
	if err != nil || !hit {
		t.Fatalf("get: hit=%v err=%v", hit, err)
	}
	if !reflect.DeepEqual(got, stored) {
		t.Fatalf("cached analysis = %+v, want %+v", got, stored)
	}
	got.Results[0].ExecutablePath[0] = "mutated"
	got.RootKinds["m.main"] = callgraph.RootExportedAPI
	again, _, _ := c.Get(ctx, "fp")
	if again.Results[0].ExecutablePath[0] != "m.main" || again.RootKinds["m.main"] != callgraph.RootProgramMain {
		t.Errorf("cached analysis shares mutable state with a returned copy")
	}
}
