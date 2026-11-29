package main

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"strings"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/platform/config"
)

// TestTheAPIRunsOnlyTheSingletonsItsOwnerAssigns: under legacy the API runs every global loop and does not
// watch a control lease; under control it runs only the ones that have not moved and watches the lease.
func TestTheAPIRunsOnlyTheSingletonsItsOwnerAssigns(t *testing.T) {
	moved := []string{"loop:identity-maintenance", "loop:identity-alert-delivery", "loop:fleet-audit-reconcile", "loop:approval-sweeper", "loop:sca-stale-scan-sweeper", "loop:recon-stale-run-sweeper", "lease:api-elector", "loop:promotion-reconcile", "loop:detection-reconcile"}
	stays := []string{"loop:response-reconcile"}
	legacy := apiSingletonLoops(config.Config{SingletonOwner: config.SingletonOwnerLegacy})
	control := apiSingletonLoops(config.Config{SingletonOwner: config.SingletonOwnerControl})
	for _, id := range moved {
		if !legacy[id] || control[id] {
			t.Fatalf("%s: legacy=%v control=%v, want only legacy", id, legacy[id], control[id])
		}
	}
	for _, id := range stays {
		if !legacy[id] || !control[id] {
			t.Fatalf("%s: legacy=%v control=%v, want both", id, legacy[id], control[id])
		}
	}
	if legacy["loop:control-owner-watch"] || !control["loop:control-owner-watch"] {
		t.Fatal("the control lease watch must run under control only")
	}
	// Every gate names a row of the ownership inventory.
	doc, err := os.ReadFile("../../docs/guide/background-ownership.md")
	if err != nil {
		t.Fatal(err)
	}
	for id := range legacy {
		if !strings.Contains(string(doc), "| "+id+" |") {
			t.Fatalf("%s is not a row in background-ownership.md", id)
		}
	}
}

// TestMainReadsEveryOwnerGate: every gate in apiSingletonLoops is read by main.go, so the owner setting
// cannot be bypassed by a loop that forgot to ask. The recon stale-run sweeper shares the sca gate.
func TestMainReadsEveryOwnerGate(t *testing.T) {
	source, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatal(err)
	}
	for id := range apiSingletonLoops(config.Config{}) {
		if id == "loop:recon-stale-run-sweeper" {
			continue
		}
		if !strings.Contains(string(source), `apiLoops["`+id+`"]`) {
			t.Fatalf("main.go never reads the %s gate", id)
		}
	}
}

// TestReconcilerBarriersRunUnderEveryOwner: the promotion and detection startup barriers in main.go sit
// outside every owner gate, so the API runs them under legacy and control alike, while each periodic loop
// starts only inside its own gate.
func TestReconcilerBarriersRunUnderEveryOwner(t *testing.T) {
	calls := reconcilerCalls(t)
	cases := []struct {
		runner, loop string
	}{
		{runner: "promotionRunner", loop: "loop:promotion-reconcile"},
		{runner: "detectionRunner", loop: "loop:detection-reconcile"},
	}
	for _, tc := range cases {
		t.Run(tc.runner, func(t *testing.T) {
			barriers := calls[tc.runner+".RunOnce"]
			if len(barriers) != 1 {
				t.Fatalf("main.go calls %s.RunOnce %d times, want 1", tc.runner, len(barriers))
			}
			for _, cond := range barriers[0] {
				if strings.Contains(cond, "apiLoops") {
					t.Fatalf("the %s barrier is gated by %s; it must run under every owner", tc.runner, cond)
				}
			}
			loops := calls[tc.runner+".RunPeriodic"]
			if len(loops) != 1 {
				t.Fatalf("main.go calls %s.RunPeriodic %d times, want 1", tc.runner, len(loops))
			}
			gate := `apiLoops["` + tc.loop + `"]`
			gated := false
			for _, cond := range loops[0] {
				gated = gated || cond == gate
			}
			if !gated {
				t.Fatalf("%s.RunPeriodic runs under %v, want it inside %s", tc.runner, loops[0], gate)
			}
		})
	}
}

// reconcilerCalls maps "runner.Method" to the if-conditions enclosing each call of it in main.go.
func reconcilerCalls(t *testing.T) map[string][][]string {
	t.Helper()
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "main.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	source, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatal(err)
	}
	text := func(n ast.Node) string {
		return string(source[fset.Position(n.Pos()).Offset:fset.Position(n.End()).Offset])
	}
	out := map[string][][]string{}
	var stack []ast.Node
	ast.Inspect(file, func(n ast.Node) bool {
		if n == nil {
			stack = stack[:len(stack)-1]
			return true
		}
		stack = append(stack, n)
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		sel, ok := call.Fun.(*ast.SelectorExpr)
		if !ok {
			return true
		}
		recv, ok := sel.X.(*ast.Ident)
		if !ok || (recv.Name != "promotionRunner" && recv.Name != "detectionRunner") {
			return true
		}
		var conds []string
		for i := len(stack) - 2; i >= 0; i-- {
			// Only count the if-statement whose body holds the call, not one whose condition does.
			if stmt, ok := stack[i].(*ast.IfStmt); ok && i+1 < len(stack) && stack[i+1] == stmt.Body {
				conds = append(conds, text(stmt.Cond))
			}
		}
		key := recv.Name + "." + sel.Sel.Name
		out[key] = append(out[key], conds)
		return true
	})
	return out
}
