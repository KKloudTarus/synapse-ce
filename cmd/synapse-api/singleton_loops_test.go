package main

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/platform/config"
)

// TestTheAPIRunsOnlyTheSingletonsItsOwnerAssigns: under legacy the API runs every global loop and does not
// watch a control lease; under control it runs only the ones that have not moved and watches the lease.
func TestTheAPIRunsOnlyTheSingletonsItsOwnerAssigns(t *testing.T) {
	moved := []string{"loop:identity-maintenance", "loop:identity-alert-delivery", "loop:fleet-audit-reconcile", "loop:approval-sweeper", "loop:sca-stale-scan-sweeper", "loop:recon-stale-run-sweeper", "lease:api-elector", "loop:promotion-reconcile", "loop:detection-reconcile", "loop:response-reconcile"}
	var stays []string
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
	// The deliberate exception: with live response execution on, the API keeps its response loop under
	// either owner, because only it holds the live executor posture. Every other gate ignores the switch.
	for _, owner := range []config.SingletonOwner{config.SingletonOwnerLegacy, config.SingletonOwnerControl} {
		live := apiSingletonLoops(config.Config{SingletonOwner: owner, ResponseExecutionEnabled: true})
		plain := apiSingletonLoops(config.Config{SingletonOwner: owner})
		if !live["loop:response-reconcile"] {
			t.Fatalf("owner=%s with live response execution: the API must run loop:response-reconcile", owner)
		}
		for id, runs := range plain {
			if id != "loop:response-reconcile" && live[id] != runs {
				t.Fatalf("owner=%s: live response execution changed the %s gate", owner, id)
			}
		}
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

// TestReconcilerBarriersRunUnderEveryOwner: the promotion, detection and response startup barriers in
// main.go sit outside every owner gate, so the API runs them under legacy and control alike, while each periodic loop
// starts only inside its own gate.
func TestReconcilerBarriersRunUnderEveryOwner(t *testing.T) {
	calls := reconcilerCalls(t)
	cases := []struct {
		runner, loop string
	}{
		{runner: "promotionRunner", loop: "loop:promotion-reconcile"},
		{runner: "detectionRunner", loop: "loop:detection-reconcile"},
		{runner: "responseRunner", loop: "loop:response-reconcile"},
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

// TestResponseBarrierFailsClosedUnderEveryOwner: with live execution on, a failed response startup run
// stops the API under legacy and control alike. The exit sits inside the barrier's error branch and
// outside every owner gate.
func TestResponseBarrierFailsClosedUnderEveryOwner(t *testing.T) {
	var exits [][]string
	for _, conds := range reconcilerCalls(t)["os.Exit"] {
		joined := strings.Join(conds, " && ")
		if strings.Contains(joined, "cfg.ResponseExecutionEnabled") && strings.Contains(joined, "responseRunner != nil") {
			exits = append(exits, conds)
		}
	}
	if len(exits) != 1 {
		t.Fatalf("main.go has %d fail-closed exits for the response barrier, want 1", len(exits))
	}
	for _, cond := range exits[0] {
		if strings.Contains(cond, "apiLoops") {
			t.Fatalf("the response barrier exit is gated by %s; it must hold under every owner", cond)
		}
	}
	if !slices.Contains(exits[0], "startupErr != nil") {
		t.Fatalf("the response barrier exit runs under %v, want it inside the startup error branch", exits[0])
	}
}

// TestTheAPIPassesTheHaltWriterToTheResponseBuilder: only the API holds the narrowly privileged halt-writer
// identity, and an operator halt advances the generation through it. The builder leaves the writer unset
// when the field is nil, so dropping it from main.go would silently fall back to the runtime role.
func TestTheAPIPassesTheHaltWriterToTheResponseBuilder(t *testing.T) {
	file, err := parser.ParseFile(token.NewFileSet(), "main.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	found := 0
	ast.Inspect(file, func(n ast.Node) bool {
		lit, ok := n.(*ast.CompositeLit)
		if !ok {
			return true
		}
		sel, ok := lit.Type.(*ast.SelectorExpr)
		if !ok || sel.Sel.Name != "Deps" {
			return true
		}
		if pkg, ok := sel.X.(*ast.Ident); !ok || pkg.Name != "responsecompose" {
			return true
		}
		for _, elt := range lit.Elts {
			kv, ok := elt.(*ast.KeyValueExpr)
			if !ok {
				continue
			}
			key, keyOK := kv.Key.(*ast.Ident)
			value, valueOK := kv.Value.(*ast.Ident)
			if keyOK && valueOK && key.Name == "HaltWriter" && value.Name == "haltWriter" {
				found++
			}
		}
		return true
	})
	if found != 1 {
		t.Fatalf("main.go passes HaltWriter: haltWriter to responsecompose.Deps %d times, want 1", found)
	}
}

func TestScanAdmissionIsIndependentOfSnapshotAndWorkerRoles(t *testing.T) {
	calls := reconcilerCalls(t)
	if got := calls["scaService.SetScanAdmissionTransactions"]; len(got) != 1 || len(got[0]) != 0 {
		t.Fatalf("admission transaction must be wired for every API role, got gates %v", got)
	}
	if got := calls["scaService.SetScanRunProvenance"]; len(got) != 1 || !slices.Equal(got[0], []string{"cfg.AssessmentSnapshotEnabled"}) {
		t.Fatalf("native writer must remain behind the snapshot flag, got gates %v", got)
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
		if !ok || (recv.Name != "promotionRunner" && recv.Name != "detectionRunner" && recv.Name != "responseRunner" && recv.Name != "scaService" && recv.Name != "os") {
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
