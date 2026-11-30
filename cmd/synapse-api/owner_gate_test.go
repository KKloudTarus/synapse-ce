package main

import (
	"context"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"log/slog"
	"os"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/persistence/memory"
	"github.com/KKloudTarus/synapse-ce/internal/platform/config"
)

type gateTestClock struct{ ns atomic.Int64 }

func (c *gateTestClock) Now() time.Time { return time.Unix(0, c.ns.Load()) }

func quietLog() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

func gateOpen(g ownerGate) bool {
	select {
	case <-g.released:
		return true
	default:
		return false
	}
}

// TestTheLegacyAPIWaitsForTheControlOwnerLease: under the legacy owner the gate stays shut while a control
// worker holds its owner lease and opens once that lease is resigned, and a gated loop starts only then.
func TestTheLegacyAPIWaitsForTheControlOwnerLease(t *testing.T) {
	store := memory.NewLeaderStore()
	clock := &gateTestClock{}
	clock.ns.Store(time.Unix(1000, 0).UnixNano())
	cfg := config.Config{LeaderResource: "scheduler", LeaderTerm: 5 * time.Millisecond, SingletonOwner: config.SingletonOwnerLegacy}
	if _, _, err := store.Acquire(context.Background(), cfg.ControlOwnerResource(), "control-pod", time.Hour, clock.Now()); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	gate := newOwnerGate(ctx, cfg, store, clock, quietLog())
	var ran atomic.Bool
	started := make(chan struct{})
	go gate.then(func(context.Context) { ran.Store(true); close(started) })(ctx)
	time.Sleep(50 * time.Millisecond)
	if gateOpen(gate) || ran.Load() {
		t.Fatal("a legacy API loop started while the control owner lease was held")
	}
	if err := store.Resign(context.Background(), cfg.ControlOwnerResource(), "control-pod", clock.Now()); err != nil {
		t.Fatal(err)
	}
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("the gated loop never started after the control owner lease ended")
	}
}

// TestTheLegacyAPIGateOpensWhenTheControlLeaseExpires: a control worker that died without resigning blocks
// the legacy API for at most the rest of its term.
func TestTheLegacyAPIGateOpensWhenTheControlLeaseExpires(t *testing.T) {
	store := memory.NewLeaderStore()
	clock := &gateTestClock{}
	clock.ns.Store(time.Unix(1000, 0).UnixNano())
	cfg := config.Config{LeaderResource: "scheduler", LeaderTerm: 5 * time.Millisecond, SingletonOwner: config.SingletonOwnerLegacy}
	if _, _, err := store.Acquire(context.Background(), cfg.ControlOwnerResource(), "dead-pod", 15*time.Second, clock.Now()); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	gate := newOwnerGate(ctx, cfg, store, clock, quietLog())
	time.Sleep(30 * time.Millisecond)
	if gateOpen(gate) {
		t.Fatal("the gate opened inside the control lease term")
	}
	clock.ns.Add(int64(16 * time.Second))
	if !gate.wait(withTimeout(t, 5*time.Second)) {
		t.Fatal("the gate stayed shut after the control lease term expired")
	}
}

// TestTheOwnerGateIsOpenWhereNoControlLeaseApplies: under the control owner the API runs no gated loop, and
// a process without a lease reader shares its store with no control worker. A gate cancelled before it
// opens never runs the loop.
func TestTheOwnerGateIsOpenWhereNoControlLeaseApplies(t *testing.T) {
	store := memory.NewLeaderStore()
	clock := &gateTestClock{}
	clock.ns.Store(time.Unix(1000, 0).UnixNano())
	held := config.Config{LeaderResource: "scheduler", LeaderTerm: time.Millisecond}
	if _, _, err := store.Acquire(context.Background(), held.ControlOwnerResource(), "control-pod", time.Hour, clock.Now()); err != nil {
		t.Fatal(err)
	}
	control := held
	control.SingletonOwner = config.SingletonOwnerControl
	if !gateOpen(newOwnerGate(context.Background(), control, store, clock, quietLog())) {
		t.Fatal("the gate is shut under the control owner")
	}
	legacy := held
	legacy.SingletonOwner = config.SingletonOwnerLegacy
	if !gateOpen(newOwnerGate(context.Background(), legacy, nil, clock, quietLog())) {
		t.Fatal("the gate is shut without a lease reader")
	}
	ctx, cancel := context.WithCancel(context.Background())
	gate := newOwnerGate(ctx, legacy, store, clock, quietLog())
	cancel()
	var ran atomic.Bool
	gate.then(func(context.Context) { ran.Store(true) })(ctx)
	if ran.Load() {
		t.Fatal("a cancelled gate ran its loop")
	}
}

// TestEveryLegacyLoopStartsBehindTheOwnerGate: each go statement that an apiLoops gate grants, other than
// the control lease watch, starts through ownerGate, so a new legacy loop cannot skip the wait.
func TestEveryLegacyLoopStartsBehindTheOwnerGate(t *testing.T) {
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
	gateID := regexp.MustCompile(`apiLoops\["([a-z:-]+)"\]`)
	gated := map[string]int{}
	var stack []ast.Node
	ast.Inspect(file, func(n ast.Node) bool {
		if n == nil {
			stack = stack[:len(stack)-1]
			return true
		}
		stack = append(stack, n)
		stmt, ok := n.(*ast.GoStmt)
		if !ok {
			return true
		}
		for i := len(stack) - 2; i >= 0; i-- {
			ifStmt, ok := stack[i].(*ast.IfStmt)
			if !ok || i+1 >= len(stack) || stack[i+1] != ifStmt.Body {
				continue
			}
			for _, m := range gateID.FindAllStringSubmatch(text(ifStmt.Cond), -1) {
				if m[1] == "loop:control-owner-watch" {
					continue
				}
				if !strings.Contains(text(stmt), "ownerGate.") {
					t.Errorf("main.go:%d: a go statement under %s starts without the owner gate", fset.Position(stmt.Pos()).Line, m[0])
				}
				gated[m[1]]++
			}
		}
		return true
	})
	for id := range apiSingletonLoops(config.Config{}) {
		// The recon stale-run sweeper shares the sca gate.
		if id != "loop:control-owner-watch" && id != "loop:recon-stale-run-sweeper" && gated[id] == 0 {
			t.Errorf("found no gated go statement for %s", id)
		}
	}
}

func withTimeout(t *testing.T, d time.Duration) context.Context {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), d)
	t.Cleanup(cancel)
	return ctx
}
