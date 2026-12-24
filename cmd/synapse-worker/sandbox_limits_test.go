package main

import (
	"maps"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/composition/workerroles"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/sandbox"
	"github.com/KKloudTarus/synapse-ce/internal/platform/config"
)

func TestRunnerUsable(t *testing.T) {
	limits := config.Config{SandboxMemMax: 512 << 20, SandboxPidsMax: 256}
	unlimited := &sandbox.Runner{}
	if runnerUsable(limits, unlimited) {
		t.Fatal("a runner that cannot apply the configured limits refuses every tool")
	}
	if runnerUsable(config.Config{SandboxPidsMax: 256}, unlimited) {
		t.Fatal("one configured limit is enough to need a limiter")
	}
	if !runnerUsable(limits, nil) {
		t.Fatal("development without a scan sandbox must keep scanning")
	}
	if !runnerUsable(config.Config{}, unlimited) {
		t.Fatal("a deployment without configured limits needs no limiter")
	}
}

func TestClaimableHandlersWithholdWorkWithoutLimits(t *testing.T) {
	all := append(workerroles.ControlKinds(), workerroles.ExecutionKinds()...)
	for _, tc := range []struct {
		name                    string
		scan, tools, egressLive bool
		withheld                []string
	}{
		{"both runners limited", true, true, true, nil},
		{"scan runner without limits", false, true, true, []string{"sca"}},
		{"tool runner without limits", true, false, true, []string{"agent", "cspm", "dast_run", "recon"}},
		{"tool runner without limits or egress", true, false, false, []string{"agent", "cspm", "recon"}},
		{"no runner has limits", false, false, true, workerroles.ExecutionKinds()},
	} {
		t.Run(tc.name, func(t *testing.T) {
			handlers := handlersFor(all...)
			got := slices.Sorted(maps.Keys(claimableHandlers(handlers, tc.scan, tc.tools, tc.egressLive)))
			want := slices.DeleteFunc(slices.Sorted(maps.Keys(handlers)), func(kind string) bool { return slices.Contains(tc.withheld, kind) })
			if !slices.Equal(got, want) {
				t.Fatalf("claimable = %v, want %v", got, want)
			}
			if len(handlers) != len(all) {
				t.Fatal("the composed handler set was changed; the claim set check reads it")
			}
		})
	}
}

// TestClaimLoopsGetOnlyClaimableHandlers pins the wiring in main: the claim set is decided before the launch
// gate, a worker with nothing left to claim stops, and both claim loops behind the gate use the result.
func TestClaimLoopsGetOnlyClaimableHandlers(t *testing.T) {
	source, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatal(err)
	}
	src := string(source)
	decide := strings.Index(src, "claimable := claimableHandlers(handlers, runnerUsable(cfg, scaSandbox), runnerUsable(cfg, sb), egressLive)")
	gate := strings.Index(src, "gateErr := runLaunchGate(")
	if decide < 0 || gate < decide {
		t.Fatalf("claim set decided at %d must precede the launch gate at %d", decide, gate)
	}
	if !strings.Contains(src[decide:gate], "|| len(claimable) == 0 {\n\t\t\tos.Exit(exitLaunchGateFailed)") {
		t.Fatal("a worker with nothing to claim must stop: a claim without kinds takes every kind")
	}
	if got := strings.Count(src[gate:], "runWorkerRuntime(shutdown, cfg, queue, claimable, "); got != 2 {
		t.Fatalf("%d claim loops behind the gate use the claimable set, want 2", got)
	}
}

// TestWorkerRunnersAwaitTheirLimits pins both runners that the worker keeps to the constructor that retries.
func TestWorkerRunnersAwaitTheirLimits(t *testing.T) {
	for _, path := range []string{"main.go", "../../internal/composition/scacompose/scacompose.go"} {
		source, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Count(string(source), "sandbox.NewRunnerAwaitingLimits(limitsCtx, ") != 1 || strings.Contains(string(source), "sandbox.NewRunner(") {
			t.Errorf("%s must build its runner with NewRunnerAwaitingLimits, not with NewRunner", path)
		}
	}
}
