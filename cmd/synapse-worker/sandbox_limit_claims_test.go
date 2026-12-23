package main

import (
	"bytes"
	"log/slog"
	"os"
	"sort"
	"strings"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/composition/workerroles"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/sandbox"
	"github.com/KKloudTarus/synapse-ce/internal/platform/config"
	cspmuc "github.com/KKloudTarus/synapse-ce/internal/usecase/cspm"
	dastrunuc "github.com/KKloudTarus/synapse-ce/internal/usecase/dastrun"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/orchestrator"
	reconuc "github.com/KKloudTarus/synapse-ce/internal/usecase/recon"
	scauc "github.com/KKloudTarus/synapse-ce/internal/usecase/sca"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/worker"
)

func workerTestHandlers() map[string]worker.Handler {
	handlers := map[string]worker.Handler{}
	for _, kind := range append(workerroles.ControlKinds(), workerroles.ExecutionKinds()...) {
		handlers[kind] = worker.HandlerFunc(nil)
	}
	return handlers
}

func sortedKeys(handlers map[string]worker.Handler) []string {
	out := make([]string, 0, len(handlers))
	for kind := range handlers {
		out = append(out, kind)
	}
	sort.Strings(out)
	return out
}

func TestWorkerWithholdsExecutionKindsWithoutEnforcedRunnerLimits(t *testing.T) {
	workerKinds := []string{reconuc.JobKind, dastrunuc.JobKind, cspmuc.JobKind, orchestrator.JobKind}
	scanKind := []string{scauc.ScanJobKind}
	for _, tc := range []struct {
		name       string
		limits     sandboxLimitState
		withheld   []string
		keptWorker []string
	}{
		{
			// A scan runs its taint analyzers in the worker runner, so it needs both.
			name:     "worker runner unlimited withholds scans too",
			limits:   sandboxLimitState{Worker: false, SCA: true},
			withheld: append(append([]string{}, workerKinds...), scanKind...),
		},
		{
			name:       "sca runner unlimited withholds only scans",
			limits:     sandboxLimitState{Worker: true, SCA: false},
			withheld:   scanKind,
			keptWorker: workerKinds,
		},
		{
			name:     "both runners unlimited withhold every execution kind",
			limits:   sandboxLimitState{Worker: false, SCA: false},
			withheld: append(append([]string{}, workerKinds...), scanKind...),
		},
		{
			name:       "both runners enforced withhold nothing",
			limits:     sandboxLimitState{Worker: true, SCA: true},
			keptWorker: append(append([]string{}, workerKinds...), scanKind...),
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var logs bytes.Buffer
			got := withholdUnenforcedRunnerKinds(workerTestHandlers(), tc.limits, slog.New(slog.NewTextHandler(&logs, nil)))
			gotKeys := sortedKeys(got)
			wantKept := append([]string{}, workerroles.ControlKinds()...)
			wantKept = append(wantKept, tc.keptWorker...)
			sort.Strings(wantKept)
			if strings.Join(gotKeys, ",") != strings.Join(wantKept, ",") {
				t.Fatalf("kept kinds = %v, want %v", gotKeys, wantKept)
			}
			for _, kind := range tc.withheld {
				if _, ok := got[kind]; ok {
					t.Errorf("withheld kind %q is still claimable", kind)
				}
				if !strings.Contains(logs.String(), kind) {
					t.Errorf("warning log %q does not name withheld kind %q", logs.String(), kind)
				}
			}
			if len(tc.withheld) == 0 && strings.Contains(logs.String(), "not enforced") {
				t.Errorf("unexpected withholding warning when both runners enforce limits: %q", logs.String())
			}
			for _, kind := range workerroles.ControlKinds() {
				if _, ok := got[kind]; !ok {
					t.Errorf("control kind %q must stay claimable", kind)
				}
			}
		})
	}
}

func TestWorkerSandboxLimitsTreatDisabledSCASandboxAsNoRunnerNeeded(t *testing.T) {
	if cfg, noRunner := (config.Config{SandboxEnabled: false}), (*sandbox.Runner)(nil); !workerSandboxLimits(cfg, &sandbox.Runner{}, noRunner).SCA {
		t.Fatal("SCA with SYNAPSE_SANDBOX_ENABLED=false must not be withheld for lacking a runner")
	}
	if got := workerSandboxLimits(config.Config{SandboxEnabled: true}, &sandbox.Runner{}, &sandbox.Runner{}); got.Worker || got.SCA {
		t.Fatalf("zero runners must report both limit sets unenforced, got %+v", got)
	}
	if got := workerSandboxLimits(config.Config{SandboxEnabled: true}, &sandbox.Runner{}, nil); got.SCA {
		t.Fatalf("enabled SCA sandbox with no runner must be reported unenforced, got %+v", got)
	}
}

// TestWorkerSandboxesRetryWithReadyConstructor pins both worker-owned runner constructions to the
// retrying ready constructor before any non-retrying fallback, like the launch gate.
func TestWorkerSandboxesRetryWithReadyConstructor(t *testing.T) {
	for _, tc := range []struct{ path, fn string }{
		{"main.go", "func newWorkerSandbox("},
		{"../../internal/composition/scacompose/scacompose.go", "func newSCASandbox("},
	} {
		t.Run(tc.fn, func(t *testing.T) {
			data, err := os.ReadFile(tc.path)
			if err != nil {
				t.Fatal(err)
			}
			body := string(data)
			start := strings.Index(body, tc.fn)
			if start < 0 {
				t.Fatalf("%s not found in %s", tc.fn, tc.path)
			}
			body = body[start:]
			ready := strings.Index(body, "sandbox.NewRunnerReady(")
			plain := strings.Index(body, "sandbox.NewRunner(")
			if ready < 0 || plain >= 0 && plain < ready {
				t.Fatalf("%s must call sandbox.NewRunnerReady before any sandbox.NewRunner fallback", tc.fn)
			}
		})
	}
}
