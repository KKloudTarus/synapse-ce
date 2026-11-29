package main

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/composition/launchgate"
	"github.com/KKloudTarus/synapse-ce/internal/platform/config"
)

type stubGate struct {
	result launchgate.Result
	ran    bool
}

func (s *stubGate) Run(context.Context) launchgate.Result {
	s.ran = true
	return s.result
}

func gateResult(mode string, failed ...string) launchgate.Result {
	r := launchgate.Result{Mode: mode}
	for _, name := range []string{launchgate.CheckUnits, launchgate.CheckBroker, launchgate.CheckDependencies, launchgate.CheckSandbox} {
		status := launchgate.StatusPass
		for _, f := range failed {
			if f == name {
				status = launchgate.StatusFail
			}
		}
		r.Checks = append(r.Checks, launchgate.CheckResult{Name: name, Status: status, Reason: "stub"})
	}
	return r
}

func TestEnforceLaunchGate(t *testing.T) {
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	tests := []struct {
		name    string
		profile config.WorkerProfile
		result  launchgate.Result
		wantRun bool
		wantErr string
		// wantPassed: the gate passed or does not apply, so the ready marker may be written.
		wantPassed bool
	}{
		{"execution passes and claims", config.WorkerProfileExecution, gateResult(config.LaunchGateEnforce), true, "", true},
		{"all passes and claims", config.WorkerProfileAll, gateResult(config.LaunchGateEnforce), true, "", true},
		{"report mode pass is ready", config.WorkerProfileExecution, gateResult(config.LaunchGateReport), true, "", true},
		{"failed unit blocks", config.WorkerProfileExecution, gateResult(config.LaunchGateEnforce, launchgate.CheckUnits), true, "units: stub", false},
		{"failed broker blocks", config.WorkerProfileExecution, gateResult(config.LaunchGateEnforce, launchgate.CheckBroker), true, "broker: stub", false},
		{"failed dependency blocks", config.WorkerProfileExecution, gateResult(config.LaunchGateEnforce, launchgate.CheckDependencies), true, "dependencies: stub", false},
		{"failed sandbox blocks", config.WorkerProfileAll, gateResult(config.LaunchGateEnforce, launchgate.CheckSandbox), true, "sandbox: stub", false},
		{"report mode claims despite a failure but is not ready", config.WorkerProfileExecution, gateResult(config.LaunchGateReport, launchgate.CheckBroker), true, "", false},
		{"control never runs the gate", config.WorkerProfileControl, gateResult(config.LaunchGateEnforce, launchgate.CheckSandbox), false, "", true},
		{"notifications never runs the gate", config.WorkerProfileNotifications, gateResult(config.LaunchGateEnforce, launchgate.CheckSandbox), false, "", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			gate := &stubGate{result: tt.result}
			passed, err := enforceLaunchGate(context.Background(), tt.profile, gate, log)
			if gate.ran != tt.wantRun {
				t.Fatalf("gate ran = %t, want %t", gate.ran, tt.wantRun)
			}
			if passed != tt.wantPassed {
				t.Fatalf("passed = %t, want %t", passed, tt.wantPassed)
			}
			if tt.wantErr == "" {
				if err != nil {
					t.Fatalf("enforceLaunchGate() = %v, want nil", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("enforceLaunchGate() = %v, want %q", err, tt.wantErr)
			}
		})
	}
}

// TestLaunchGateRunsBeforeExecutionClaims pins the composition order in main: the gate runs after
// the control role has returned and before the execution and all roles start their claim loops.
func TestLaunchGateRunsBeforeExecutionClaims(t *testing.T) {
	source, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatal(err)
	}
	src := string(source)
	gate := strings.Index(src, "gateErr := runLaunchGate(ctx, cfg, broker, launchReady, telemetry, log)")
	control := strings.Index(src, "if cfg.WorkerProfile == config.WorkerProfileControl {")
	execution := strings.Index(src, "if cfg.WorkerProfile == config.WorkerProfileExecution {")
	if gate < 0 || control < 0 || execution < 0 {
		t.Fatalf("markers missing: gate=%d control=%d execution=%d", gate, control, execution)
	}
	if !(control < gate && gate < execution) {
		t.Fatalf("launch gate at %d must follow the control branch at %d and precede the execution branch at %d", gate, control, execution)
	}
	if strings.Count(src, "runWorkerRuntime(shutdown") != strings.Count(src[:gate], "runWorkerRuntime(shutdown")+2 {
		t.Fatal("exactly the execution and all claim loops must start after the launch gate")
	}
	if !strings.Contains(src[gate:gate+700], "refusing to claim work\", \"err\", gateErr)\n\t\tos.Exit(exitLaunchGateFailed)") {
		t.Fatal("a blocking launch gate result must exit non-zero before claiming")
	}
}

type downBroker struct{}

func (downBroker) Probe(context.Context) error { return errors.New("dial: no such file") }

// TestRunLaunchGateProductionCannotSkip drives the same path main does: mode resolution from the
// environment, the production gate builder and enforcement.
func TestRunLaunchGateProductionCannotSkip(t *testing.T) {
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	for _, tt := range []struct {
		name, env, gate string
		profile         config.WorkerProfile
		wantErr         string
		wantMarker      bool
	}{
		{"production default enforces a failed broker", "production", "", config.WorkerProfileExecution, "broker: ", false},
		{"production refuses report", "production", "report", config.WorkerProfileExecution, "refused in production", false},
		{"misspelled production enforces", "prod", "", config.WorkerProfileAll, "broker: ", false},
		{"production control skips and is ready", "production", "", config.WorkerProfileControl, "", true},
		{"development report claims without a marker", "development", "", config.WorkerProfileExecution, "", false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv("SYNAPSE_ENV", tt.env)
			t.Setenv("SYNAPSE_WORKER_LAUNCH_GATE", tt.gate)
			t.Setenv("SYNAPSE_WORKER_PROFILE", string(tt.profile))
			t.Setenv("SYNAPSE_SANDBOX_CHECK_BIN", filepath.Join(t.TempDir(), "absent-sandbox-check"))
			marker := launchReadyMarker{path: filepath.Join(t.TempDir(), "launch-gate.ready")}
			telemetry := testTelemetry(t, tt.profile)
			err := runLaunchGate(context.Background(), config.Load(), downBroker{}, marker, telemetry, log)
			if _, statErr := os.Stat(marker.path); (statErr == nil) != tt.wantMarker {
				t.Fatalf("marker present = %t, want %t", statErr == nil, tt.wantMarker)
			}
			// The gate's checks reach /metrics before the result is enforced, so a report-mode
			// failure stays visible while the worker claims.
			// -1 is no series: the control role runs no gate, and production refuses report mode
			// before any check runs.
			wantBrokerFail := -1.0
			if launchgate.Applies(tt.profile) && tt.gate != "report" {
				wantBrokerFail = 1
			}
			if got := metricValue(t, telemetry, "synapse_worker_launch_gate_check", map[string]string{"check": "broker", "status": "fail"}); got != wantBrokerFail {
				t.Fatalf("broker fail gauge = %v, want %v", got, wantBrokerFail)
			}
			if tt.wantErr == "" {
				if err != nil {
					t.Fatalf("runLaunchGate() = %v, want nil", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("runLaunchGate() = %v, want %q", err, tt.wantErr)
			}
		})
	}
}
