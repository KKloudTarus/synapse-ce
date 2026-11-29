package main

import (
	"context"
	"fmt"
	"log/slog"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/composition/launchgate"
	"github.com/KKloudTarus/synapse-ce/internal/platform/config"
)

// launchGateTimeout bounds the whole gate. The conformance helper alone may wait 60s for delegated
// cgroup controllers at boot before its probes run.
const launchGateTimeout = 3 * time.Minute

type launchGateRunner interface {
	Run(ctx context.Context) launchgate.Result
}

// runLaunchGate resolves the gate mode from cfg, wires the production gate around the worker's
// broker client and enforces it. A configuration error is returned like a failed check. When the
// gate passed, or the role runs none, it writes the launch ready marker the Helm startupProbe tests.
// A gate that failed in report mode claims but leaves no marker.
func runLaunchGate(ctx context.Context, cfg config.Config, broker launchgate.BrokerProber, marker launchReadyMarker, telemetry workerTelemetry, log *slog.Logger) error {
	mode, err := cfg.ResolveWorkerLaunchGate()
	if err != nil {
		return err
	}
	gateCtx, cancel := context.WithTimeout(ctx, launchGateTimeout)
	defer cancel()
	passed, err := enforceLaunchGate(gateCtx, cfg.WorkerProfile, observedGate{gate: launchgate.New(cfg, mode, broker), observe: telemetry.observeLaunchGate}, log)
	if err != nil || !passed {
		return err
	}
	return marker.mark(mode)
}

// observedGate reports each check's status to telemetry before the gate's result is enforced, so a
// report-mode failure stays visible on /metrics while the worker claims.
type observedGate struct {
	gate    launchGateRunner
	observe func(launchgate.Result)
}

func (g observedGate) Run(ctx context.Context) launchgate.Result {
	result := g.gate.Run(ctx)
	g.observe(result)
	return result
}

// enforceLaunchGate runs the launch gate for a role that claims tool-running kinds (#1559 section 5,
// AC14). It returns an error when the worker must not claim, and passed=true only when every check
// passed or the role runs no gate. It logs one line per check so an operator, or the instance health
// hook reading the journal, sees which check held the host back. The worker exits with
// exitLaunchGateFailed on the error, so systemd restarts it within its start limit and a persistent
// failure marks the host unhealthy.
func enforceLaunchGate(ctx context.Context, profile config.WorkerProfile, gate launchGateRunner, log *slog.Logger) (passed bool, err error) {
	if !launchgate.Applies(profile) {
		log.Info("launch gate skipped: the role claims no tool-running kind", "profile", profile)
		return true, nil
	}
	result := gate.Run(ctx)
	for _, check := range result.Checks {
		level := slog.LevelInfo
		if check.Status == launchgate.StatusFail {
			level = slog.LevelError
		}
		log.Log(ctx, level, "launch gate check", "check", check.Name, "status", check.Status, "reason", check.Reason, "mode", result.Mode)
	}
	if result.Blocks() {
		return false, result.Err()
	}
	if err := result.Err(); err != nil {
		log.Warn("launch gate failed in report mode; claiming anyway (refused in production)", "err", err)
		return false, nil
	}
	log.Info("launch gate passed; the worker may claim", "mode", result.Mode)
	return true, nil
}

// markDataOnlyReady writes the launch ready marker for a role the launch gate does not apply to (control
// and the data-only legacy roles), once its composition succeeded and before its first claim. The Helm
// startupProbe of a control worker tests the same file an execution worker writes after its gate, so a
// control pod turns ready only after its database setup and composition passed (#1559 section 6). A role
// that runs the gate is refused here: its marker must mean the gate passed.
func markDataOnlyReady(profile config.WorkerProfile, marker launchReadyMarker) error {
	if launchgate.Applies(profile) {
		return fmt.Errorf("worker profile %q runs the launch gate; its ready marker is written only after the gate passed", profile)
	}
	return marker.markWithoutGate()
}
