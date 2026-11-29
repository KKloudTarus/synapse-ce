package main

import (
	"context"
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
// broker client and enforces it. A configuration error is returned like a failed check.
func runLaunchGate(ctx context.Context, cfg config.Config, broker launchgate.BrokerProber, log *slog.Logger) error {
	mode, err := cfg.ResolveWorkerLaunchGate()
	if err != nil {
		return err
	}
	gateCtx, cancel := context.WithTimeout(ctx, launchGateTimeout)
	defer cancel()
	return enforceLaunchGate(gateCtx, cfg.WorkerProfile, launchgate.New(cfg, mode, broker), log)
}

// enforceLaunchGate runs the launch gate for a role that claims tool-running kinds (#1559 section 5,
// AC14) and returns an error when the worker must not claim. It logs one line per check so an
// operator, or the instance health hook reading the journal, sees which check held the host back.
// The worker exits non-zero on the error, so systemd or the ASG treats the host as unhealthy.
func enforceLaunchGate(ctx context.Context, profile config.WorkerProfile, gate launchGateRunner, log *slog.Logger) error {
	if !launchgate.Applies(profile) {
		log.Info("launch gate skipped: the role claims no tool-running kind", "profile", profile)
		return nil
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
		return result.Err()
	}
	if err := result.Err(); err != nil {
		log.Warn("launch gate failed in report mode; claiming anyway (refused in production)", "err", err)
		return nil
	}
	log.Info("launch gate passed; the worker may claim", "mode", result.Mode)
	return nil
}
