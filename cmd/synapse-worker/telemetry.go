package main

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"sort"

	"github.com/KKloudTarus/synapse-ce/internal/adapter/observability"
	"github.com/KKloudTarus/synapse-ce/internal/composition/launchgate"
	"github.com/KKloudTarus/synapse-ce/internal/composition/workerroles"
	"github.com/KKloudTarus/synapse-ce/internal/platform/config"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/leaderuc"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/worker"
	"github.com/prometheus/client_golang/prometheus"
)

// workerTelemetry is the process's one /metrics listener and its role-labelled worker series
// (#1559 section 6). Every role opens it when SYNAPSE_METRICS_ENABLED is true; notification and SIEM
// series register on the same registry. With metrics off every field is nil and every method is a
// no-op.
type workerTelemetry struct {
	registry *prometheus.Registry
	metrics  *observability.WorkerMetrics
	close    func()
}

// registeredJobKinds is the kind label set: every kind a role can claim, fixed in code.
func registeredJobKinds() []string {
	kinds := append(workerroles.ControlKinds(), workerroles.ExecutionKinds()...)
	sort.Strings(kinds)
	return kinds
}

// startWorkerTelemetry opens the metrics listener before the database wait, so a scrape sees a role
// that is not ready yet instead of no target. ctx ending marks the role stopping.
func startWorkerTelemetry(ctx context.Context, stop context.CancelFunc, cfg config.Config, log *slog.Logger) (workerTelemetry, error) {
	telemetry := workerTelemetry{close: func() {}}
	if !cfg.MetricsEnabled {
		return telemetry, nil
	}
	registry := prometheus.NewRegistry()
	metrics, err := observability.NewWorkerMetrics(registry, string(cfg.WorkerProfile), registeredJobKinds())
	if err != nil {
		return telemetry, fmt.Errorf("worker metrics: %w", err)
	}
	server, err := startWorkerMetrics(ctx, stop, cfg.MetricsAddr, registry, log)
	if err != nil {
		return telemetry, err
	}
	unwatch := context.AfterFunc(ctx, metrics.MarkStopping)
	log.Info("private worker metrics enabled", "addr", server.address, "role", metrics.Role())
	if launchgate.Applies(cfg.WorkerProfile) && !loopbackAddr(server.address) {
		// A sandboxed tool whose engagement scope covers this host's address can reach a non-loopback
		// listener through its egress grant.
		log.Warn("worker metrics listen beyond loopback on a role that runs tools; a sandboxed tool whose scope covers this host can scrape them", "addr", server.address)
	}
	return workerTelemetry{registry: registry, metrics: metrics, close: func() {
		unwatch()
		server.close()
	}}, nil
}

// loopbackAddr reports whether a listener address binds only a loopback interface.
func loopbackAddr(address string) bool {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return false
	}
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// claimObserver returns the claim-loop observer for a role's handler set, or nil with metrics off.
func (t workerTelemetry) claimObserver(handlers map[string]worker.Handler) worker.Observer {
	if t.metrics == nil {
		return nil
	}
	kinds := make([]string, 0, len(handlers))
	for kind := range handlers {
		kinds = append(kinds, kind)
	}
	return t.metrics.ClaimObserver(kinds)
}

// singletonObserver returns the singleton supervision observer, or nil with metrics off.
func (t workerTelemetry) singletonObserver() leaderuc.Observer {
	if t.metrics == nil {
		return nil
	}
	return t.metrics
}

// observeLaunchGate records each check's status.
func (t workerTelemetry) observeLaunchGate(result launchgate.Result) {
	for _, check := range result.Checks {
		t.metrics.ObserveLaunchGateCheck(check.Name, string(check.Status))
	}
}

// setReady records that the claim loops start.
func (t workerTelemetry) setReady() { t.metrics.SetReady(true) }
