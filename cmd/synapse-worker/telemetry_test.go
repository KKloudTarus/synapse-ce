package main

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/adapter/observability"
	"github.com/KKloudTarus/synapse-ce/internal/composition/launchgate"
	"github.com/KKloudTarus/synapse-ce/internal/composition/workerroles"
	"github.com/KKloudTarus/synapse-ce/internal/platform/config"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/worker"
	"github.com/prometheus/client_golang/prometheus"
)

// testTelemetry builds the worker series on a private registry without a listener. An empty profile
// gets the role "all".
func testTelemetry(t *testing.T, profile config.WorkerProfile) workerTelemetry {
	t.Helper()
	if profile == "" {
		profile = config.WorkerProfileAll
	}
	registry := prometheus.NewRegistry()
	metrics, err := observability.NewWorkerMetrics(registry, string(profile), registeredJobKinds())
	if err != nil {
		t.Fatal(err)
	}
	return workerTelemetry{registry: registry, metrics: metrics, close: func() {}}
}

// metricValue returns the gauge or counter value of the series of name whose labels include labels.
// It returns -1 when no series matches.
func metricValue(t *testing.T, telemetry workerTelemetry, name string, labels map[string]string) float64 {
	t.Helper()
	families, err := telemetry.registry.Gather()
	if err != nil {
		t.Fatal(err)
	}
	for _, family := range families {
		if family.GetName() != name {
			continue
		}
		for _, metric := range family.GetMetric() {
			matched := 0
			for _, label := range metric.GetLabel() {
				if want, ok := labels[label.GetName()]; ok && want == label.GetValue() {
					matched++
				}
			}
			if matched != len(labels) {
				continue
			}
			if metric.GetGauge() != nil {
				return metric.GetGauge().GetValue()
			}
			return metric.GetCounter().GetValue()
		}
	}
	return -1
}

// TestEveryWorkerProfileHasARoleLabel: each profile synapse-worker accepts is a role label value, and
// every label set the adapter fixes covers what the composition can produce.
func TestEveryWorkerProfileHasARoleLabel(t *testing.T) {
	for _, profile := range []config.WorkerProfile{
		config.WorkerProfileAll, config.WorkerProfileControl, config.WorkerProfileExecution,
		config.WorkerProfileIntegrations, config.WorkerProfileLifecycle, config.WorkerProfileNotifications,
	} {
		if !slices.Contains(observability.WorkerRoles(), string(profile)) {
			t.Errorf("profile %q is not a worker role label", profile)
		}
	}
	for _, check := range []string{launchgate.CheckUnits, launchgate.CheckBroker, launchgate.CheckDependencies, launchgate.CheckSandbox} {
		if !slices.Contains(observability.LaunchGateChecks(), check) {
			t.Errorf("launch gate check %q is not a fixed label value", check)
		}
	}
	for _, status := range []launchgate.Status{launchgate.StatusPass, launchgate.StatusFail, launchgate.StatusSkip} {
		if !slices.Contains(observability.LaunchGateStatuses(), string(status)) {
			t.Errorf("launch gate status %q is not a fixed label value", status)
		}
	}
}

// TestWorkerTelemetryServesRoleSeriesAndMarksStopping: with metrics on, every role opens the listener,
// its series carry the role, a claimed job is counted under its kind, and the end of the root context
// marks the role stopping and not ready.
func TestWorkerTelemetryServesRoleSeriesAndMarksStopping(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	cfg := config.Config{MetricsEnabled: true, MetricsAddr: "127.0.0.1:0", WorkerProfile: config.WorkerProfileExecution}
	telemetry, err := startWorkerTelemetry(ctx, cancel, cfg, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	defer telemetry.close()
	observer := telemetry.claimObserver(map[string]worker.Handler{"sca": nil})
	observer.ObserveClaim(worker.ClaimJob, "sca", time.Millisecond)
	telemetry.setReady()
	if got := metricValue(t, telemetry, "synapse_worker_jobs_claimed_total", map[string]string{"role": "execution", "kind": "sca"}); got != 1 {
		t.Fatalf("claimed sca_scan = %v, want 1", got)
	}
	if got := metricValue(t, telemetry, "synapse_worker_ready", map[string]string{"role": "execution"}); got != 1 {
		t.Fatalf("ready = %v, want 1", got)
	}
	cancel()
	deadline := time.Now().Add(2 * time.Second)
	for metricValue(t, telemetry, "synapse_worker_stopping", nil) != 1 {
		if time.Now().After(deadline) {
			t.Fatal("stopping was not set when the root context ended")
		}
		time.Sleep(5 * time.Millisecond)
	}
	if got := metricValue(t, telemetry, "synapse_worker_ready", nil); got != 0 {
		t.Fatalf("ready = %v after stop, want 0", got)
	}
}

func TestLoopbackAddr(t *testing.T) {
	for address, want := range map[string]bool{
		"127.0.0.1:9091": true, "[::1]:9091": true, "localhost:9091": true,
		"0.0.0.0:9091": false, ":9091": false, "10.0.1.5:9091": false, "[::]:9091": false, "garbage": false,
	} {
		if got := loopbackAddr(address); got != want {
			t.Errorf("loopbackAddr(%q) = %v, want %v", address, got, want)
		}
	}
}

// TestWorkerTelemetryOffIsANoop: with metrics off nothing listens and every hook is safe to call.
func TestWorkerTelemetryOffIsANoop(t *testing.T) {
	telemetry, err := startWorkerTelemetry(context.Background(), func() {}, config.Config{WorkerProfile: config.WorkerProfileExecution}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	if telemetry.registry != nil || telemetry.claimObserver(nil) != nil || telemetry.singletonObserver() != nil {
		t.Fatal("metrics off must build no registry and no observer")
	}
	telemetry.observeLaunchGate(launchgate.Result{Checks: []launchgate.CheckResult{{Name: launchgate.CheckBroker, Status: launchgate.StatusFail}}})
	telemetry.setReady()
	telemetry.close()
}

// TestWorkerTelemetryRejectsAnUnknownRole: a profile outside the fixed role set cannot open a listener.
func TestWorkerTelemetryRejectsAnUnknownRole(t *testing.T) {
	_, err := startWorkerTelemetry(context.Background(), func() {}, config.Config{MetricsEnabled: true, MetricsAddr: "127.0.0.1:0", WorkerProfile: "tenant-a"}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err == nil || !strings.Contains(err.Error(), "role") {
		t.Fatalf("err = %v, want a role error", err)
	}
}

// TestWorkerTelemetrySharesTheListener: notification and worker series are served by the one
// listener the process opened.
func TestWorkerTelemetrySharesTheListener(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	cfg := config.Config{MetricsEnabled: true, MetricsAddr: "127.0.0.1:0", WorkerProfile: config.WorkerProfileNotifications}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	telemetry, err := startWorkerTelemetry(ctx, cancel, cfg, log)
	if err != nil {
		t.Fatal(err)
	}
	defer telemetry.close()
	observability.NewWorkerNotificationMetrics(telemetry.registry, nil)
	server, err := startWorkerMetrics(ctx, cancel, "127.0.0.1:0", telemetry.registry, log)
	if err != nil {
		t.Fatal(err)
	}
	defer server.close()
	response, err := (&http.Client{Timeout: time.Second}).Get("http://" + server.address + "/metrics")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = response.Body.Close() }()
	body, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{`synapse_worker_ready{role="notifications"}`, "synapse_notification_worker_sent_total"} {
		if !strings.Contains(string(body), name) {
			t.Fatalf("/metrics lacks %s", name)
		}
	}
}

// TestExecutionRoleSeriesStayUnderTheDocumentedCeiling drives every claim-loop and launch gate hook
// of an execution worker over its real kind set and checks the exported series count, with each
// histogram bucket counted, against the ceiling docs/guide/configuration.md states.
func TestExecutionRoleSeriesStayUnderTheDocumentedCeiling(t *testing.T) {
	telemetry := testTelemetry(t, config.WorkerProfileExecution)
	handlers := map[string]worker.Handler{}
	for _, kind := range workerroles.ExecutionKinds() {
		handlers[kind] = nil
	}
	observer := telemetry.claimObserver(handlers)
	for _, kind := range append(workerroles.ExecutionKinds(), "forged-kind") {
		for _, outcome := range worker.ClaimOutcomes() {
			observer.ObserveClaim(outcome, kind, time.Millisecond)
		}
		for _, result := range worker.RunResults() {
			observer.ObserveRunResult(kind, result, time.Second)
		}
		for _, transition := range worker.Transitions() {
			observer.ObserveTransitionError(kind, transition)
		}
	}
	for _, check := range append(observability.LaunchGateChecks(), "forged-check") {
		telemetry.metrics.ObserveLaunchGateCheck(check, "fail")
	}
	families, err := telemetry.registry.Gather()
	if err != nil {
		t.Fatal(err)
	}
	series := 0
	for _, family := range families {
		for _, metric := range family.GetMetric() {
			if histogram := metric.GetHistogram(); histogram != nil {
				series += len(histogram.GetBucket()) + 3 // +Inf, _sum, _count
				continue
			}
			series++
		}
	}
	t.Logf("execution worker series: %d", series)
	if perKind, fixed := 34, 72; series > perKind*(len(workerroles.ExecutionKinds())+1)+fixed || series >= 300 {
		t.Fatalf("execution worker exports %d series, over the documented ceiling", series)
	}
}
