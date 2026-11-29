package main

import (
	"bufio"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/KKloudTarus/synapse-ce/internal/platform/config"
)

// TestShippedStopTimeoutsExceedDrainPlusCleanup checks the drain contract (#1559 section 5) against the
// artifacts the repo ships: T_stop in the systemd unit and the Helm chart must equal the
// config.WorkerStopTimeout the worker validates against, and exceed the default D + C.
func TestShippedStopTimeoutsExceedDrainPlusCleanup(t *testing.T) {
	budget := config.DefaultWorkerDrainTimeout + config.DefaultWorkerCleanupTimeout
	if budget >= config.WorkerStopTimeout-config.WorkerStopMargin {
		t.Fatalf("default D+C=%s must be below T_stop=%s minus the %s margin", budget, config.WorkerStopTimeout, config.WorkerStopMargin)
	}

	unitPath := filepath.Join("..", "..", "packaging", "systemd", "synapse-worker.service")
	unit := systemdStopTimeout(t, unitPath)
	if unit != config.WorkerStopTimeout {
		t.Fatalf("synapse-worker.service TimeoutStopSec=%s, want %s (config.WorkerStopTimeout)", unit, config.WorkerStopTimeout)
	}
	// The default KillMode=control-group sends SIGTERM to every process in the unit's cgroup, tools in
	// the delegated child cgroup included, so they would die before any drain. mixed signals the worker
	// alone and leaves the rest to the final SIGKILL.
	if mode := systemdSetting(t, unitPath, "KillMode"); mode != "mixed" {
		t.Fatalf("synapse-worker.service KillMode=%q, want mixed", mode)
	}

	raw, err := os.ReadFile(filepath.Join("..", "..", "deploy", "helm", "synapse", "values.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	var values struct {
		Worker struct {
			TerminationGracePeriodSeconds int `yaml:"terminationGracePeriodSeconds"`
		} `yaml:"worker"`
	}
	if err := yaml.Unmarshal(raw, &values); err != nil {
		t.Fatal(err)
	}
	if grace := time.Duration(values.Worker.TerminationGracePeriodSeconds) * time.Second; grace != config.WorkerStopTimeout {
		t.Fatalf("Helm worker.terminationGracePeriodSeconds=%s, want %s (config.WorkerStopTimeout)", grace, config.WorkerStopTimeout)
	}
	template, err := os.ReadFile(filepath.Join("..", "..", "deploy", "helm", "synapse", "templates", "worker.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(template), "terminationGracePeriodSeconds: {{ .Values.worker.terminationGracePeriodSeconds }}") {
		t.Fatal("the worker Deployment does not render worker.terminationGracePeriodSeconds")
	}
}

func systemdStopTimeout(t *testing.T, path string) time.Duration {
	t.Helper()
	value := systemdSetting(t, path, "TimeoutStopSec")
	if value == "" {
		t.Fatalf("%s sets no TimeoutStopSec", path)
	}
	if !strings.ContainsAny(value, "smh") {
		value += "s" // a bare number is seconds
	}
	d, err := time.ParseDuration(value)
	if err != nil {
		t.Fatalf("parse TimeoutStopSec=%q: %v", value, err)
	}
	return d
}

// systemdSetting returns the last value the unit file assigns to key, or "" when it sets none.
func systemdSetting(t *testing.T, path, key string) string {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var value string
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		if v, ok := strings.CutPrefix(strings.TrimSpace(scanner.Text()), key+"="); ok {
			value = strings.TrimSpace(v)
		}
	}
	if err := scanner.Err(); err != nil {
		t.Fatal(err)
	}
	return value
}

// TestWorkerLoopConfigCarriesDrainBounds: the claim loops get D and C from configuration.
func TestWorkerLoopConfigCarriesDrainBounds(t *testing.T) {
	cfg := config.Config{WorkerDrainTimeout: 42 * time.Second, WorkerCleanupTimeout: 7 * time.Second}
	got := workerLoopConfig(cfg, 3*time.Minute)
	if got.DrainTimeout != 42*time.Second || got.CleanupTimeout != 7*time.Second || got.Visibility != 3*time.Minute ||
		got.StopTimeout != config.WorkerStopTimeout-config.WorkerStopMargin {
		t.Fatalf("workerLoopConfig() = %+v", got)
	}
}
