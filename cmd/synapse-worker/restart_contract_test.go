package main

import (
	"bufio"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/KKloudTarus/synapse-ce/internal/platform/config"
)

// unitSettings returns the last value each key takes in each section of a systemd unit file.
func unitSettings(t *testing.T, path string) map[string]map[string]string {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	sections := map[string]map[string]string{}
	section := ""
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			section = line
			if sections[section] == nil {
				sections[section] = map[string]string{}
			}
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok || section == "" {
			continue
		}
		sections[section][strings.TrimSpace(key)] = strings.TrimSpace(value)
	}
	if err := scanner.Err(); err != nil {
		t.Fatal(err)
	}
	return sections
}

var systemdSpan = regexp.MustCompile(`^([0-9]+)(ms|s|sec|min|m|h)?$`)

// parseSystemdSpan reads the single-unit time spans the shipped units use.
func parseSystemdSpan(t *testing.T, value string) time.Duration {
	t.Helper()
	m := systemdSpan.FindStringSubmatch(value)
	if m == nil {
		t.Fatalf("unsupported systemd time span %q", value)
	}
	n, _ := strconv.Atoi(m[1])
	switch m[2] {
	case "ms":
		return time.Duration(n) * time.Millisecond
	case "", "s", "sec":
		return time.Duration(n) * time.Second
	case "min", "m":
		return time.Duration(n) * time.Minute
	default:
		return time.Duration(n) * time.Hour
	}
}

// TestWorkerUnitBoundsRestarts checks the bounded-restart contract (#1559 section 5, AC14) against the
// shipped unit. systemd refuses a start once StartLimitBurst starts happened inside
// StartLimitIntervalSec. A local failure must reach that limit, and a shared database outage, which
// exits only after the database wait, must never reach it.
func TestWorkerUnitBoundsRestarts(t *testing.T) {
	unit := unitSettings(t, filepath.Join("..", "..", "packaging", "systemd", "synapse-worker.service"))
	if unit["[Service]"]["Restart"] != "on-failure" {
		t.Fatalf("Restart=%q, want on-failure", unit["[Service]"]["Restart"])
	}
	// The start limit is a [Unit] setting; systemd ignores it in [Service] on current versions.
	for _, key := range []string{"StartLimitIntervalSec", "StartLimitBurst"} {
		if _, misplaced := unit["[Service]"][key]; misplaced {
			t.Fatalf("%s sits in [Service]; it belongs in [Unit]", key)
		}
	}
	interval := parseSystemdSpan(t, unit["[Unit]"]["StartLimitIntervalSec"])
	burst, err := strconv.Atoi(unit["[Unit]"]["StartLimitBurst"])
	if err != nil || burst < 2 {
		t.Fatalf("StartLimitBurst=%q, want an integer of at least 2", unit["[Unit]"]["StartLimitBurst"])
	}
	restartDelay := parseSystemdSpan(t, unit["[Service]"]["RestartSec"])

	// A local failure: the database answers, then the slowest local step fails. One database attempt, the
	// wait of the scan and the tool runner for their limits, and the launch gate bound it.
	limitsWait := 2 * config.Config{WorkerLaunchGate: config.LaunchGateEnforce}.SandboxLimitsWait()
	localCycle := databaseAttemptTimeout + limitsWait + launchGateTimeout + restartDelay
	if time.Duration(burst)*localCycle > interval {
		t.Fatalf("%d local failures of %s each span %s, beyond StartLimitIntervalSec=%s: a persistently failing host would never be replaced",
			burst+1, localCycle, time.Duration(burst)*localCycle, interval)
	}
	// A shared outage: every start waits at least the production floor before it exits.
	sharedCycle := config.WorkerDBWaitFloor + restartDelay
	if time.Duration(burst)*sharedCycle <= interval {
		t.Fatalf("%d database-outage exits %s apart fit in StartLimitIntervalSec=%s: a shared outage would fail every host",
			burst+1, sharedCycle, interval)
	}
	if config.DefaultWorkerDBWaitTimeout < config.WorkerDBWaitFloor {
		t.Fatalf("default database wait %s is below the production floor %s", config.DefaultWorkerDBWaitTimeout, config.WorkerDBWaitFloor)
	}

	// Restart must cover every failing status, the shared-dependency one included, so the worker
	// returns once the database does.
	for _, key := range []string{"RestartPreventExitStatus", "SuccessExitStatus"} {
		if v := unit["[Service]"][key]; strings.Contains(" "+v+" ", " "+strconv.Itoa(exitSharedDependency)+" ") {
			t.Fatalf("%s=%s stops the restart after a shared outage", key, v)
		}
	}
	if got := unit["[Unit]"]["OnFailure"]; got != "synapse-host-unhealthy@%N.service" {
		t.Fatalf("OnFailure=%q, want the host health hook", got)
	}
}

// TestHealthHookKnowsTheSharedDependencyStatus ties the hook's exemption to the worker's exit status.
func TestHealthHookKnowsTheSharedDependencyStatus(t *testing.T) {
	script, err := os.ReadFile(filepath.Join("..", "..", "packaging", "scripts", "mark-host-unhealthy.sh"))
	if err != nil {
		t.Fatal(err)
	}
	want := "readonly shared_dependency_status=" + strconv.Itoa(exitSharedDependency) + "\n"
	if !strings.Contains(string(script), want) {
		t.Fatalf("mark-host-unhealthy.sh must declare %q", strings.TrimSpace(want))
	}
}

// TestHelmStartupProbeCoversTheStartup: the probe's budget covers the database wait, one database
// attempt, the launch gate and an allowance for the rest of startup, and the template's render guard
// uses the same number.
func TestHelmStartupProbeCoversTheStartup(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "deploy", "helm", "synapse", "values.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	var values struct {
		Worker struct {
			StartupProbe struct {
				LaunchReadyFile  string `yaml:"launchReadyFile"`
				PeriodSeconds    int    `yaml:"periodSeconds"`
				FailureThreshold int    `yaml:"failureThreshold"`
			} `yaml:"startupProbe"`
		} `yaml:"worker"`
	}
	if err := yaml.Unmarshal(raw, &values); err != nil {
		t.Fatal(err)
	}
	// The rest of startup (composition, the broker wait) gets a fixed allowance.
	const startupAllowance = 2 * time.Minute
	need := config.DefaultWorkerDBWaitTimeout + databaseAttemptTimeout + launchGateTimeout + startupAllowance
	probe := values.Worker.StartupProbe
	if budget := time.Duration(probe.PeriodSeconds*probe.FailureThreshold) * time.Second; budget < need {
		t.Fatalf("Helm worker.startupProbe budget %s is below the %s startup it must cover", budget, need)
	}
	template, err := os.ReadFile(filepath.Join("..", "..", "deploy", "helm", "synapse", "templates", "worker.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	guard := "(int $probe.failureThreshold)) " + strconv.Itoa(int(need.Seconds())) + " }}"
	if !strings.Contains(string(template), guard) {
		t.Fatalf("the worker template must refuse a startupProbe budget below %s (guard %q)", need, guard)
	}
	cfg := config.Config{WorkerLaunchReadyFile: probe.LaunchReadyFile}
	if err := cfg.ValidateWorkerLaunchGate(); err != nil || probe.LaunchReadyFile == "" {
		t.Fatalf("Helm worker.startupProbe.launchReadyFile %q is not a valid SYNAPSE_WORKER_LAUNCH_READY_FILE: %v", probe.LaunchReadyFile, err)
	}
}
