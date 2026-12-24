package config

import (
	"errors"
	"fmt"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

// Launch gate modes (#1559 section 5).
const (
	// LaunchGateEnforce refuses to claim work when any launch check fails.
	LaunchGateEnforce = "enforce"
	// LaunchGateReport logs a failed launch check and claims anyway. Development only.
	LaunchGateReport = "report"
)

// MaxWorkerLaunchUnits bounds SYNAPSE_WORKER_LAUNCH_UNITS so the unit queries cannot consume the
// launch gate's budget before the conformance suite runs.
const MaxWorkerLaunchUnits = 16

// DefaultSandboxCheckBin is where the native package and the container image install the helper.
const DefaultSandboxCheckBin = "/opt/synapse/synapse-sandbox-check"

// systemdUnitName accepts the unit names the launch gate may query. The leading character excludes
// '-', so a unit name can never be read as a systemctl option.
var systemdUnitName = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.@:-]{0,250}\.(service|socket|target|mount|path|timer)$`)

// ResolveWorkerLaunchGate returns the effective launch gate mode. Production always enforces: an
// explicit report there is a configuration error.
func (c Config) ResolveWorkerLaunchGate() (string, error) {
	switch c.WorkerLaunchGate {
	case "":
		if c.IsProduction() {
			return LaunchGateEnforce, nil
		}
		return LaunchGateReport, nil
	case LaunchGateEnforce:
		return LaunchGateEnforce, nil
	case LaunchGateReport:
		if c.IsProduction() {
			return "", errors.New("SYNAPSE_WORKER_LAUNCH_GATE=report is refused in production: an execution host that fails its launch checks must not claim work")
		}
		return LaunchGateReport, nil
	default:
		return "", fmt.Errorf("SYNAPSE_WORKER_LAUNCH_GATE must be %q or %q (got %q)", LaunchGateEnforce, LaunchGateReport, c.WorkerLaunchGate)
	}
}

// SandboxLimitsWait bounds how long a process waits at startup until its own sandbox runners can apply
// resource limits: as long as an enforcing launch gate waits for them, and briefly in report mode, so that a
// development host without a delegated cgroup still starts.
func (c Config) SandboxLimitsWait() time.Duration {
	if mode, err := c.ResolveWorkerLaunchGate(); err == nil && mode == LaunchGateReport {
		return 5 * time.Second
	}
	return 60 * time.Second
}

// ValidateWorkerLaunchGate checks the gate mode, the declared units and the declared tools. A
// data-only profile never runs the gate, but a bad value is still refused so a role change cannot
// expose it later.
func (c Config) ValidateWorkerLaunchGate() error {
	if _, err := c.ResolveWorkerLaunchGate(); err != nil {
		return err
	}
	// Units are queried one at a time with a 10s bound each, inside the gate's 3 minute budget.
	if len(c.WorkerLaunchUnits) > MaxWorkerLaunchUnits {
		return fmt.Errorf("SYNAPSE_WORKER_LAUNCH_UNITS lists %d units; at most %d are allowed", len(c.WorkerLaunchUnits), MaxWorkerLaunchUnits)
	}
	for _, unit := range c.WorkerLaunchUnits {
		if !systemdUnitName.MatchString(unit) {
			return fmt.Errorf("SYNAPSE_WORKER_LAUNCH_UNITS entry %q is not a systemd unit name", unit)
		}
	}
	if err := validateLaunchReadyFile(c.WorkerLaunchReadyFile); err != nil {
		return err
	}
	for _, tool := range c.WorkerLaunchRequiredTools {
		// A bare name is resolved on PATH, as the sandbox runner resolves the tool when it runs it.
		if !filepath.IsAbs(tool) && strings.ContainsAny(tool, `/\`) {
			return fmt.Errorf("SYNAPSE_WORKER_LAUNCH_REQUIRED_TOOLS entry %q must be an absolute path or a bare name", tool)
		}
	}
	return nil
}
