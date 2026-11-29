// Package launchgate is the execution worker's launch gate (#1559 section 5, AC14). Before a worker
// that claims tool-running kinds starts its claim loops, the gate checks the host: the declared
// systemd units are active, the egress broker answers (which it does only after replay and namespace
// recovery), the production sandbox passes the exact full strict conformance suite, and every
// mandatory dependency of an enabled capability is present and matches its pin. In enforce mode a
// failed check stops the worker before it claims anything, so the host never enters service.
package launchgate

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/composition/sandboxcheck"
	"github.com/KKloudTarus/synapse-ce/internal/composition/scacompose"
	asttool "github.com/KKloudTarus/synapse-ce/internal/infrastructure/tools/ast"
	"github.com/KKloudTarus/synapse-ce/internal/platform/config"
	"github.com/KKloudTarus/synapse-ce/internal/platform/redact"
)

// Check names, in the order the gate runs them.
const (
	CheckUnits        = "units"
	CheckBroker       = "broker"
	CheckDependencies = "dependencies"
	CheckSandbox      = "sandbox"
)

// Status is one check's outcome.
type Status string

const (
	StatusPass Status = "pass"
	StatusFail Status = "fail"
	// StatusSkip means the deployment declared nothing for the check to verify.
	StatusSkip Status = "skip"
)

// CheckResult is one launch check.
type CheckResult struct {
	Name   string `json:"name"`
	Status Status `json:"status"`
	Reason string `json:"reason"`
}

// Result is the whole gate outcome.
type Result struct {
	Mode   string        `json:"mode"`
	Checks []CheckResult `json:"checks"`
}

// Err names every failed check, or returns nil when none failed.
func (r Result) Err() error {
	var failed []string
	for _, c := range r.Checks {
		if c.Status == StatusFail {
			failed = append(failed, c.Name+": "+c.Reason)
		}
	}
	if len(failed) == 0 {
		return nil
	}
	return fmt.Errorf("launch gate failed: %s", strings.Join(failed, "; "))
}

// Blocks reports whether the result must stop the worker from claiming: enforce mode with a failed
// check. Any mode other than report enforces, so an unexpected value fails closed.
func (r Result) Blocks() bool {
	return r.Mode != config.LaunchGateReport && r.Err() != nil
}

// UnitChecker reads a systemd unit's ActiveState.
type UnitChecker interface {
	ActiveState(ctx context.Context, unit string) (string, error)
}

// BrokerProber asks the local egress broker for a probe answer. The broker serves no request until
// it has loaded its grant replay journal and recovered stale namespace state.
type BrokerProber interface {
	Probe(ctx context.Context) error
}

// ConformanceRunner runs the synapse-sandbox-check helper at bin, the path the dependency check
// resolved and hashed, and returns its report. A non-nil error fails the check even when a report
// was decoded; the report then only explains the failure.
type ConformanceRunner interface {
	Run(ctx context.Context, bin string) (sandboxcheck.Report, error)
}

// DigestVerifier resolves a binary and checks it against its authoritative pin when one exists.
// binregistry.Registry satisfies it.
type DigestVerifier interface {
	Verify(path string) (string, error)
}

// Dependency is a binary an enabled capability cannot run without.
type Dependency struct {
	Capability string
	Path       string
	// PinRequired refuses a dependency without an authoritative SYNAPSE_TOOL_HASHES pin.
	PinRequired bool
}

// Gate holds the checks' collaborators. A nil collaborator fails its check.
type Gate struct {
	Mode  string
	Units []string
	// RequireUnits fails the unit check when Units is empty. New sets it for a production worker
	// started by systemd, so an upgraded host whose kept worker.env lacks the list cannot pass
	// without checking its units.
	RequireUnits bool
	UnitChecker  UnitChecker
	Broker       BrokerProber
	Sandbox      ConformanceRunner
	SandboxBin   string
	Dependencies []Dependency
	Pins         map[string]string
	Verifier     DigestVerifier
	// LookPath resolves a bare tool name; nil uses exec.LookPath, as the sandbox runner does.
	LookPath func(string) (string, error)
	// CheckTimeout bounds each unit query and the broker probe. The sandbox run is bounded by the
	// caller's context because the helper waits for delegated cgroup controllers at boot.
	CheckTimeout time.Duration
}

// Applies reports whether a worker profile runs the gate: every profile that claims a tool-running
// kind. Data-only profiles, control included, have no sandbox, broker or tools to check.
func Applies(profile config.WorkerProfile) bool {
	return !profile.DataOnly()
}

// Dependencies derives the mandatory binaries from the configuration, as the same config fields the
// worker's composition hands to each engine, so the gate hashes the file the worker will execute:
//
//   - the conformance helper the gate itself runs; production with an authoritative pin set must pin it
//   - synapse-ast: every execution worker composes code-quality complexity on the sandbox runner
//   - syft when SYNAPSE_SBOM_PRODUCER=syft, grype when SYNAPSE_DETECTION_SOURCES selects it
//   - mvn, gradle and npm when their resolvers are enabled
//   - the CSPM helper when CSPM is enabled, which already required an authoritative pin
//   - every extra tool the deployment declares in SYNAPSE_WORKER_LAUNCH_REQUIRED_TOOLS
//
// An engine that is off contributes nothing, so a host that does not run it is not blocked. The worker
// never executes the DAST helper or the taint call-graph builder (the API does), so neither is listed.
func Dependencies(cfg config.Config) []Dependency {
	deps := []Dependency{
		{Capability: "sandbox-conformance", Path: cfg.SandboxCheckBin, PinRequired: cfg.IsProduction() && len(cfg.ToolHashes) > 0},
		{Capability: "code-quality-ast", Path: astBin(cfg)},
	}
	if kind, err := scacompose.ResolveSBOMProducerKind(cfg); err == nil && kind == scacompose.SBOMProducerSyft {
		deps = append(deps, Dependency{Capability: "sbom-syft", Path: cfg.SyftBin})
	}
	if names, err := scacompose.DetectionSourceNames(cfg); err == nil && slices.Contains(names, "grype") {
		deps = append(deps, Dependency{Capability: "detection-grype", Path: cfg.GrypeBin})
	}
	if cfg.MavenResolveEnabled {
		deps = append(deps, Dependency{Capability: "maven-resolve", Path: cfg.MvnBin})
	}
	if cfg.GradleResolveEnabled {
		deps = append(deps, Dependency{Capability: "gradle-resolve", Path: cfg.GradleBin})
	}
	if cfg.NPMResolveEnabled {
		deps = append(deps, Dependency{Capability: "npm-resolve", Path: cfg.NPMBin})
	}
	if cfg.CSPMEnabled {
		deps = append(deps, Dependency{Capability: "cspm", Path: cfg.CSPMHelperBin, PinRequired: true})
	}
	for _, tool := range cfg.WorkerLaunchRequiredTools {
		deps = append(deps, Dependency{Capability: "declared", Path: tool})
	}
	return deps
}

// astBin is the synapse-ast executable the worker's code-quality engine runs: SYNAPSE_AST_BIN, or the
// sidecar next to the running executable, or "synapse-ast" on PATH, as asttool.New resolves it.
func astBin(cfg config.Config) string {
	if strings.TrimSpace(cfg.ASTBin) != "" {
		return cfg.ASTBin
	}
	return asttool.ResolveSidecar()
}

// Run executes every check and returns the result. It never stops early, so one log line set shows
// everything wrong with the host.
func (g Gate) Run(ctx context.Context) Result {
	r := Result{Mode: g.Mode}
	r.Checks = append(r.Checks, g.checkUnits(ctx), g.checkBroker(ctx))
	deps, helper := g.checkDependencies()
	r.Checks = append(r.Checks, deps, g.checkSandbox(ctx, helper))
	for i := range r.Checks {
		r.Checks[i].Reason = redact.String(r.Checks[i].Reason, nil)
	}
	return r
}

func (g Gate) timeout() time.Duration {
	if g.CheckTimeout > 0 {
		return g.CheckTimeout
	}
	return 10 * time.Second
}

func (g Gate) checkUnits(ctx context.Context) CheckResult {
	if len(g.Units) == 0 && g.RequireUnits {
		return CheckResult{Name: CheckUnits, Status: StatusFail, Reason: "a production worker under systemd must declare SYNAPSE_WORKER_LAUNCH_UNITS"}
	}
	if len(g.Units) == 0 {
		return CheckResult{Name: CheckUnits, Status: StatusSkip, Reason: "no units declared in SYNAPSE_WORKER_LAUNCH_UNITS"}
	}
	if g.UnitChecker == nil {
		return CheckResult{Name: CheckUnits, Status: StatusFail, Reason: "no unit checker is wired"}
	}
	var problems []string
	for _, unit := range g.Units {
		unitCtx, cancel := context.WithTimeout(ctx, g.timeout())
		state, err := g.UnitChecker.ActiveState(unitCtx, unit)
		cancel()
		switch {
		case err != nil:
			problems = append(problems, fmt.Sprintf("%s: %v", unit, err))
		case state != "active":
			problems = append(problems, fmt.Sprintf("%s is %q, want active", unit, state))
		}
	}
	if len(problems) > 0 {
		return CheckResult{Name: CheckUnits, Status: StatusFail, Reason: strings.Join(problems, "; ")}
	}
	return CheckResult{Name: CheckUnits, Status: StatusPass, Reason: "active: " + strings.Join(g.Units, ", ")}
}

func (g Gate) checkBroker(ctx context.Context) CheckResult {
	if g.Broker == nil {
		return CheckResult{Name: CheckBroker, Status: StatusFail, Reason: "no egress broker client is wired"}
	}
	probeCtx, cancel := context.WithTimeout(ctx, g.timeout())
	defer cancel()
	if err := g.Broker.Probe(probeCtx); err != nil {
		return CheckResult{Name: CheckBroker, Status: StatusFail, Reason: "probe failed (broker down or startup replay recovery incomplete): " + err.Error()}
	}
	return CheckResult{Name: CheckBroker, Status: StatusPass, Reason: "broker answered after loading its replay journal and recovering stale namespace state"}
}

// checkDependencies verifies every dependency and returns the resolved path of the conformance
// helper when it passed, or "" when it did not, so the sandbox check executes exactly the file it
// hashed and never a helper that failed its pin.
func (g Gate) checkDependencies() (CheckResult, string) {
	if g.Verifier == nil {
		return CheckResult{Name: CheckDependencies, Status: StatusFail, Reason: "no digest verifier is wired"}, ""
	}
	helper := ""
	var problems, ok []string
	for _, dep := range g.Dependencies {
		resolved, err := g.verifyDependency(dep)
		if err != nil {
			problems = append(problems, fmt.Sprintf("%s %s: %v", dep.Capability, dep.Path, err))
			continue
		}
		ok = append(ok, dep.Path)
		if dep.Path == g.SandboxBin {
			helper = resolved
		}
	}
	if len(problems) > 0 {
		return CheckResult{Name: CheckDependencies, Status: StatusFail, Reason: strings.Join(problems, "; ")}, helper
	}
	if len(ok) == 0 {
		return CheckResult{Name: CheckDependencies, Status: StatusSkip, Reason: "no mandatory dependency is enabled"}, helper
	}
	return CheckResult{Name: CheckDependencies, Status: StatusPass, Reason: "present and matching any pin: " + strings.Join(ok, ", ")}, helper
}

// verifyDependency resolves dep.Path the way the sandbox runner resolves a tool name (an absolute path
// as given, a bare name through PATH) and then verifies the file the runner would execute.
func (g Gate) verifyDependency(dep Dependency) (string, error) {
	path := dep.Path
	switch {
	case strings.TrimSpace(path) == "":
		return "", errors.New("no path is configured")
	case !strings.ContainsAny(path, `/\`):
		lookPath := g.LookPath
		if lookPath == nil {
			lookPath = exec.LookPath
		}
		found, err := lookPath(path)
		if err != nil {
			return "", fmt.Errorf("not found on PATH: %w", err)
		}
		path = found
	case !filepath.IsAbs(path):
		return "", errors.New("path must be absolute or a bare name resolved on PATH")
	}
	resolved, err := g.Verifier.Verify(path)
	if err != nil {
		return "", err
	}
	if dep.PinRequired {
		if _, pinned := g.Pins[resolved]; !pinned {
			if _, pinned = g.Pins[filepath.Base(resolved)]; !pinned {
				return "", errors.New("an authoritative SHA-256 pin in SYNAPSE_TOOL_HASHES is required")
			}
		}
	}
	return resolved, nil
}

func (g Gate) checkSandbox(ctx context.Context, helper string) CheckResult {
	if g.Sandbox == nil {
		return CheckResult{Name: CheckSandbox, Status: StatusFail, Reason: "no conformance runner is wired"}
	}
	if helper == "" {
		return CheckResult{Name: CheckSandbox, Status: StatusFail, Reason: "not run: the conformance helper failed its dependency check"}
	}
	report, err := g.Sandbox.Run(ctx, helper)
	if err != nil {
		reason := "conformance helper: " + err.Error()
		if len(report.Checks) > 0 {
			if exactErr := sandboxcheck.Exact(report); exactErr != nil {
				reason += "; " + exactErr.Error()
			}
		}
		return CheckResult{Name: CheckSandbox, Status: StatusFail, Reason: reason}
	}
	if err := sandboxcheck.Exact(report); err != nil {
		return CheckResult{Name: CheckSandbox, Status: StatusFail, Reason: "conformance is not exact: " + err.Error()}
	}
	return CheckResult{Name: CheckSandbox, Status: StatusPass, Reason: fmt.Sprintf("full strict conformance passed all %d checks", len(report.Checks))}
}
