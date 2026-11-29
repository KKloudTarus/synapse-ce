package launchgate

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/composition/sandboxcheck"
	"github.com/KKloudTarus/synapse-ce/internal/platform/binregistry"
	"github.com/KKloudTarus/synapse-ce/internal/platform/config"
)

type fakeUnits map[string]string

func (f fakeUnits) ActiveState(_ context.Context, unit string) (string, error) {
	state, ok := f[unit]
	if !ok {
		return "", errors.New("unit query failed")
	}
	return state, nil
}

type fakeBroker struct{ err error }

func (f fakeBroker) Probe(context.Context) error { return f.err }

type fakeSandbox struct {
	report sandboxcheck.Report
	err    error
	ran    *bool
	bin    *string
}

func (f fakeSandbox) Run(_ context.Context, bin string) (sandboxcheck.Report, error) {
	if f.ran != nil {
		*f.ran = true
	}
	if f.bin != nil {
		*f.bin = bin
	}
	return f.report, f.err
}

func exactReport() sandboxcheck.Report {
	r := sandboxcheck.Report{Mode: "full", Strict: true, CgroupLimitsEnforced: true}
	for _, name := range sandboxcheck.FullCheckNames() {
		r.Checks = append(r.Checks, sandboxcheck.PassResult(name, "test", "passed"))
	}
	return r
}

func writeTool(t *testing.T, dir, name, body string) string {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}
	return path
}

// passingGate returns a gate whose every check passes, built from real files and pins so a
// mutation of one collaborator is the only reason a test case fails.
func passingGate(t *testing.T) Gate {
	t.Helper()
	dir := t.TempDir()
	helper := writeTool(t, dir, "synapse-sandbox-check", "helper")
	cspm := writeTool(t, dir, "synapse-cspm", "cspm")
	pins := map[string]string{cspm: sha(t, cspm)}
	return Gate{
		Mode:        config.LaunchGateEnforce,
		Units:       []string{"synapse-egress-broker.service", "synapse-worker-sandbox-check.service"},
		UnitChecker: fakeUnits{"synapse-egress-broker.service": "active", "synapse-worker-sandbox-check.service": "active"},
		Broker:      fakeBroker{},
		Sandbox:     fakeSandbox{report: exactReport()},
		SandboxBin:  helper,
		Dependencies: []Dependency{
			{Capability: "sandbox-conformance", Path: helper},
			{Capability: "cspm", Path: cspm, PinRequired: true},
		},
		Pins:     pins,
		Verifier: binregistry.New(pins, false),
	}
}

func sha(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func checkByName(r Result, name string) CheckResult {
	for _, c := range r.Checks {
		if c.Name == name {
			return c
		}
	}
	return CheckResult{}
}

func TestGate(t *testing.T) {
	tests := []struct {
		name      string
		mutate    func(*Gate)
		failed    string
		also      string // a second check that must fail as a consequence
		reason    string
		blocks    bool
		sandboxed bool
	}{
		{name: "every check passes", mutate: func(*Gate) {}, blocks: false, sandboxed: true},
		{name: "required unit inactive", mutate: func(g *Gate) {
			g.UnitChecker = fakeUnits{"synapse-egress-broker.service": "failed", "synapse-worker-sandbox-check.service": "active"}
		}, failed: CheckUnits, reason: `synapse-egress-broker.service is "failed"`, blocks: true, sandboxed: true},
		{name: "unit query errors", mutate: func(g *Gate) { g.UnitChecker = fakeUnits{} }, failed: CheckUnits, reason: "unit query failed", blocks: true, sandboxed: true},
		{name: "units declared without a checker", mutate: func(g *Gate) { g.UnitChecker = nil }, failed: CheckUnits, reason: "no unit checker", blocks: true, sandboxed: true},
		{name: "broker unreachable", mutate: func(g *Gate) { g.Broker = fakeBroker{err: errors.New("dial: no such file")} }, failed: CheckBroker, reason: "replay recovery incomplete", blocks: true, sandboxed: true},
		{name: "broker replay recovery incomplete", mutate: func(g *Gate) {
			g.Broker = fakeBroker{err: errors.New("egress broker startup recovery has not completed")}
		}, failed: CheckBroker, reason: "recovery has not completed", blocks: true, sandboxed: true},
		{name: "no broker wired", mutate: func(g *Gate) { g.Broker = nil }, failed: CheckBroker, reason: "no egress broker", blocks: true, sandboxed: true},
		{name: "sandbox conformance fails", mutate: func(g *Gate) {
			r := exactReport()
			r.Checks[2] = sandboxcheck.FailResult("network", "network", "reachable")
			g.Sandbox = fakeSandbox{report: r}
		}, failed: CheckSandbox, reason: `"network" is fail`, blocks: true, sandboxed: true},
		{name: "sandbox conformance not strict", mutate: func(g *Gate) {
			r := exactReport()
			r.Strict = false
			g.Sandbox = fakeSandbox{report: r}
		}, failed: CheckSandbox, reason: "strict", blocks: true, sandboxed: true},
		{name: "report from a helper that exited non-zero fails", mutate: func(g *Gate) {
			g.Sandbox = fakeSandbox{report: exactReport(), err: errors.New("synapse-sandbox-check exited 1")}
		}, failed: CheckSandbox, reason: "exited 1", blocks: true, sandboxed: true},
		{name: "production under systemd without units fails", mutate: func(g *Gate) {
			g.Units = nil
			g.RequireUnits = true
		}, failed: CheckUnits, reason: "must declare SYNAPSE_WORKER_LAUNCH_UNITS", blocks: true, sandboxed: true},
		{name: "sandbox helper unavailable", mutate: func(g *Gate) { g.Sandbox = fakeSandbox{err: errors.New("synapse-sandbox-check exited 3")} }, failed: CheckSandbox, reason: "exited 3", blocks: true, sandboxed: true},
		{name: "no sandbox runner wired", mutate: func(g *Gate) { g.Sandbox = nil }, failed: CheckSandbox, reason: "no conformance runner", blocks: true},
		{name: "enabled capability dependency missing", mutate: func(g *Gate) {
			g.Dependencies[1].Path = filepath.Join(t.TempDir(), "absent-synapse-cspm")
		}, failed: CheckDependencies, reason: "cspm", blocks: true, sandboxed: true},
		{name: "dependency digest mismatch", mutate: func(g *Gate) {
			g.Pins = map[string]string{g.Dependencies[1].Path: strings.Repeat("a", 64)}
			g.Verifier = binregistry.New(g.Pins, false)
		}, failed: CheckDependencies, reason: "binary integrity check failed", blocks: true, sandboxed: true},
		{name: "required pin absent", mutate: func(g *Gate) {
			g.Pins = map[string]string{}
			g.Verifier = binregistry.New(nil, false)
		}, failed: CheckDependencies, reason: "pin in SYNAPSE_TOOL_HASHES is required", blocks: true, sandboxed: true},
		{name: "relative dependency path", mutate: func(g *Gate) { g.Dependencies[1].Path = "bin/synapse-cspm" }, failed: CheckDependencies, reason: "absolute or a bare name", blocks: true, sandboxed: true},
		{name: "bare dependency name missing from PATH", mutate: func(g *Gate) {
			g.Dependencies[1].Path = "synapse-cspm"
			g.LookPath = func(string) (string, error) { return "", errors.New("executable file not found") }
		}, failed: CheckDependencies, reason: "not found on PATH", blocks: true, sandboxed: true},
		{name: "bare dependency name resolves like the runtime", mutate: func(g *Gate) {
			resolved := g.Dependencies[1].Path
			g.Dependencies[1].Path = "synapse-cspm"
			g.LookPath = func(name string) (string, error) {
				if name != "synapse-cspm" {
					return "", errors.New("unexpected lookup")
				}
				return resolved, nil
			}
		}, blocks: false, sandboxed: true},
		{name: "empty dependency path", mutate: func(g *Gate) { g.Dependencies[1].Path = "" }, failed: CheckDependencies, reason: "no path is configured", blocks: true, sandboxed: true},
		{name: "helper failing its own pin is never run", mutate: func(g *Gate) {
			g.Pins[g.SandboxBin] = strings.Repeat("b", 64)
			g.Verifier = binregistry.New(g.Pins, false)
		}, failed: CheckSandbox, reason: "not run", also: CheckDependencies, blocks: true},
		{name: "no verifier wired", mutate: func(g *Gate) { g.Verifier = nil }, failed: CheckDependencies, reason: "no digest verifier", also: CheckSandbox, blocks: true},
		{name: "report mode logs but does not block", mutate: func(g *Gate) {
			g.Mode = config.LaunchGateReport
			g.Broker = fakeBroker{err: errors.New("down")}
		}, failed: CheckBroker, reason: "down", blocks: false, sandboxed: true},
		{name: "unknown mode enforces", mutate: func(g *Gate) {
			g.Mode = "off"
			g.Broker = fakeBroker{err: errors.New("down")}
		}, failed: CheckBroker, reason: "down", blocks: true, sandboxed: true},
		{name: "no units declared skips", mutate: func(g *Gate) { g.Units = nil; g.UnitChecker = nil }, blocks: false, sandboxed: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			g := passingGate(t)
			tt.mutate(&g)
			ran := false
			if s, ok := g.Sandbox.(fakeSandbox); ok {
				s.ran = &ran
				g.Sandbox = s
			}
			r := g.Run(context.Background())
			if len(r.Checks) != 4 {
				t.Fatalf("checks = %+v, want all four", r.Checks)
			}
			if got := r.Blocks(); got != tt.blocks {
				t.Fatalf("Blocks() = %t, want %t; result %+v", got, tt.blocks, r)
			}
			if ran != tt.sandboxed {
				t.Fatalf("sandbox ran = %t, want %t", ran, tt.sandboxed)
			}
			for _, c := range r.Checks {
				if c.Name == tt.failed {
					if c.Status != StatusFail || !strings.Contains(c.Reason, tt.reason) {
						t.Fatalf("%s = %+v, want fail containing %q", c.Name, c, tt.reason)
					}
					continue
				}
				if c.Status == StatusFail && c.Name != tt.also {
					t.Fatalf("unexpected failed check %+v", c)
				}
			}
			if tt.also != "" && checkByName(r, tt.also).Status != StatusFail {
				t.Fatalf("%s = %+v, want fail", tt.also, checkByName(r, tt.also))
			}
			if tt.failed == "" && r.Err() != nil {
				t.Fatalf("Err() = %v, want nil", r.Err())
			}
			if tt.failed != "" && (r.Err() == nil || !strings.Contains(r.Err().Error(), tt.failed+": ")) {
				t.Fatalf("Err() = %v, want it to name %s", r.Err(), tt.failed)
			}
		})
	}
}

func TestNoUnitsDeclaredIsASkip(t *testing.T) {
	g := passingGate(t)
	g.Units = nil
	if c := checkByName(g.Run(context.Background()), CheckUnits); c.Status != StatusSkip {
		t.Fatalf("units = %+v, want skip", c)
	}
}

func TestAppliesOnlyToRolesThatClaimExecution(t *testing.T) {
	for _, tt := range []struct {
		profile config.WorkerProfile
		want    bool
	}{
		{config.WorkerProfileExecution, true},
		{config.WorkerProfileAll, true},
		{config.WorkerProfileControl, false},
		{config.WorkerProfileIntegrations, false},
		{config.WorkerProfileLifecycle, false},
		{config.WorkerProfileNotifications, false},
	} {
		if got := Applies(tt.profile); got != tt.want {
			t.Errorf("Applies(%q) = %t, want %t", tt.profile, got, tt.want)
		}
	}
}

func depPaths(deps []Dependency) map[string]Dependency {
	out := map[string]Dependency{}
	for _, d := range deps {
		out[d.Capability+"="+d.Path] = d
	}
	return out
}

// TestDependenciesFollowEnabledEngines pins the derivation: each enabled engine contributes the exact
// configured binary the worker hands to it, and a disabled engine contributes nothing.
func TestDependenciesFollowEnabledEngines(t *testing.T) {
	base := config.Config{
		Environment:          "development",
		SandboxCheckBin:      "/opt/synapse/synapse-sandbox-check",
		ASTBin:               "/srv/tools/synapse-ast",
		SyftBin:              "/usr/local/bin/syft",
		GrypeBin:             "/usr/local/bin/grype",
		MvnBin:               "/usr/bin/mvn",
		GradleBin:            "/usr/local/bin/gradle",
		NPMBin:               "npm",
		CSPMHelperBin:        "/opt/synapse/synapse-cspm",
		OwnedAdvisoryEnabled: true,
	}
	tests := []struct {
		name    string
		mutate  func(*config.Config)
		want    []string
		missing []string
	}{
		{name: "defaults run only the helper and synapse-ast", mutate: func(*config.Config) {},
			want:    []string{"sandbox-conformance=/opt/synapse/synapse-sandbox-check", "code-quality-ast=/srv/tools/synapse-ast"},
			missing: []string{"sbom-syft=/usr/local/bin/syft", "detection-grype=/usr/local/bin/grype", "maven-resolve=/usr/bin/mvn", "gradle-resolve=/usr/local/bin/gradle", "npm-resolve=npm", "cspm=/opt/synapse/synapse-cspm"}},
		{name: "syft producer uses the configured syft path", mutate: func(c *config.Config) { c.SBOMProducer = "syft" },
			want: []string{"sbom-syft=/usr/local/bin/syft"}, missing: []string{"detection-grype=/usr/local/bin/grype"}},
		{name: "grype selected as a detection source", mutate: func(c *config.Config) { c.DetectionSources = "osv,grype" },
			want: []string{"detection-grype=/usr/local/bin/grype"}, missing: []string{"sbom-syft=/usr/local/bin/syft"}},
		{name: "resolvers enabled", mutate: func(c *config.Config) {
			c.MavenResolveEnabled, c.GradleResolveEnabled, c.NPMResolveEnabled = true, true, true
		}, want: []string{"maven-resolve=/usr/bin/mvn", "gradle-resolve=/usr/local/bin/gradle", "npm-resolve=npm"}},
		{name: "cspm enabled requires a pin", mutate: func(c *config.Config) { c.CSPMEnabled = true },
			want: []string{"cspm=/opt/synapse/synapse-cspm"}},
		{name: "declared extra tools", mutate: func(c *config.Config) { c.WorkerLaunchRequiredTools = []string{"naabu", "/opt/extra/tool"} },
			want: []string{"declared=naabu", "declared=/opt/extra/tool"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := base
			tt.mutate(&cfg)
			got := depPaths(Dependencies(cfg))
			for _, w := range tt.want {
				if _, ok := got[w]; !ok {
					t.Errorf("missing %s in %v", w, got)
				}
			}
			for _, m := range tt.missing {
				if _, ok := got[m]; ok {
					t.Errorf("unexpected %s in %v", m, got)
				}
			}
			if d, ok := got["cspm=/opt/synapse/synapse-cspm"]; ok && !d.PinRequired {
				t.Error("cspm must require a pin")
			}
		})
	}
}

func TestHelperPinRequiredInProductionWithPins(t *testing.T) {
	for _, tt := range []struct {
		env  string
		pins map[string]string
		want bool
	}{
		{"production", map[string]string{"x": "y"}, true},
		{"production", nil, false},
		{"development", map[string]string{"x": "y"}, false},
	} {
		deps := Dependencies(config.Config{Environment: tt.env, SandboxCheckBin: "/opt/synapse/synapse-sandbox-check", ToolHashes: tt.pins})
		if deps[0].Capability != "sandbox-conformance" || deps[0].PinRequired != tt.want {
			t.Errorf("env=%s pins=%v: helper dependency = %+v, want PinRequired=%t", tt.env, tt.pins, deps[0], tt.want)
		}
	}
}

// TestMovedBinaryPathIsWhatGetsHashed: a host that keeps syft at SYNAPSE_SYFT_BIN outside /opt/synapse
// has that file hashed. A pin for the packaged path does not satisfy it, and a tampered moved binary fails.
func TestMovedBinaryPathIsWhatGetsHashed(t *testing.T) {
	dir := t.TempDir()
	helper := writeTool(t, dir, "synapse-sandbox-check", "helper")
	ast := writeTool(t, dir, "synapse-ast", "ast")
	moved := writeTool(t, dir, "syft", "moved syft")
	cfg := config.Config{Environment: "development", SandboxCheckBin: helper, ASTBin: ast, SyftBin: moved, SBOMProducer: "syft", OwnedAdvisoryEnabled: true}
	cfg.ToolHashes = map[string]string{"/opt/synapse/syft": sha(t, helper), moved: strings.Repeat("d", 64)}
	g := New(cfg, config.LaunchGateEnforce, fakeBroker{})
	g.Sandbox = fakeSandbox{report: exactReport()}
	c := checkByName(g.Run(context.Background()), CheckDependencies)
	if c.Status != StatusFail || !strings.Contains(c.Reason, "sbom-syft "+moved) || !strings.Contains(c.Reason, "binary integrity check failed") {
		t.Fatalf("dependencies = %+v, want the moved syft path hashed and rejected", c)
	}
	cfg.ToolHashes[moved] = sha(t, moved)
	g = New(cfg, config.LaunchGateEnforce, fakeBroker{})
	g.Sandbox = fakeSandbox{report: exactReport()}
	if c := checkByName(g.Run(context.Background()), CheckDependencies); c.Status != StatusPass || !strings.Contains(c.Reason, moved) {
		t.Fatalf("dependencies = %+v, want the moved syft path to pass on its own pin", c)
	}
}

// TestEnabledCapabilityMissingDependencyBlocks drives the production builder: CSPM is enabled and its
// helper is absent, so the gate built by New blocks the worker before it claims.
func TestEnabledCapabilityMissingDependencyBlocks(t *testing.T) {
	dir := t.TempDir()
	helper := writeTool(t, dir, "synapse-sandbox-check", "helper")
	cfg := config.Config{
		SandboxCheckBin: helper,
		CSPMEnabled:     true,
		CSPMHelperBin:   filepath.Join(dir, "synapse-cspm"),
		ToolHashes:      map[string]string{"synapse-cspm": strings.Repeat("c", 64)},
	}
	g := New(cfg, config.LaunchGateEnforce, fakeBroker{})
	g.Sandbox = fakeSandbox{report: exactReport()}
	r := g.Run(context.Background())
	if !r.Blocks() {
		t.Fatalf("gate did not block: %+v", r)
	}
	if c := checkByName(r, CheckDependencies); c.Status != StatusFail || !strings.Contains(c.Reason, "cspm") {
		t.Fatalf("dependencies = %+v, want cspm failure", c)
	}
}

func TestNewWiresProductionCollaborators(t *testing.T) {
	cfg := config.Config{SandboxCheckBin: "/opt/synapse/synapse-sandbox-check", WorkerLaunchUnits: []string{"synapse-egress-broker.service"}}
	for _, tt := range []struct {
		mode string
		wait string
	}{{config.LaunchGateEnforce, "1m0s"}, {config.LaunchGateReport, "0s"}} {
		g := New(cfg, tt.mode, fakeBroker{})
		helper, ok := g.Sandbox.(HelperConformance)
		if !ok || helper.ReadyWait.String() != tt.wait {
			t.Fatalf("%s: sandbox = %#v, want the configured helper waiting %s", tt.mode, g.Sandbox, tt.wait)
		}
		if g.Mode != tt.mode || g.UnitChecker == nil || g.Verifier == nil || g.SandboxBin != cfg.SandboxCheckBin || len(g.Units) != 1 {
			t.Fatalf("%s: gate = %+v", tt.mode, g)
		}
	}
}
