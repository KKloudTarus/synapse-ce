package scacompose

import (
	"context"
	"errors"
	"os/exec"
	"sync"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/sandbox"
	asttool "github.com/KKloudTarus/synapse-ce/internal/infrastructure/tools/ast"
	"github.com/KKloudTarus/synapse-ce/internal/platform/config"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/capabilities"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

// helperCheckTimeout ends each startup check. The checks run side by side, so together they take about as
// long, plus the short grace period the runner gives a stopped helper.
const helperCheckTimeout = 10 * time.Second

// HelperReadiness is what one startup check of an analysis helper saw. Key is its capability key.
type HelperReadiness struct {
	Key    string
	State  capabilities.ReadinessState
	Reason string
}

// UsesASTHelper reports whether an engine composed from cfg runs synapse-ast: the code-quality engine with a
// sandbox, or a semantic scanner or reachability recorder with the judgment lifecycle.
func UsesASTHelper(cfg config.Config) bool {
	return cfg.SandboxEnabled || cfg.JudgmentsEnabled && (cfg.PythonTaintEnabled || cfg.JsTaintEnabled || cfg.JavaTaintEnabled ||
		cfg.JSReachabilityEnabled || cfg.PyReachabilityEnabled && cfg.PySemanticReachabilityEnabled)
}

// CheckHelpers runs each analysis helper this process would use once, through the runner its scans use. It
// says nothing about the helpers on a worker host. Helm and Kustomize run only in the sandbox, as in a scan.
func CheckHelpers(ctx context.Context, cfg config.Config, sb *sandbox.Runner) []HelperReadiness {
	if sb == nil {
		return checkHelpers(ctx, cfg, nil) // a nil *sandbox.Runner must not become a non-nil interface
	}
	return checkHelpers(ctx, cfg, sb)
}

func checkHelpers(ctx context.Context, cfg config.Config, runner ports.ToolRunner) []HelperReadiness {
	ctx, cancel := context.WithTimeout(ctx, helperCheckTimeout)
	defer cancel()
	type check struct {
		key string
		run func() error
	}
	var checks []check
	if UsesASTHelper(cfg) {
		checks = append(checks, check{"synapse_ast", func() error { return asttool.New(cfg.ASTBin).WithRunner(runner).Check(ctx) }})
	}
	if cfg.MisconfigEnabled && runner != nil {
		checks = append(checks,
			check{"helm", func() error { return checkRenderer(ctx, runner, "helm", "version", "--short") }},
			check{"kustomize", func() error { return checkRenderer(ctx, runner, "kustomize", "version") }})
	}
	out := make([]HelperReadiness, len(checks))
	var wg sync.WaitGroup
	for i, c := range checks {
		wg.Go(func() { out[i] = helperReadiness(c.key, c.run()) })
	}
	wg.Wait()
	return out
}

func checkRenderer(ctx context.Context, runner ports.ToolRunner, bin string, args ...string) error {
	if _, err := exec.LookPath(bin); err != nil {
		return exec.ErrNotFound
	}
	res, err := runner.Run(ctx, ports.ToolSpec{Name: bin, Args: args, MaxOutputBytes: 64 << 10})
	if err == nil && res.ExitCode != 0 {
		err = errors.New("version command failed")
	}
	return err
}

// helperReadiness maps a check result to fixed text, so no path or helper output reaches a client.
func helperReadiness(key string, err error) HelperReadiness {
	state, reason := capabilities.ReadinessUnavailable, "The helper failed its startup check in this API process."
	switch {
	case err == nil:
		state, reason = capabilities.ReadinessAvailable, "The helper passed its startup check in this API process. A worker host is not checked."
	case errors.Is(err, asttool.ErrMissing), errors.Is(err, exec.ErrNotFound):
		reason = "This API process did not find the helper at startup."
	case errors.Is(err, asttool.ErrNoBackend):
		reason = "The helper this API process found was built without its parser."
	case errors.Is(err, asttool.ErrNotChecked):
		state, reason = capabilities.ReadinessUnknown, "This API process has no writable temporary directory to check the helper with."
	}
	return HelperReadiness{Key: key, State: state, Reason: reason}
}
