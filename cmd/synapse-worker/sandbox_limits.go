package main

import (
	"maps"

	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/sandbox"
	"github.com/KKloudTarus/synapse-ce/internal/platform/config"
	cspmuc "github.com/KKloudTarus/synapse-ce/internal/usecase/cspm"
	dastrunuc "github.com/KKloudTarus/synapse-ce/internal/usecase/dastrun"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/orchestrator"
	reconuc "github.com/KKloudTarus/synapse-ce/internal/usecase/recon"
	scauc "github.com/KKloudTarus/synapse-ce/internal/usecase/sca"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/worker"
)

// runnerUsable reports whether runner accepts tool runs. A nil runner is the development scan path without a
// sandbox, and a deployment that configured no limits needs no limiter.
func runnerUsable(cfg config.Config, runner *sandbox.Runner) bool {
	return runner == nil || runner.CgroupLimitsEnforced() || (cfg.SandboxMemMax <= 0 && cfg.SandboxPidsMax <= 0)
}

// claimableHandlers returns the handlers whose sandbox runner accepts tool runs. scan is the runner of the
// scan tools and tools the one of every other execution kind. Without live egress a verification run starts
// no tool: its handler only records egress_unavailable, so it stays claimable.
func claimableHandlers(handlers map[string]worker.Handler, scan, tools, egressLive bool) map[string]worker.Handler {
	out := maps.Clone(handlers)
	if !scan {
		delete(out, scauc.ScanJobKind)
	}
	if !tools {
		delete(out, reconuc.JobKind)
		delete(out, cspmuc.JobKind)
		delete(out, orchestrator.JobKind)
		if egressLive {
			delete(out, dastrunuc.JobKind)
		}
	}
	return out
}
