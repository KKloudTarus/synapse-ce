package main

import (
	"context"
	"fmt"
	"log/slog"
	"sort"
	"strings"

	"github.com/KKloudTarus/synapse-ce/internal/composition/workerroles"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/sandbox"
	"github.com/KKloudTarus/synapse-ce/internal/platform/config"
	cspmuc "github.com/KKloudTarus/synapse-ce/internal/usecase/cspm"
	dastrunuc "github.com/KKloudTarus/synapse-ce/internal/usecase/dastrun"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/inbox"
	notificationuc "github.com/KKloudTarus/synapse-ce/internal/usecase/notification"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/orchestrator"
	ownershipuc "github.com/KKloudTarus/synapse-ce/internal/usecase/ownership"
	reconuc "github.com/KKloudTarus/synapse-ce/internal/usecase/recon"
	scauc "github.com/KKloudTarus/synapse-ce/internal/usecase/sca"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/usercontacts"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/worker"
)

// ownsSingletons reports whether a profile owns singleton work and campaigns for the maintenance lease.
// The execution role never does (#1559); every other profile keeps its lease.
func ownsSingletons(cfg config.Config) bool {
	return cfg.WorkerProfile != config.WorkerProfileExecution
}

// assertClaimSet checks a role's handler map against the role's kind set (#1559): a handler outside the
// set would claim work the other role owns, and a missing kind would leave its jobs unclaimed, unless
// the feature that produces it is off. The execution role must also own no maintenance task. The `all`
// profile is checked against both sets; the three retired profiles are subsets and are not checked.
func assertClaimSet(cfg config.Config, handlers map[string]worker.Handler, maintenance []func(context.Context)) error {
	var want []string
	var problems []string
	switch cfg.WorkerProfile {
	case config.WorkerProfileControl:
		want = workerroles.ControlKinds()
	case config.WorkerProfileExecution:
		want = workerroles.ExecutionKinds()
		if len(maintenance) > 0 {
			problems = append(problems, fmt.Sprintf("execution owns no singleton but %d maintenance tasks were registered", len(maintenance)))
		}
	case config.WorkerProfileAll:
		want = append(workerroles.ControlKinds(), workerroles.ExecutionKinds()...)
	default:
		return nil
	}
	disabled := disabledKinds(cfg)
	wanted := map[string]bool{}
	for _, kind := range want {
		wanted[kind] = true
	}
	for kind := range handlers {
		if !wanted[kind] {
			problems = append(problems, fmt.Sprintf("%q is not a %s kind", kind, cfg.WorkerProfile))
		}
	}
	for _, kind := range want {
		if _, ok := handlers[kind]; ok || disabled[kind] {
			continue
		}
		problems = append(problems, fmt.Sprintf("%q has no handler and its feature is enabled", kind))
	}
	if len(problems) == 0 {
		return nil
	}
	sort.Strings(problems)
	return fmt.Errorf("%s", strings.Join(problems, "; "))
}

// disabledKinds names the kinds a role may leave unclaimed because the feature that enqueues them is off.
func disabledKinds(cfg config.Config) map[string]bool {
	out := map[string]bool{}
	if !cfg.NotificationEnabled {
		for _, kind := range []string{notificationuc.JobKind, usercontacts.JobKind, inbox.JobKind, inbox.SlackJobKind, inbox.TeamsJobKind} {
			out[kind] = true
		}
	}
	if cfg.OwnershipMode == "off" {
		out[ownershipuc.RouteJobKind] = true
	}
	if !cfg.CSPMEnabled {
		out[cspmuc.JobKind] = true
	}
	if !cfg.AgentEnabled || strings.TrimSpace(cfg.LLMModel) == "" {
		out[orchestrator.JobKind] = true
	}
	return out
}

// sandboxLimitState reports whether each worker sandbox runner enforces cgroup resource limits.
type sandboxLimitState struct {
	Worker bool
	SCA    bool
}

func workerSandboxLimits(cfg config.Config, sb, scaSandbox *sandbox.Runner) sandboxLimitState {
	return sandboxLimitState{
		Worker: sb != nil && sb.CgroupLimitsEnforced(),
		SCA:    !cfg.SandboxEnabled || scaSandbox != nil && scaSandbox.CgroupLimitsEnforced(),
	}
}

// withholdUnenforcedRunnerKinds removes the execution-kind handlers whose runner cannot enforce
// resource limits, so the worker neither advertises nor claims that work. The service still
// composes; only claiming is refused.
func withholdUnenforcedRunnerKinds(handlers map[string]worker.Handler, limits sandboxLimitState, log *slog.Logger) map[string]worker.Handler {
	out := make(map[string]worker.Handler, len(handlers))
	var withheld []string
	for kind, handler := range handlers {
		if kindNeedsLimitedRunner(kind, limits) {
			withheld = append(withheld, kind)
			continue
		}
		out[kind] = handler
	}
	if len(withheld) > 0 && log != nil {
		sort.Strings(withheld)
		log.Warn("worker will not claim kinds whose sandbox cgroup limits are not enforced",
			"kinds", withheld, "worker_sandbox_limits", limits.Worker, "sca_sandbox_limits", limits.SCA)
	}
	return out
}

func kindNeedsLimitedRunner(kind string, limits sandboxLimitState) bool {
	switch kind {
	case reconuc.JobKind, dastrunuc.JobKind, cspmuc.JobKind, orchestrator.JobKind:
		return !limits.Worker
	case scauc.ScanJobKind:
		// A scan's taint analyzers run in the worker runner, its tools in the SCA runner.
		return !limits.SCA || !limits.Worker
	default:
		return false
	}
}
