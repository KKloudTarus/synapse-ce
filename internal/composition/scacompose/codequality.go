package scacompose

import (
	"log/slog"

	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/sandbox"
	asttool "github.com/KKloudTarus/synapse-ce/internal/infrastructure/tools/ast"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/tools/codeanalysis"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/tools/codeinventory"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/tools/coupling"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/tools/duplication"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/tools/githistory"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/tools/jsimports"
	"github.com/KKloudTarus/synapse-ce/internal/platform/config"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/codequality"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

// CodeQuality builds the code-quality engine every binary that runs a Project scan uses, so an analysis
// the worker records carries the same inventory, LOC, complexity, duplication and coupling as one the API
// records (#1559 section 2). Complexity, the structural and bug checks, and Git history run only through
// the confined sandbox runner; without one, behavioral hotspots and the grades that need those checks are
// reported unavailable rather than computed unconfined. Complexity stays metrics-only so hotspots keep
// their measurement without adding maintainability findings.
func CodeQuality(cfg config.Config, sb *sandbox.Runner, log *slog.Logger) *codequality.Service {
	if sb == nil {
		return codeQuality(cfg, nil, log) // a nil *sandbox.Runner must not become a non-nil interface
	}
	return codeQuality(cfg, sb, log)
}

func codeQuality(cfg config.Config, sb ports.ToolRunner, log *slog.Logger) *codequality.Service {
	options := []codequality.Option{
		codequality.WithDuplication(duplication.New(0)),
		codequality.WithInventory(codeinventory.New()),
		codequality.WithCoupling(coupling.New(jsimports.New())),
	}
	if sb != nil {
		ast := asttool.New(cfg.ASTBin).WithRunner(sb)
		options = append(options,
			codequality.WithComplexityMetricsOnly(ast),
			codequality.WithStructuralAnalyzer(ast),
			codequality.WithBugs(ast),
			codequality.WithGitHistory(githistory.New().WithRunner(sb), cfg.ProjectGitComparisonDepth),
		)
	} else {
		options = append(options,
			codequality.WithBehavioralHotspotsUnavailable("confined_tool_runner_unavailable"),
			codequality.WithASTChecksUnavailable("confined_tool_runner_unavailable"),
		)
		if log != nil {
			log.Warn("behavioral hotspots, structural and bug checks disabled: confined AST and Git runners are not configured")
		}
	}
	return codequality.New(codeanalysis.New(), options...)
}
