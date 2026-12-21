package qualitygate

import (
	"fmt"
	"strings"

	"github.com/KKloudTarus/synapse-ce/internal/domain/rating"
)

// Decision is the overall quality-gate verdict rendered in a Markdown summary.
type Decision string

const (
	DecisionPassed    Decision = "passed"
	DecisionFailed    Decision = "failed"
	DecisionNoVerdict Decision = "no_verdict"
)

// RenderMarkdown renders a deterministic, credential-free quality-gate summary suitable for a PR/MR
// comment. The scope is display text supplied by the caller (for example "new code vs main").
func RenderMarkdown(scope string, rep rating.Report, dupDensity float64, coverage string, result Result) string {
	decision := DecisionPassed
	if !result.Passed {
		decision = DecisionFailed
	}
	return RenderMarkdownWithDecision(scope, rep, dupDensity, coverage, result, decision)
}

// RenderMarkdownWithDecision renders a quality-gate summary using the caller's overall gate decision
// so an incomplete input with no settled failure can be distinguished from a settled failure.
func RenderMarkdownWithDecision(scope string, rep rating.Report, dupDensity float64, coverage string, result Result, decision Decision) string {
	return RenderMarkdownWithUnresolved(scope, rep, dupDensity, coverage, result, decision, nil)
}

// RenderMarkdownWithUnresolved renders like RenderMarkdownWithDecision and also marks the conditions whose
// outcome could still change, so a provisional pass or failure does not read as settled.
func RenderMarkdownWithUnresolved(scope string, rep rating.Report, dupDensity float64, coverage string, result Result, decision Decision, unresolved func(ConditionResult) bool) string {
	status := "❌ **Quality gate failed**"
	switch decision {
	case DecisionPassed:
		if result.Passed {
			status = "✅ **Quality gate passed**"
		}
	case DecisionNoVerdict:
		status = "❌ **Quality gate has no verdict**"
	}

	var out strings.Builder
	fmt.Fprintf(&out, "## Synapse quality gate\n\n%s _(%s)_\n\n", status, scope)
	fmt.Fprintf(&out, "| Rating | Grade |\n|---|---|\n| Security | %s |\n| Reliability | %s |\n| Maintainability | %s |\n", rep.Security, rep.Reliability, rep.Maintainability)
	fmt.Fprintf(&out, "\nDuplication %.1f%% · Coverage %s\n\n", dupDensity, coverage)
	out.WriteString("| Condition | Actual | |\n|---|---|---|\n")
	for _, cr := range result.Results {
		mark := "✅"
		switch {
		case unresolved != nil && unresolved(cr):
			mark = "UNRESOLVED"
		case !cr.Passed:
			mark = "❌"
		}
		fmt.Fprintf(&out, "| `%s` | %s | %s |\n", cr.Condition, renderConditionActual(cr), mark)
	}
	return out.String()
}

func renderConditionActual(cr ConditionResult) string {
	if cr.Unmeasured {
		return "no data"
	}
	return fmt.Sprintf("actual %g", cr.Actual)
}
