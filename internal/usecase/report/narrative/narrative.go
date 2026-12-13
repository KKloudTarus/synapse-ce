// Package narrative projects stored report facts into the same text for every format.
package narrative

import (
	"fmt"
	"slices"
	"strings"

	"github.com/KKloudTarus/synapse-ce/internal/domain/engagement"
	"github.com/KKloudTarus/synapse-ce/internal/domain/finding"
	"github.com/KKloudTarus/synapse-ce/internal/domain/scanrun"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

// SplitFindings keeps informational first-party history out of current risk
// counts while retaining the stored order within each group.
func SplitFindings(findings []finding.Finding) (current, historical []finding.Finding) {
	first := slices.IndexFunc(findings, func(f finding.Finding) bool { return f.Class == finding.ClassFirstPartyHistoric })
	if first < 0 {
		return findings, nil
	}
	current = slices.Clone(findings[:first])
	for _, f := range findings[first:] {
		if f.Class == finding.ClassFirstPartyHistoric {
			historical = append(historical, f)
		} else {
			current = append(current, f)
		}
	}
	return current, historical
}

// OpenFindings keeps closed records in the report without recommending further work.
func OpenFindings(current []finding.Finding) []finding.Finding {
	closed := func(f finding.Finding) bool { return f.Status.PagerTerminal() }
	if !slices.ContainsFunc(current, closed) {
		return current
	}
	return slices.DeleteFunc(slices.Clone(current), closed)
}

// Methodology uses the included findings for counts and the current execution
// for source attribution. Retained findings cannot prove what ran this time.
func Methodology(findings []finding.Finding, insight ports.ReportInsight) []string {
	manual := 0
	sources := []struct {
		id, label string
		count     int
	}{
		{id: "advisory-store", label: "Synapse advisory store"},
		{id: "osv", label: "OSV"},
		{id: "grype", label: "Grype"},
	}
	for _, f := range findings {
		if f.Kind == finding.KindManual {
			manual++
		}
		if f.Kind == finding.KindSCA || f.Kind == "" {
			for i := range sources {
				if slices.Contains(f.Sources, sources[i].id) {
					sources[i].count++
				}
			}
		}
	}
	var current, recorded []string
	for _, source := range sources {
		if slices.Contains(insight.DetectionSources, source.id) {
			current = append(current, source.label)
		}
		if source.count > 0 {
			recorded = append(recorded, fmt.Sprintf("%s (%d)", source.label, source.count))
		}
	}
	lines := []string{fmt.Sprintf("Manual findings in this report: %d.", manual)}
	if !insight.HasScan {
		lines = append(lines, "No scan result is recorded.")
	} else {
		coverage := scanrun.ComputeEngineCoverage(insight.EngineOutcomes)
		lines = append(lines, fmt.Sprintf("Scan coverage is %s for the required engines in this execution.", coverage.Status))
		outcomes, _ := scanrun.CanonicalEngineOutcomes(insight.EngineOutcomes)
		switch {
		case slices.ContainsFunc(outcomes, func(o scanrun.EngineOutcome) bool { return o.Engine == "sca" && o.Execution == scanrun.EngineNotRun }):
			lines = append(lines, "Software composition analysis did not run in this execution.")
		case len(current) == 0:
			lines = append(lines, "Detection sources are unknown for this execution.")
		default:
			lines = append(lines, "Recorded detection sources: "+strings.Join(current, ", ")+".")
		}
	}
	if len(recorded) > 0 {
		lines = append(lines, "Sources on included findings: "+strings.Join(recorded, ", ")+".")
	}
	if slices.ContainsFunc(findings, func(f finding.Finding) bool {
		return f.Class != finding.ClassFirstPartyHistoric && (f.Kind == finding.KindSCA || f.Kind == "")
	}) {
		lines = append(lines, "Risk priority puts CISA KEV entries first, then uses EPSS weighted by CVSS.")
	}
	return lines
}

// Reproducibility identifies every input counted in the displayed score.
func Reproducibility(insight ports.ReportInsight) []string {
	if len(insight.PinnedInputs)+len(insight.UnpinnedInputs) == 0 {
		return nil
	}
	lines := []string{fmt.Sprintf("Reproducibility score: %d%% of disclosed inputs are pinned.", insight.ReproScore)}
	if len(insight.PinnedInputs) > 0 {
		lines = append(lines, "Pinned: "+strings.Join(insight.PinnedInputs, ", "))
	}
	if len(insight.UnpinnedInputs) > 0 {
		lines = append(lines, "Unpinned: "+strings.Join(insight.UnpinnedInputs, ", "))
	}
	return lines
}

// AuthorizationWindow renders the engagement's recorded window (UTC dates).
func AuthorizationWindow(eng *engagement.Engagement) string {
	if eng.AuthorizedFrom == nil && eng.AuthorizedTo == nil {
		return "Not recorded"
	}
	const layout = "2006-01-02"
	from, to := "open", "open"
	if eng.AuthorizedFrom != nil {
		from = eng.AuthorizedFrom.UTC().Format(layout)
	}
	if eng.AuthorizedTo != nil {
		to = eng.AuthorizedTo.UTC().Format(layout)
	}
	return from + " → " + to
}

// Posture qualifies risk statements with the coverage of this execution.
func Posture(crit, high, total int, insight ports.ReportInsight) string {
	coverage := scanrun.ComputeEngineCoverage(insight.EngineOutcomes)
	incompleteCoverage := insight.HasScan && !coverage.Complete()
	mixedResults := insight.HasScan && insight.IncludesPreviousResults
	qualifier := ""
	if incompleteCoverage {
		qualifier = fmt.Sprintf(" Required-engine coverage is %s (%d/%d completed), so these findings are a lower bound.", coverage.Status, coverage.Completed, coverage.Required)
	} else if mixedResults {
		qualifier = " This report includes retained findings from a previous result; current required-engine coverage does not establish whole-assessment coverage."
	}
	switch {
	case crit > 0:
		return fmt.Sprintf("Overall posture: HIGH RISK – %d critical and %d high-severity finding(s) require prompt remediation.%s", crit, high, qualifier)
	case high > 0:
		return fmt.Sprintf("Overall posture: ELEVATED RISK – %d high-severity finding(s) should be remediated.%s", high, qualifier)
	case incompleteCoverage || mixedResults:
		return fmt.Sprintf("Overall posture: INCONCLUSIVE – %d finding(s) in this report. The %s.", total, reportCoverageLimitation(coverage, mixedResults))
	case !insight.HasScan:
		return "The available records do not establish an overall risk level."
	case total > 0:
		return "Overall posture: LOW RISK – findings were identified, none critical or high."
	default:
		return "This report includes no current findings with an open disposition."
	}
}

func reportCoverageLimitation(coverage scanrun.EngineCoverage, mixedResults bool) string {
	if mixedResults {
		return "result includes retained findings from a previous execution and current coverage does not establish whole-assessment coverage"
	}
	return fmt.Sprintf("required-engine coverage is %s (%d/%d completed)", coverage.Status, coverage.Completed, coverage.Required)
}
