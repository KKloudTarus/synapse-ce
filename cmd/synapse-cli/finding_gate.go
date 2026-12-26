package main

import (
	"fmt"
	"io"

	"github.com/KKloudTarus/synapse-ce/internal/domain/sbom"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	scauc "github.com/KKloudTarus/synapse-ce/internal/usecase/sca"
)

// findingGate is the --fail-on decision over a scan's findings. It is computed once, before any output
// is written, so the human notice, the --json and SARIF results and the exit code all report the same
// counts.
//
// A finding without a recognised severity (an advisory that carries none, which is common for Go
// advisories read offline) ranks below every threshold, including info, so no --fail-on value can
// select it. It is counted in UnratedNotJudged instead of being dropped silently, and --fail-on-unknown
// moves it into the decision (UnratedJudged).
type findingGate struct {
	FailOn        shared.Severity `json:"fail_on"`
	FailOnUnknown bool            `json:"fail_on_unknown"`
	// AtOrAbove counts gating findings whose severity is at or above FailOn.
	AtOrAbove int `json:"at_or_above"`
	// UnratedJudged counts gating findings without a severity that --fail-on-unknown made fail the run.
	UnratedJudged int `json:"unrated_judged"`
	// UnratedNotJudged counts gating findings without a severity that --fail-on left out of the decision.
	UnratedNotJudged int `json:"unrated_not_judged"`
	// BackgroundExempt counts findings at or above FailOn, or without a severity, held back by test scope.
	BackgroundExempt int `json:"background_exempt"`
	// AIExempt counts findings at or above FailOn held back by the verified false-positive policy.
	AIExempt int `json:"ai_exempt"`
}

// failing is the number of findings that fail the run.
func (g findingGate) failing() int { return g.AtOrAbove + g.UnratedJudged }

// evaluateFindingGate applies --fail-on to res. Findings accepted by .synapseignore/VEX and precise-mode
// needs-verify findings never gate. A test-scope finding gates only with --include-test, and a finding
// the verified false-positive policy exempts never gates; neither of those is counted as unrated, because
// its severity is not why it was left out. A test-scope finding without a severity counts in BackgroundExempt.
func evaluateFindingGate(res *scauc.ScanResult, failOn shared.Severity, failOnUnknown, includeTest bool, aiExempt map[string]bool) findingGate {
	g := findingGate{FailOn: failOn, FailOnUnknown: failOnUnknown}
	if res == nil {
		return g
	}
	threshold := shared.SeverityRank(failOn)
	accepted := res.SuppressedKeys()
	verify := res.NeedsVerifyKeys()
	for _, f := range res.Findings {
		if accepted[f.DedupKey] || verify[f.DedupKey] {
			continue
		}
		rank := shared.SeverityRank(f.Severity)
		unrated := rank == 0
		if !unrated && rank < threshold {
			continue
		}
		if !includeTest && sbom.IsBackgroundScope(f.Scope) {
			g.BackgroundExempt++
			continue
		}
		if aiExempt[f.DedupKey] {
			if !unrated {
				g.AIExempt++
			}
			continue
		}
		switch {
		case !unrated:
			g.AtOrAbove++
		case failOnUnknown:
			g.UnratedJudged++
		default:
			g.UnratedNotJudged++
		}
	}
	return g
}

// sarifProperties is the gate summary a SARIF run carries, so a code-scanning consumer sees the same
// counts as --json.
func (g findingGate) sarifProperties() map[string]any {
	return map[string]any{"synapse.gate": map[string]any{
		"fail_on":            string(g.FailOn),
		"fail_on_unknown":    g.FailOnUnknown,
		"at_or_above":        g.AtOrAbove,
		"unrated_judged":     g.UnratedJudged,
		"unrated_not_judged": g.UnratedNotJudged,
		"background_exempt":  g.BackgroundExempt,
		"ai_exempt":          g.AIExempt,
	}}
}

// writeNotices prints the gate's disclosure lines to w (stderr), ahead of the verdict.
func (g findingGate) writeNotices(w io.Writer) {
	if g.BackgroundExempt > 0 {
		_, _ = fmt.Fprintf(w, "synapse-cli: %d background/test-scope finding(s) at or above %s or without a severity reported but exempt from the gate (use --include-test to gate them; one without a severity also needs --fail-on-unknown)\n", g.BackgroundExempt, g.FailOn)
	}
	if g.AIExempt > 0 {
		_, _ = fmt.Fprintf(w, "synapse-cli: %d verified low-risk false-positive candidate(s) at or above %s held back from the gate by policy (reported; not deleted)\n", g.AIExempt, g.FailOn)
	}
	if g.UnratedNotJudged > 0 {
		_, _ = fmt.Fprintf(w, "synapse-cli: %d finding(s) without a severity reported but not judged by --fail-on %s (use --fail-on-unknown to fail on them)\n", g.UnratedNotJudged, g.FailOn)
	}
}

// verdict is the gate failure, or nil when no finding fails the run.
func (g findingGate) verdict() error {
	switch {
	case g.AtOrAbove > 0 && g.UnratedJudged > 0:
		return gateFailed("%d finding(s) at or above %s and %d without a severity (--fail-on-unknown)", g.AtOrAbove, g.FailOn, g.UnratedJudged)
	case g.UnratedJudged > 0:
		return gateFailed("%d finding(s) without a severity (--fail-on-unknown)", g.UnratedJudged)
	case g.AtOrAbove > 0:
		return gateFailed("%d finding(s) at or above %s", g.AtOrAbove, g.FailOn)
	}
	return nil
}

// scanJSONDocument is the --json result: the scan result itself plus the gate decision and the CLI's filters. The embedded
// pointer keeps every ScanResult field at the top level, so existing consumers read it unchanged.
type scanJSONDocument struct {
	*scauc.ScanResult
	Gate    findingGate   `json:"gate"`
	Filters resultFilters `json:"filters"`
}
