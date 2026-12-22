package projectuc

import (
	"github.com/KKloudTarus/synapse-ce/internal/domain/rating"
	"github.com/KKloudTarus/synapse-ce/internal/domain/scanrun"
	scauc "github.com/KKloudTarus/synapse-ce/internal/usecase/sca"
)

// analysisRatingGaps returns every grade the scan could not fully support, and why. A gap with an
// unavailable or failed check marks the analysis as a lower bound. It reads the outcomes the scan
// recorded, so a server scan, a worker scan and a pipeline import are judged alike.
func analysisRatingGaps(result *scauc.ScanResult) []rating.Gap {
	gaps := codeQualityRatingGaps(result)
	if result == nil {
		return gaps
	}
	if result.CodeQuality != nil && result.CodeQuality.Rating.ChangedLinesOnly() && !(rating.Report{Gaps: gaps}).ChangedLinesOnly() {
		gaps = rating.AddGap(gaps, rating.Security, rating.ChangedLines())
	}
	if walk, findings := codeQualityTruncated(result); walk {
		stopped := rating.CheckOutcome{Check: rating.CheckCodeQuality, Status: rating.CheckFailed, Reason: string(scanrun.ReasonTruncated)}
		gaps = rating.AddGap(gaps, rating.Maintainability, stopped)
		if findings {
			gaps = rating.AddGap(gaps, rating.Reliability, stopped)
		}
	}
	for _, o := range result.EngineOutcomes {
		if o.Engine == "sast" && engineStoppedEarly(o) {
			return rating.AddGap(gaps, rating.Security, rating.CheckOutcome{Check: rating.CheckStaticAnalysis, Status: rating.CheckFailed, Reason: string(o.Reason)})
		}
	}
	return gaps
}

// engineStoppedEarly reports whether an engine that was asked to run did not cover its input: a file, byte
// or finding limit, unreadable input, an error, or the scan time budget. An engine that was disabled or had
// nothing to analyze is not in this set.
func engineStoppedEarly(o scanrun.EngineOutcome) bool {
	switch o.Execution {
	case scanrun.EngineFailed, scanrun.EngineTimedOut, scanrun.EngineCancelled:
		return true
	case scanrun.EngineNotRun:
		return o.Reason == scanrun.ReasonBudgetExhausted
	}
	return o.Coverage == scanrun.CoveragePartial
}

// codeQualityTruncated reports whether the code-quality walk stopped early, and whether that could have
// hidden findings rather than only measurements.
func codeQualityTruncated(result *scauc.ScanResult) (truncated, findings bool) {
	report := result.CodeQuality
	if report == nil {
		return false, false
	}
	return report.Truncated || report.Complexity != nil && report.Complexity.Truncated || report.Duplication != nil && report.Duplication.Truncated, report.Truncated
}

// codeQualityRatingGaps returns the grades the scan's code-quality report could not fully support.
// A code-quality engine stopped or skipped by the scan budget ran none of its checks, so every required
// check is unavailable with the engine's reason. A scan without a code-quality engine, such as a CI
// import, carries none.
func codeQualityRatingGaps(result *scauc.ScanResult) []rating.Gap {
	if result == nil {
		return nil
	}
	for _, o := range result.EngineOutcomes {
		if o.Engine != "code_quality" {
			continue
		}
		if o.Execution == scanrun.EngineTimedOut || o.Execution == scanrun.EngineNotRun && o.Reason == scanrun.ReasonBudgetExhausted {
			var outcomes []rating.CheckOutcome
			for _, dim := range []rating.Dimension{rating.Maintainability, rating.Reliability, rating.Security} {
				for _, check := range rating.RequiredChecks(dim) {
					outcomes = append(outcomes, rating.CheckOutcome{Check: check, Status: rating.CheckUnavailable, Reason: string(o.Reason)})
				}
			}
			return rating.Qualify(rating.Report{}, outcomes).Gaps
		}
	}
	if result.CodeQuality == nil {
		return nil
	}
	return result.CodeQuality.Rating.Gaps
}
