package projectuc

import (
	"strings"

	"github.com/KKloudTarus/synapse-ce/internal/domain/projectanalysis"
	"github.com/KKloudTarus/synapse-ce/internal/domain/rating"
	"github.com/KKloudTarus/synapse-ce/internal/domain/scanrun"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/codequality"
	scauc "github.com/KKloudTarus/synapse-ce/internal/usecase/sca"
)

// analysisRatingGaps returns every grade the scan could not fully support, and why. A gap with an
// unavailable or failed check marks the analysis as a lower bound. It reads the outcomes the scan
// recorded, so a server scan, a worker scan and a pipeline import are judged alike.
func analysisRatingGaps(result *scauc.ScanResult, origin projectanalysis.Origin) []rating.Gap {
	gaps := codeQualityRatingGaps(result, origin)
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
			gaps = rating.AddGap(gaps, rating.Security, stopped)
		}
	}
	for _, o := range result.EngineOutcomes {
		check, ok := securityEngineChecks[o.Engine]
		if !ok {
			continue
		}
		stopped := rating.CheckOutcome{Check: check, Status: rating.CheckFailed, Reason: stableReason(string(o.Reason))}
		switch {
		case o.Engine == "sast" && engineStoppedEarly(o):
			gaps = rating.AddGap(gaps, rating.Security, stopped)
		case origin == projectanalysis.OriginCI && o.Execution == scanrun.EngineNotRun && o.Reason != scanrun.ReasonNotApplicable:
			// Switched off on the runner. As in pushedCheckOutcome, that is not the Project's choice.
			stopped.Status = rating.CheckUnavailable
			gaps = rating.AddGap(gaps, rating.Security, stopped)
		}
	}
	return gaps
}

// securityEngineChecks names the check of each scan engine whose findings feed the security grade.
var securityEngineChecks = map[string]string{
	"sast":    rating.CheckStaticAnalysis,
	"secrets": rating.CheckSecretScan,
	"iac":     rating.CheckMisconfigScan,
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
// check is unavailable with the engine's reason. A server scan without a code-quality engine carries none.
func codeQualityRatingGaps(result *scauc.ScanResult, origin projectanalysis.Origin) []rating.Gap {
	if result == nil {
		return nil
	}
	for _, o := range result.EngineOutcomes {
		if o.Engine != "code_quality" {
			continue
		}
		if o.Execution == scanrun.EngineTimedOut || o.Execution == scanrun.EngineNotRun && o.Reason == scanrun.ReasonBudgetExhausted {
			return qualityGaps(func(check string) rating.CheckOutcome {
				return rating.CheckOutcome{Check: check, Status: rating.CheckUnavailable, Reason: stableReason(string(o.Reason))}
			})
		}
	}
	if origin == projectanalysis.OriginCI {
		return qualityGaps(func(check string) rating.CheckOutcome { return pushedCheckOutcome(result.CodeQuality, check) })
	}
	if result.CodeQuality == nil {
		return nil
	}
	return result.CodeQuality.Rating.Gaps
}

func qualityGaps(outcome func(check string) rating.CheckOutcome) []rating.Gap {
	var outcomes []rating.CheckOutcome
	for _, dim := range []rating.Dimension{rating.Maintainability, rating.Reliability, rating.Security} {
		for _, check := range rating.RequiredChecks(dim) {
			outcomes = append(outcomes, outcome(check))
		}
	}
	return rating.Qualify(rating.Report{}, outcomes).Gaps
}

// pushedCheckOutcome reads what a pipeline's code-quality report says about one check. A server decides
// which checks it asks for, so there a check nobody requested is a deliberate choice. A pipeline cannot
// make that choice for the Project: a check its CLI did not run, or does not report, is unavailable.
func pushedCheckOutcome(report *codequality.Report, check string) rating.CheckOutcome {
	missing := rating.CheckOutcome{Check: check, Status: rating.CheckUnavailable, Reason: string(rating.CheckNotRequested)}
	if report == nil {
		return missing
	}
	if check == "duplication" {
		if report.Duplication != nil {
			return rating.CheckOutcome{Check: check, Status: rating.CheckCompleted}
		}
		return missing
	}
	for _, o := range report.ASTCoverage {
		if o.Dimension == check {
			if status := rating.CheckStatus(o.Status); status.Valid() && status != rating.CheckNotRequested {
				return rating.CheckOutcome{Check: check, Status: status, Reason: stableReason(o.Reason)}
			}
		}
	}
	return missing
}

// stableReason keeps a reason only when it looks like one of our codes, because a pipeline supplies it and
// it is repeated in pull request comments.
func stableReason(reason string) string {
	if len(reason) > 64 || strings.Trim(reason, "abcdefghijklmnopqrstuvwxyz_") != "" {
		return ""
	}
	return reason
}
