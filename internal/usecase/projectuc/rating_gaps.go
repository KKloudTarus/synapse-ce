package projectuc

import (
	"github.com/KKloudTarus/synapse-ce/internal/domain/rating"
	"github.com/KKloudTarus/synapse-ce/internal/domain/scanrun"
	scauc "github.com/KKloudTarus/synapse-ce/internal/usecase/sca"
)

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
