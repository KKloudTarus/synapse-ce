package sca

import (
	"fmt"
	"strings"

	"github.com/KKloudTarus/synapse-ce/internal/domain/rating"
	"github.com/KKloudTarus/synapse-ce/internal/domain/scanrun"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/codequality"
)

// codeQualityChecksMissing reports whether a grade lacks a required check that the deployment meant
// to run but could not. A check nobody requested qualifies the grade without lowering engine coverage,
// so an intentionally narrower run still reads as complete.
func codeQualityChecksMissing(rep rating.Report) bool {
	for _, dim := range []rating.Dimension{rating.Maintainability, rating.Reliability, rating.Security} {
		if rep.Unsupported(dim) {
			return true
		}
	}
	return false
}

// codeQualityChecksReason names why a grade lacks a required check: engine_error when a check ran and
// failed, unavailable when the deployment could not run it at all.
func codeQualityChecksReason(rep rating.Report) scanrun.EngineReason {
	for _, g := range rep.Gaps {
		for _, o := range g.Missing {
			if o.Status == rating.CheckFailed {
				return scanrun.ReasonEngineError
			}
		}
	}
	return scanrun.ReasonUnavailable
}

// codeQualityCheckFailureWarning names the checks that failed, without provider text, for a scan that
// keeps the rest of its code-quality report.
func codeQualityCheckFailureWarning(coverage []codequality.ASTOutcome) string {
	var failed []string
	for _, o := range coverage {
		if o.Status == string(rating.CheckFailed) {
			failed = append(failed, o.Dimension)
		}
	}
	if len(failed) == 0 {
		return "code-quality check failed; the grades that need it are qualified, not passed"
	}
	return fmt.Sprintf("code-quality %s check failed; the grades that need it are qualified, not passed", strings.Join(failed, ", "))
}
