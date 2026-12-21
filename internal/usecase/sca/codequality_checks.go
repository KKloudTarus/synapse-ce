package sca

import "github.com/KKloudTarus/synapse-ce/internal/domain/rating"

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
