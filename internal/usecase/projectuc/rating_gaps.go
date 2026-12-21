package projectuc

import (
	"github.com/KKloudTarus/synapse-ce/internal/domain/rating"
	scauc "github.com/KKloudTarus/synapse-ce/internal/usecase/sca"
)

// codeQualityRatingGaps returns the grades the scan's code-quality report could not fully support.
// A scan without a code-quality report, such as a CI import, carries none.
func codeQualityRatingGaps(result *scauc.ScanResult) []rating.Gap {
	if result == nil || result.CodeQuality == nil {
		return nil
	}
	return result.CodeQuality.Rating.Gaps
}
