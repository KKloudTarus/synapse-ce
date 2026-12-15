package sca

import (
	"fmt"

	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

// sastLanguageWarnings names every admitted source language whose files were not fully evaluated by
// language-specific security rules. An evaluated language with no finding produces no warning: that is a
// completed evaluation with zero output, and the native result already records it as such.
func sastLanguageWarnings(languages []ports.SASTLanguageCoverage) []string {
	var out []string
	for _, l := range languages {
		switch l.Status {
		case ports.SASTLanguageUnsupported:
			out = append(out, fmt.Sprintf(
				"static analysis admitted %d %s file(s) but has no %s-specific security rule; only language-agnostic rules ran there, "+
					"so an empty result for %s is not evidence that a property was checked", l.FilesAdmitted, l.Language, l.Language, l.Language))
		case ports.SASTLanguageNotEvaluated, ports.SASTLanguagePartial:
			out = append(out, fmt.Sprintf(
				"static analysis evaluated %d of %d admitted %s file(s) (%s); findings for %s are a lower bound",
				l.FilesEvaluated, l.FilesAdmitted, l.Language, l.Reason, l.Language))
		}
	}
	return out
}
