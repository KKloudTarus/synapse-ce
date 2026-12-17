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
			out = append(out, unsupportedLanguageWarning(l))
		case ports.SASTLanguageNotEvaluated, ports.SASTLanguagePartial:
			if l.FilesPartial > 0 {
				out = append(out, fmt.Sprintf(
					"static analysis completed %d of %d admitted %s file(s), %d partial, %d missing (%s); findings for %s are a lower bound",
					l.FilesEvaluated-l.FilesPartial, l.FilesAdmitted, l.Language, l.FilesPartial, l.FilesMissing, l.Reason, l.Language))
				continue
			}
			out = append(out, fmt.Sprintf(
				"static analysis evaluated %d of %d admitted %s file(s) (%s); findings for %s are a lower bound",
				l.FilesEvaluated, l.FilesAdmitted, l.Language, l.Reason, l.Language))
		}
	}
	return out
}

// unsupportedLanguageWarning states what actually ran for a language with no language-specific security
// rule. The counts come from the row: a language whose admitted files were never evaluated is not
// described as a completed language-agnostic evaluation.
func unsupportedLanguageWarning(l ports.SASTLanguageCoverage) string {
	missing := l.FilesAdmitted - l.FilesEvaluated
	switch {
	case l.FilesPartial > 0:
		return fmt.Sprintf(
			"static analysis admitted %d %s file(s) but has no %s-specific security rule; language-agnostic rules completed %d, %d partial, %d missing",
			l.FilesAdmitted, l.Language, l.Language, l.FilesEvaluated-l.FilesPartial, l.FilesPartial, missing)
	case l.FilesEvaluated == 0:
		return fmt.Sprintf(
			"static analysis admitted %d %s file(s) but evaluated none of them (%d missing) and has no %s-specific security rule; "+
				"no rule inspected %s, so an empty result for %s is not evidence that a property was checked",
			l.FilesAdmitted, l.Language, missing, l.Language, l.Language, l.Language)
	case missing > 0:
		return fmt.Sprintf(
			"static analysis admitted %d %s file(s) but has no %s-specific security rule; language-agnostic rules evaluated %d of them (%d missing), "+
				"so an empty result for %s is not evidence that a property was checked",
			l.FilesAdmitted, l.Language, l.Language, l.FilesEvaluated, missing, l.Language)
	default:
		return fmt.Sprintf(
			"static analysis admitted %d %s file(s) but has no %s-specific security rule; language-agnostic rules evaluated all %d, "+
				"so an empty result for %s is not evidence that a property was checked",
			l.FilesAdmitted, l.Language, l.Language, l.FilesEvaluated, l.Language)
	}
}
