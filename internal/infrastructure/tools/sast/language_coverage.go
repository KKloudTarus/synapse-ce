package sast

import (
	"sort"

	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

// sourceLanguageExts is the closed vocabulary of source languages whose admission the report discloses.
// A file outside it (data, markup, documentation) is still scanned by the language-agnostic rules but is
// not a source language, so it has no row. A listed language that no security rule targets reports
// unsupported: admitting its files and evaluating nothing language-specific is the state to disclose.
var sourceLanguageExts = map[string]string{
	".go": "go",
	".py": "python", ".pyi": "python", ".pyw": "python", ".pyx": "python",
	".java": "java",
	".kt":   "kotlin", ".kts": "kotlin",
	".scala": "scala", ".sc": "scala",
	".js": "javascript", ".jsx": "javascript", ".mjs": "javascript", ".cjs": "javascript",
	".vue": "javascript", ".svelte": "javascript", ".astro": "javascript",
	".ts": "typescript", ".tsx": "typescript", ".mts": "typescript", ".cts": "typescript",
	".cs": "csharp",
	".vb": "vb",
	".c":  "c", ".h": "c",
	".cpp": "cpp", ".cc": "cpp", ".cxx": "cpp", ".c++": "cpp", ".hpp": "cpp", ".hh": "cpp", ".hxx": "cpp", ".h++": "cpp",
	".m": "objective-c", ".mm": "objective-c",
	".swift": "swift",
	".dart":  "dart",
	".rs":    "rust",
	".rb":    "ruby", ".rake": "ruby", ".ru": "ruby", ".gemspec": "ruby", ".erb": "ruby",
	".php": "php", ".phtml": "php", ".php5": "php", ".phar": "php",
	".tf": "terraform", ".tfvars": "terraform",
}

// languageExts inverts sourceLanguageExts once, so rule applicability is computed per language.
var languageExts = func() map[string][]string {
	out := make(map[string][]string)
	for ext, lang := range sourceLanguageExts {
		out[lang] = append(out[lang], ext)
	}
	return out
}()

// isSecurityRule mirrors isSecurityFinding on the rule's catalogue metadata.
func isSecurityRule(r *rule) bool {
	switch r.ruleType() {
	case "vulnerability", "security_hotspot":
		return true
	}
	return r.ruleQuality() == "security"
}

// languageRuleCoverage is the static rule applicability of one language: how many security rules are
// gated to it, how many language-agnostic security rules run on every file, and the CWE identifiers the
// language-specific ones evaluate.
type languageRuleCoverage struct {
	languageRules int
	genericRules  int
	properties    []string
}

func (a *Analyzer) ruleCoverageFor(lang string) languageRuleCoverage {
	exts := languageExts[lang]
	var cov languageRuleCoverage
	cwes := map[string]bool{}
	for i := range a.rules {
		r := &a.rules[i]
		if !isSecurityRule(r) {
			continue
		}
		if r.exts == nil {
			cov.genericRules++
			continue
		}
		for _, ext := range exts {
			if r.exts[ext] {
				cov.languageRules++
				if r.cwe != "" {
					cwes[r.cwe] = true
				}
				break
			}
		}
	}
	for cwe := range cwes {
		cov.properties = append(cov.properties, cwe)
	}
	sort.Strings(cov.properties)
	return cov
}

// languageTally counts admitted and evaluated files per language. Files are keyed by their walk path so
// a notebook's cells count as one file; the keys never leave this package.
type languageTally struct {
	admitted     map[string]map[string]bool
	evaluated    map[string]map[string]bool
	partial      map[string]map[string]bool
	budgetMissed map[string]bool
}

func newLanguageTally() *languageTally {
	return &languageTally{
		admitted: map[string]map[string]bool{}, evaluated: map[string]map[string]bool{},
		partial: map[string]map[string]bool{}, budgetMissed: map[string]bool{},
	}
}

func (t *languageTally) mark(set map[string]map[string]bool, ext, path string) (string, bool) {
	lang, ok := sourceLanguageExts[ext]
	if !ok {
		return "", false
	}
	if set[lang] == nil {
		set[lang] = map[string]bool{}
	}
	set[lang][path] = true
	return lang, true
}

// admit records a file the walk admitted, retained or not. retained=false means the source budget was
// full, so the file can never be evaluated.
func (t *languageTally) admit(ext, path string, retained bool) {
	if lang, ok := t.mark(t.admitted, ext, path); ok && !retained {
		t.budgetMissed[lang] = true
	}
}

func (t *languageTally) evaluate(ext, path string, status scanStatus) {
	lang, ok := t.mark(t.evaluated, ext, path)
	if !ok {
		return
	}
	sourceLimit := status.lineLimitReached || status.statementLimitReached
	if sourceLimit {
		t.budgetMissed[lang] = true
	}
	// A later notebook cell cannot complete an earlier cell that stopped.
	if sourceLimit || status.stoppedEarly {
		t.mark(t.partial, ext, path)
	}
}

// report builds the per-language rows in language order.
func (t *languageTally) report(a *Analyzer) []ports.SASTLanguageCoverage {
	if len(t.admitted) == 0 {
		return nil
	}
	langs := make([]string, 0, len(t.admitted))
	for lang := range t.admitted {
		langs = append(langs, lang)
	}
	sort.Strings(langs)
	out := make([]ports.SASTLanguageCoverage, 0, len(langs))
	for _, lang := range langs {
		rules := a.ruleCoverageFor(lang)
		admitted := len(t.admitted[lang])
		evaluated, partial := 0, 0
		for path := range t.evaluated[lang] {
			if t.admitted[lang][path] {
				evaluated++
				if t.partial[lang][path] {
					partial++
				}
			}
		}
		row := ports.SASTLanguageCoverage{
			Language: lang, FilesAdmitted: admitted, FilesEvaluated: evaluated, FilesPartial: partial, FilesMissing: admitted - evaluated,
			LanguageRules: rules.languageRules, GenericRules: rules.genericRules, AvailableProperties: rules.properties,
		}
		// A partial file alone cannot confirm the catalogue's properties.
		if rules.languageRules > 0 && evaluated > partial {
			row.Properties = append([]string(nil), rules.properties...)
		}
		missingReason := ports.SASTLanguageReasonFindingBudget
		if t.budgetMissed[lang] {
			missingReason = ports.SASTLanguageReasonSourceBudget
		}
		switch {
		case rules.languageRules == 0:
			row.Status, row.Reason = ports.SASTLanguageUnsupported, ports.SASTLanguageReasonNoRules
			row.FilesUnsupported = evaluated
		case evaluated == 0:
			row.Status, row.Reason = ports.SASTLanguageNotEvaluated, missingReason
		case row.FilesMissing > 0 || partial > 0:
			row.Status, row.Reason = ports.SASTLanguagePartial, missingReason
		default:
			row.Status = ports.SASTLanguageEvaluated
		}
		out = append(out, row)
	}
	return out
}
