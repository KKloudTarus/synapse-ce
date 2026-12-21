package narrative

import (
	"fmt"
	"strings"

	"github.com/KKloudTarus/synapse-ce/internal/domain/compliance"
)

// CategorySummary renders the recorded counts without applying today's mapping to old results.
func CategorySummary(rows []compliance.FrameworkCoverage) string {
	var fc compliance.FrameworkCoverage
	for _, row := range rows {
		if row.Framework == "OWASP-2021" {
			fc = row
			break
		}
	}
	if fc.Framework == "" {
		return "OWASP-2021 coverage not recorded."
	}
	c := fc.Categories
	if c == nil {
		c = &compliance.CategoryCoverage{Total: compliance.OWASPCategoryCount(), Supported: fc.Assessable, Observed: fc.Failed}
	}
	var ids []string
	memberships := 0
	for _, cs := range fc.Controls {
		if cs.Status == compliance.ControlFailed {
			ids = append(ids, cs.Control.ID)
			memberships += cs.Findings
		}
	}
	summary := fmt.Sprintf("%s categories, %d total, %d supported, %d observed", fc.Framework, c.Total, c.Supported, c.Observed)
	if len(ids) > 0 {
		summary += " (" + strings.Join(ids, ", ") + ")"
	}
	if c.MappingVersion == "" || c.SourceRevision == "" {
		return summary + ". Legacy record, mapping version not recorded."
	}
	summary += ". Mapping " + c.MappingVersion + ", source revision " + c.SourceRevision + "."
	if c.InputFindings == 0 {
		return summary + " No findings were supplied. Compliance is undetermined."
	}
	if c.Observed == 0 {
		return summary + " No supplied findings map to these categories. Compliance is undetermined."
	}
	// A finding can sit in more than one published list (CWE-259 is in A02 and A07), so the
	// category memberships can exceed the findings mapped. Both come from the stored row.
	return summary + fmt.Sprintf(" Findings mapped: %d; category memberships: %d.", fc.Findings, memberships)
}
