package narrative

import (
	"fmt"

	"github.com/KKloudTarus/synapse-ce/internal/domain/compliance"
	"github.com/KKloudTarus/synapse-ce/internal/domain/finding"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

// ComplianceSectionHeading is the heading every report format uses for the control mapping.
const ComplianceSectionHeading = "Compliance Control Mapping"

// ComplianceSection maps the current findings to published controls at report generation.
// HTML, DOCX and the default PDF all render this one section, so the framework totals,
// observed categories, mapping version, source revision and qualifications agree across
// formats.
func ComplianceSection(findings []finding.Finding) ports.ReportSection {
	rollup := compliance.Rollup(findings)
	tbl := &ports.ReportTable{Headers: []string{"Framework", "Controls Failed", "Assessable Controls", "Findings Mapped"}}
	for _, fc := range rollup {
		tbl.Rows = append(tbl.Rows, []string{
			fc.Framework,
			fmt.Sprintf("%d", fc.Failed),
			fmt.Sprintf("%d", fc.Assessable),
			fmt.Sprintf("%d", fc.Findings),
		})
	}
	return ports.ReportSection{
		Heading: ComplianceSectionHeading,
		Paragraphs: []string{
			"Mapping applied at report generation to stored findings. " + CategorySummary(rollup),
			"Each framework below is assessed by mapping findings to specific published controls. A control is either FAILED (a finding maps to it) or NOT ASSESSED (no finding maps, or Synapse does not evaluate it); Synapse never asserts that a control PASSES.",
			"\"Controls Failed\" is counted against the assessable-control denominator only. This is a partial control mapping for the listed weakness classes, NOT a certification, attestation, or statement of full-framework compliance. Interpretive frameworks (NIST 800-53, HIPAA, SOC 2, and PCI DSS beyond requirement 6.2.4) are deliberately not assessed.",
		},
		Table: tbl,
	}
}
