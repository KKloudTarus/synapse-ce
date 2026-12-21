package report

import (
	"context"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/domain/finding"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

// TestHTMLDOCXExecutiveCountsStayOpenOnly locks the HTML/DOCX document contract:
// the Executive Summary counts open findings only, the Risk Overview table counts
// open findings only, and first-party historical advisories stay out of both.
// The PDF severity table intentionally counts a different population (all current
// records, including closed ones) and labels it there.
func TestHTMLDOCXExecutiveCountsStayOpenOnly(t *testing.T) {
	for _, format := range []string{FormatHTML, FormatDOCX} {
		t.Run(format, func(t *testing.T) {
			run := func(findings []finding.Finding) ports.ReportDocument {
				t.Helper()
				insight := ports.ReportInsight{EvidenceIntact: true}
				svc, cap := newService(insight, findings)
				svc.RegisterFormat(format, cap)
				if _, _, _, err := svc.Render(context.Background(), "", "e1", Options{Format: format}); err != nil {
					t.Fatalf("render %s: %v", format, err)
				}
				return cap.last
			}

			closedOnly := []finding.Finding{
				{ID: "sca:1", Title: "RCE in libfoo", Severity: shared.SeverityCritical, Status: finding.StatusRemediated},
				{ID: "sca:2", Title: "Denylisted domain", Severity: shared.SeverityHigh, Status: finding.StatusFalsePos},
			}
			doc := run(closedOnly)
			if sec := findSection(doc, "Executive Summary"); sec == nil ||
				!contains(sec.Paragraphs, "Open findings in this report: 0.") {
				t.Errorf("%s: closed-only executive summary must count open only: %+v", format, sec)
			}
			tbl := findTable(doc, "Risk Overview")
			if tbl == nil {
				t.Fatalf("%s: no Risk Overview table", format)
			}
			if row := severityRow(tbl, "Critical"); row[1] != "0" {
				t.Errorf("%s: closed-only Risk Overview critical count = %q, want 0", format, row[1])
			}
			if row := severityRow(tbl, "High"); row[1] != "0" {
				t.Errorf("%s: closed-only Risk Overview high count = %q, want 0", format, row[1])
			}

			mixed := append(closedOnly,
				finding.Finding{ID: "sca:3", Title: "New open high", Severity: shared.SeverityHigh, Status: finding.StatusOpen},
				finding.Finding{ID: "hist:1", Title: "Legacy advisory", Severity: shared.SeverityCritical, Status: finding.StatusOpen, Class: finding.ClassFirstPartyHistoric},
			)
			doc = run(mixed)
			if sec := findSection(doc, "Executive Summary"); sec == nil ||
				!contains(sec.Paragraphs, "Open findings in this report: 1.") {
				t.Errorf("%s: mixed executive summary must count open only: %+v", format, sec)
			}
			tbl = findTable(doc, "Risk Overview")
			if tbl == nil {
				t.Fatalf("%s: no mixed Risk Overview table", format)
			}
			if row := severityRow(tbl, "Critical"); row[1] != "0" {
				t.Errorf("%s: mixed Risk Overview critical count = %q, want 0 (closed critical and historical advisory excluded)", format, row[1])
			}
			if row := severityRow(tbl, "High"); row[1] != "1" {
				t.Errorf("%s: mixed Risk Overview high count = %q, want 1 (open only)", format, row[1])
			}
			// The historical advisory keeps its informational separation.
			if findSection(doc, "First-party historical advisories (1) – informational") == nil {
				t.Errorf("%s: historical advisory section missing", format)
			}
		})
	}
}

// severityRow returns the table row whose first cell is sev, or a two-cell row
// of empty strings when absent.
func severityRow(tbl *ports.ReportTable, sev string) []string {
	for _, row := range tbl.Rows {
		if len(row) > 0 && row[0] == sev {
			return row
		}
	}
	return []string{"", ""}
}

// contains reports whether slice contains want.
func contains(slice []string, want string) bool {
	for _, s := range slice {
		if s == want {
			return true
		}
	}
	return false
}
