package report

import (
	"bytes"
	"context"
	"strings"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/finding"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

// severityPopulationFixtures builds the finding sets for the PDF severity-table
// population test: empty, open-only, partly closed, closed-only and mixed
// (closed-only plus one open high). The mixed fixture also carries a first-party
// historical advisory, which must stay out of both counted populations and keep
// its own informational section.
func severityPopulationFixtures() map[string][]finding.Finding {
	return map[string][]finding.Finding{
		"empty": nil,
		"open-only": {
			{Title: "RCE in libfoo", Severity: shared.SeverityCritical, Status: finding.StatusConfirmed},
			{Title: "Denied license: GPL-3.0-only", Severity: shared.SeverityHigh, Status: finding.StatusOpen},
		},
		"partly closed": {
			{Title: "RCE in libfoo", Severity: shared.SeverityCritical, Status: finding.StatusConfirmed},
			{Title: "SQLi in login", Severity: shared.SeverityHigh, Status: finding.StatusRemediated},
		},
		"closed-only": {
			{Title: "RCE in libfoo", Severity: shared.SeverityCritical, Status: finding.StatusRemediated},
			{Title: "Denylisted domain", Severity: shared.SeverityHigh, Status: finding.StatusFalsePos},
		},
		"mixed": {
			{Title: "RCE in libfoo", Severity: shared.SeverityCritical, Status: finding.StatusRemediated},
			{Title: "Denylisted domain", Severity: shared.SeverityHigh, Status: finding.StatusFalsePos},
			{Title: "New open high", Severity: shared.SeverityHigh, Status: finding.StatusOpen},
			{Title: "Legacy advisory", Severity: shared.SeverityCritical, Status: finding.StatusOpen, Class: finding.ClassFirstPartyHistoric},
		},
	}
}

// TestPDFSeverityTableDeclaresPopulation renders each fixture twice and asserts,
// from extracted PDF text, that the severity table names its population and that
// the executive counts stay open-only while the table keeps closed records.
func TestPDFSeverityTableDeclaresPopulation(t *testing.T) {
	at := time.Date(2026, 6, 20, 12, 0, 0, 0, time.UTC)
	r := NewRenderer()

	for name, findings := range severityPopulationFixtures() {
		t.Run(name, func(t *testing.T) {
			pdf, err := r.Render(context.Background(), sampleEngagement(), findings, ports.ReportInsight{}, at, "v1.2.3")
			if err != nil {
				t.Fatalf("render: %v", err)
			}
			// Acceptance 3: repeated exports of an unchanged snapshot stay deterministic.
			again, err := r.Render(context.Background(), sampleEngagement(), findings, ports.ReportInsight{}, at, "v1.2.3")
			if err != nil {
				t.Fatalf("render (second): %v", err)
			}
			if !bytes.Equal(pdf, again) {
				t.Errorf("render is not byte-deterministic for the %q snapshot", name)
			}

			text := strings.Join(strings.Fields(extractPDFText(t, pdf)), " ")

			// Acceptance 1/2: the visible label includes closed findings and the
			// note reconciles it with the open-only executive summary.
			if !strings.Contains(text, "Findings by severity (including closed findings)") {
				t.Errorf("severity heading does not name the population: %s", text)
			}
			if !strings.Contains(text, "Includes closed findings (remediated or false positive) and excludes first-party historical advisories. The executive summary counts open findings only.") {
				t.Errorf("population note missing: %s", text)
			}

			// The executive summary row is open-only in every state.
			for _, want := range execCountWant(name) {
				if !strings.Contains(text, want) {
					t.Errorf("executive summary missing %q: %s", want, text)
				}
			}

			// Table rows are "severity count" pairs on one line, so closed
			// records stay visible next to the open-only executive row.
			for _, want := range tableCountWant(name) {
				if !strings.Contains(text, want) {
					t.Errorf("severity table missing %q: %s", want, text)
				}
			}

			if name == "mixed" {
				// The historical advisory must be neither counted nor silently dropped.
				if !strings.Contains(text, "First-party historical advisories (1) – informational") {
					t.Errorf("historical advisory section missing: %s", text)
				}
				if !strings.Contains(text, "Legacy advisory") {
					t.Errorf("historical advisory record missing from its own section: %s", text)
				}
			}
			if name == "closed-only" || name == "mixed" {
				// Dispositions stay readable in the detail rows (reconciliation
				// aid), not merely in the severity-table note that names them:
				// keep only the text from the findings detail header onward, so
				// the note and the executive posture line cannot satisfy this.
				const detailHeader = "SEVERITY FINDING"
				i := strings.Index(text, detailHeader)
				if i < 0 {
					t.Fatalf("findings detail header %q missing: %s", detailHeader, text)
				}
				detail := text[i:]
				if !strings.Contains(detail, "remediated") || !strings.Contains(detail, "false positive") {
					t.Errorf("closed dispositions not visible in detail rows: %s", detail)
				}
			}
		})
	}
}

// execCountWant returns the executive-summary counters for each fixture. They
// come from the issue's measured behaviour, not from recomputing the fixtures.
func execCountWant(name string) []string {
	switch name {
	case "empty":
		return []string{"Open findings: 0", "Critical: 0", "High: 0"}
	case "open-only":
		return []string{"Open findings: 2", "Critical: 1", "High: 1"}
	case "partly closed":
		return []string{"Open findings: 1", "Critical: 1", "High: 0"}
	case "closed-only":
		return []string{"Open findings: 0", "Critical: 0", "High: 0"}
	case "mixed":
		return []string{"Open findings: 1", "Critical: 0", "High: 1"}
	}
	return nil
}

// tableCountWant returns the severity-table rows each fixture must show.
func tableCountWant(name string) []string {
	switch name {
	case "empty":
		return []string{"No current findings are included in this report."}
	case "open-only":
		return []string{"critical 1", "high 1"}
	case "partly closed":
		return []string{"critical 1", "high 1"}
	case "closed-only":
		return []string{"critical 1", "high 1"}
	case "mixed":
		return []string{"critical 1", "high 2"}
	}
	return nil
}
