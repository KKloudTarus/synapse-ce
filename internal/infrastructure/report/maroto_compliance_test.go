package report

import (
	"bytes"
	"context"
	"fmt"
	"html"
	"math"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/compliance"
	"github.com/KKloudTarus/synapse-ce/internal/domain/finding"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/report/narrative"
)

func mappingFinding(id, cwe string) finding.Finding {
	return finding.Finding{ID: shared.ID(id), Title: "Finding " + id, CWE: cwe, Severity: shared.SeverityHigh, Status: finding.StatusOpen}
}

type mappingHistory struct {
	name     string
	findings []finding.Finding
	want     []string
	// owasp is the OWASP framework row: framework, controls failed, assessable controls, findings mapped.
	owasp string
}

// mappingHistories are the six stored histories the control-mapping comparison covers:
// empty, one unclassified, one mapped, two equivalent mapped entries in both orders, and
// the mapped pair plus an unclassified entry.
func mappingHistories() []mappingHistory {
	sqlA, sqlB, none := mappingFinding("f-a", "CWE-89"), mappingFinding("f-b", "89"), mappingFinding("f-c", "999999")
	return []mappingHistory{
		{"empty", nil, []string{"0 observed", "No findings were supplied. Compliance is undetermined."}, "OWASP-2021 0 10 0"},
		{"unclassified", []finding.Finding{none}, []string{"0 observed", "No supplied findings map to these categories. Compliance is undetermined."}, "OWASP-2021 0 10 0"},
		{"one mapped", []finding.Finding{sqlA}, []string{"1 observed (A03:2021)"}, "OWASP-2021 1 10 1"},
		{"two mapped", []finding.Finding{sqlA, sqlB}, []string{"1 observed (A03:2021)"}, "OWASP-2021 1 10 2"},
		{"two mapped reversed", []finding.Finding{sqlB, sqlA}, []string{"1 observed (A03:2021)"}, "OWASP-2021 1 10 2"},
		{"two mapped and unclassified", []finding.Finding{sqlA, sqlB, none}, []string{"1 observed (A03:2021)"}, "OWASP-2021 1 10 2"},
	}
}

var (
	spaceRun  = regexp.MustCompile(`\s+`)
	markupTag = regexp.MustCompile(`<[^>]*>`)
)

func squash(s string) string { return strings.TrimSpace(spaceRun.ReplaceAllString(s, " ")) }

// markupText is the visible text of HTML or WordprocessingML, one space per tag boundary.
func markupText(s string) string {
	return squash(html.UnescapeString(markupTag.ReplaceAllString(s, " ")))
}

// pdfRunLine joins the text shown on the same page baseline as the last run that reads
// label, which for a framework name is its table cell (the summary paragraph names it earlier).
func pdfRunLine(runs []pdfPlacedRun, label string) string {
	anchor := -1
	for i, r := range runs {
		if r.text == label {
			anchor = i
		}
	}
	if anchor < 0 {
		return ""
	}
	var line []string
	for _, r := range runs {
		if r.page == runs[anchor].page && math.Abs(r.y-runs[anchor].y) < 0.5 {
			line = append(line, r.text)
		}
	}
	return strings.Join(line, " ")
}

// TestPDFIncludesComplianceControlMapping renders each history through the default PDF and
// reads the page content streams: the section HTML and DOCX build must appear with every
// paragraph (category summary, mapping version, source revision, the no-certification
// warning) and every framework row, and repeat exports must be byte-identical.
func TestPDFIncludesComplianceControlMapping(t *testing.T) {
	at := time.Date(2026, 6, 20, 12, 0, 0, 0, time.UTC)
	ref := compliance.OWASPReference()
	for _, tc := range mappingHistories() {
		t.Run(tc.name, func(t *testing.T) {
			render := func() []byte {
				t.Helper()
				pdf, err := NewRenderer().Render(context.Background(), sampleEngagement(), tc.findings, ports.ReportInsight{EvidenceIntact: true}, at, "test")
				if err != nil {
					t.Fatalf("render: %v", err)
				}
				return pdf
			}
			first := render()
			if !bytes.Equal(first, render()) {
				t.Fatal("repeat PDF export changed bytes")
			}
			runs := pdfPlacedRuns(t, first)
			shown := make([]string, len(runs))
			for i, r := range runs {
				shown[i] = r.text
			}
			text := squash(strings.Join(shown, " "))
			sec := narrative.ComplianceSection(tc.findings)
			if !strings.Contains(text, sec.Heading) {
				t.Fatalf("PDF lacks the %q section", sec.Heading)
			}
			for _, paragraph := range sec.Paragraphs {
				if !strings.Contains(text, squash(paragraph)) {
					t.Fatalf("PDF lacks paragraph %q", paragraph)
				}
			}
			for _, want := range append([]string{ref.MappingVersion, ref.Revision, "NOT a certification", fmt.Sprintf("Findings: %d", len(tc.findings))}, tc.want...) {
				if !strings.Contains(text, want) {
					t.Fatalf("PDF lacks %q", want)
				}
			}
			if got := pdfRunLine(runs, "OWASP-2021"); got != tc.owasp {
				t.Fatalf("OWASP row reads %q, want %q", got, tc.owasp)
			}
			for _, row := range sec.Table.Rows {
				if got := pdfRunLine(runs, row[0]); got != strings.Join(row, " ") {
					t.Fatalf("framework row reads %q, want %q", got, strings.Join(row, " "))
				}
			}
		})
	}
}

// TestComplianceMappingAgreesAcrossFormats checks the HTML and DOCX renderers print the
// same category summary and framework rows the PDF prints for each history, with
// byte-identical repeat exports.
func TestComplianceMappingAgreesAcrossFormats(t *testing.T) {
	at := time.Date(2026, 6, 20, 12, 0, 0, 0, time.UTC)
	for _, tc := range mappingHistories() {
		t.Run(tc.name, func(t *testing.T) {
			sec := narrative.ComplianceSection(tc.findings)
			doc := ports.ReportDocument{Title: "t", GeneratedAt: at, Version: "test", Sections: []ports.ReportSection{sec}}
			for _, format := range []struct {
				name   string
				render func() ([]byte, error)
				text   func([]byte) string
			}{
				{"HTML", func() ([]byte, error) { return NewHTMLRenderer().Render(context.Background(), doc) }, func(b []byte) string { return markupText(string(b)) }},
				{"DOCX", func() ([]byte, error) { return NewDOCXRenderer().Render(context.Background(), doc) }, func(b []byte) string {
					return markupText(string(unzipDOCX(t, b)["word/document.xml"]))
				}},
			} {
				first, err := format.render()
				if err != nil {
					t.Fatalf("render %s: %v", format.name, err)
				}
				again, err := format.render()
				if err != nil {
					t.Fatalf("render %s again: %v", format.name, err)
				}
				if !bytes.Equal(first, again) {
					t.Fatalf("repeat %s export changed bytes", format.name)
				}
				text := format.text(first)
				for _, want := range append([]string{squash(sec.Paragraphs[0]), tc.owasp}, tc.want...) {
					if !strings.Contains(text, want) {
						t.Fatalf("%s lacks %q", format.name, want)
					}
				}
			}
		})
	}
}

// A first-party historical finding is reported in its own section, so the PDF
// mapping counts only the current findings, as HTML and DOCX do.
func TestPDFComplianceMappingLeavesOutHistoricalFindings(t *testing.T) {
	historical := mappingFinding("f-old", "CWE-22")
	historical.Class = finding.ClassFirstPartyHistoric
	findings := []finding.Finding{mappingFinding("f-a", "CWE-89"), historical}
	pdf, err := NewRenderer().Render(context.Background(), sampleEngagement(), findings, ports.ReportInsight{EvidenceIntact: true}, time.Date(2026, 6, 20, 12, 0, 0, 0, time.UTC), "test")
	if err != nil {
		t.Fatalf("render: %v", err)
	}
	runs := pdfPlacedRuns(t, pdf)
	shown := make([]string, len(runs))
	for i, r := range runs {
		shown[i] = r.text
	}
	text := squash(strings.Join(shown, " "))
	if !strings.Contains(text, "1 observed (A03:2021)") {
		t.Fatal("PDF mapping does not report the current finding's category alone")
	}
	if strings.Contains(text, "A01:2021") {
		t.Fatal("PDF mapping counts the historical finding")
	}
	if got := pdfRunLine(runs, "OWASP-2021"); got != "OWASP-2021 1 10 1" {
		t.Fatalf("OWASP row reads %q, want %q", got, "OWASP-2021 1 10 1")
	}
}
