package report

import (
	"bytes"
	"context"
	"html"
	"math"
	"os/exec"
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

// mappingHistories are the six stored histories the control-mapping comparison covers:
// empty, one unclassified, one mapped, two equivalent mapped entries in both orders, and
// the mapped pair plus an unclassified entry.
func mappingHistories() []struct {
	name     string
	findings []finding.Finding
	want     []string
} {
	sqlA, sqlB, none := mappingFinding("f-a", "CWE-89"), mappingFinding("f-b", "89"), mappingFinding("f-c", "999999")
	return []struct {
		name     string
		findings []finding.Finding
		want     []string
	}{
		{"empty", nil, []string{"0 observed", "No findings were supplied. Compliance is undetermined."}},
		{"unclassified", []finding.Finding{none}, []string{"0 observed", "No supplied findings map to these categories. Compliance is undetermined."}},
		{"one mapped", []finding.Finding{sqlA}, []string{"1 observed (A03:2021)"}},
		{"two mapped", []finding.Finding{sqlA, sqlB}, []string{"1 observed (A03:2021)"}},
		{"two mapped reversed", []finding.Finding{sqlB, sqlA}, []string{"1 observed (A03:2021)"}},
		{"two mapped and unclassified", []finding.Finding{sqlA, sqlB, none}, []string{"1 observed (A03:2021)"}},
	}
}

var spaceRun = regexp.MustCompile(`\s+`)

func squash(s string) string { return strings.TrimSpace(spaceRun.ReplaceAllString(s, " ")) }

// pdfLine joins the words printed on the same page line as the last occurrence of label,
// which for a framework name is its table row (the summary paragraph names it earlier).
func pdfLine(words []pdfWord, label string) string {
	var anchor pdfWord
	ok := false
	for _, w := range words {
		if w.text == label {
			anchor, ok = w, true
		}
	}
	if !ok {
		return ""
	}
	var line []string
	for _, w := range words {
		if w.page == anchor.page && math.Abs(w.y-anchor.y) < 0.5 {
			line = append(line, w.text)
		}
	}
	return strings.Join(line, " ")
}

// TestPDFIncludesComplianceControlMapping renders each history through the default PDF and
// checks the extracted text carries the same section HTML and DOCX build: every paragraph
// (category summary, mapping version, source revision, the no-certification warning) and
// every framework row, with byte-identical repeat exports.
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
			text := squash(extractPDFText(t, first))
			sec := narrative.ComplianceSection(tc.findings)
			if !strings.Contains(text, sec.Heading) {
				t.Fatalf("PDF lacks the %q section", sec.Heading)
			}
			for _, paragraph := range sec.Paragraphs {
				if !strings.Contains(text, squash(paragraph)) {
					t.Fatalf("PDF lacks paragraph %q", paragraph)
				}
			}
			for _, want := range append([]string{ref.MappingVersion, ref.Revision, "NOT a certification"}, tc.want...) {
				if !strings.Contains(text, want) {
					t.Fatalf("PDF lacks %q", want)
				}
			}
			pdftotext, err := exec.LookPath("pdftotext")
			if err != nil {
				t.Skip("pdftotext is not installed")
			}
			words := pdfWordPositions(t, pdftotext, first)
			for _, row := range sec.Table.Rows {
				if got := pdfLine(words, row[0]); got != strings.Join(row, " ") {
					t.Fatalf("framework row reads %q, want %q", got, strings.Join(row, " "))
				}
			}
		})
	}
}

// TestComplianceMappingAgreesAcrossFormats checks the HTML and DOCX renderers print the
// same category summary the PDF prints for each history.
func TestComplianceMappingAgreesAcrossFormats(t *testing.T) {
	at := time.Date(2026, 6, 20, 12, 0, 0, 0, time.UTC)
	for _, tc := range mappingHistories() {
		t.Run(tc.name, func(t *testing.T) {
			sec := narrative.ComplianceSection(tc.findings)
			doc := ports.ReportDocument{Title: "t", GeneratedAt: at, Version: "test", Sections: []ports.ReportSection{sec}}
			htmlBytes, err := NewHTMLRenderer().Render(context.Background(), doc)
			if err != nil {
				t.Fatalf("render html: %v", err)
			}
			docxBytes, err := NewDOCXRenderer().Render(context.Background(), doc)
			if err != nil {
				t.Fatalf("render docx: %v", err)
			}
			docx := string(unzipDOCX(t, docxBytes)["word/document.xml"])
			summary := html.EscapeString(sec.Paragraphs[0])
			if !strings.Contains(html.UnescapeString(string(htmlBytes)), sec.Paragraphs[0]) {
				t.Fatalf("HTML lacks %q", sec.Paragraphs[0])
			}
			if !strings.Contains(docx, summary) && !strings.Contains(html.UnescapeString(docx), sec.Paragraphs[0]) {
				t.Fatalf("DOCX lacks %q", sec.Paragraphs[0])
			}
			for _, want := range tc.want {
				if !strings.Contains(sec.Paragraphs[0], want) {
					t.Fatalf("summary %q lacks %q", sec.Paragraphs[0], want)
				}
			}
		})
	}
}
