package report

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/engagement"
	"github.com/KKloudTarus/synapse-ce/internal/domain/finding"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

const (
	extensionBHan = "\U00020BB7" // 𠮷, CJK Unified Ideographs Extension B
	faceEmoji     = "\U0001F600" // 😀
)

// Closure reports and project quality summaries are document artifacts: they have
// no HTML or DOCX export, so their note must not point the reader to one.
func TestDocumentArtifactNoteNamesNoMissingExport(t *testing.T) {
	at := time.Date(2026, 12, 22, 8, 0, 0, 0, time.UTC)
	artifacts := map[string]ports.DocumentArtifact{
		"assessment closure report": {
			Title:          "Assessment closure report: 年度レビュー",
			Paragraphs:     []string{"Closed findings: 3."},
			SourceRevision: "closure:rev-1",
			GeneratedAt:    at,
			CycleID:        "cycle-1",
		},
		"project quality summary": {
			Title:          "Project quality summary",
			Paragraphs:     []string{"보안 품질 요약", "Coverage 81%."},
			SourceRevision: "quality:rev-1",
			GeneratedAt:    at,
			ProjectKey:     "svc-a",
		},
	}
	for name, artifact := range artifacts {
		t.Run(name, func(t *testing.T) {
			pdf, err := NewRenderer().RenderDocumentArtifact(context.Background(), artifact)
			if err != nil {
				t.Fatal(err)
			}
			text := strings.Join(strings.Fields(extractPDFText(t, pdf)), " ")
			if !strings.Contains(text, "Rendering note: this PDF cannot draw some characters in 1 item(s)") {
				t.Fatalf("note missing:\n%s", text)
			}
			if !strings.Contains(text, "This document has no other export; the text layer keeps the original characters") {
				t.Fatalf("note does not state that no other export exists:\n%s", text)
			}
			for _, wrong := range []string{"HTML", "DOCX"} {
				if strings.Contains(text, wrong) {
					t.Fatalf("a document artifact note must not name %s:\n%s", wrong, text)
				}
			}
		})
	}
}

// The security report has HTML and DOCX exports, and its note keeps naming them.
func TestSecurityReportNoteNamesItsExports(t *testing.T) {
	at := time.Date(2026, 12, 22, 8, 0, 0, 0, time.UTC)
	eng := &engagement.Engagement{Name: "Quarterly review"}
	pdf, err := NewRenderer().Render(context.Background(), eng, cjkReportFindings(), ports.ReportInsight{}, at, "v1")
	if err != nil {
		t.Fatal(err)
	}
	text := strings.Join(strings.Fields(extractPDFText(t, pdf)), " ")
	if !strings.Contains(text, "the HTML and DOCX exports show them.") {
		t.Fatalf("security report note must name its exports:\n%s", text)
	}
}

// gofpdf draws a whitespace character the font lacks as a box, exactly like any
// other missing glyph, so U+3000 must be disclosed rather than skipped as layout.
func TestIdeographicSpaceIsDisclosed(t *testing.T) {
	missing, err := undrawableRunes("Quarterly\u3000review")
	if err != nil {
		t.Fatal(err)
	}
	if string(missing) != "\u3000" {
		t.Fatalf("undrawable runes = %q, want the ideographic space", string(missing))
	}
	at := time.Date(2026, 12, 22, 8, 0, 0, 0, time.UTC)
	eng := &engagement.Engagement{Name: "Plain"}
	findings := []finding.Finding{
		{ID: "F-wide", Title: "Missing\u3000header", Severity: shared.SeverityLow, Status: finding.StatusOpen},
		{ID: "F-plain", Title: "Missing header", Severity: shared.SeverityLow, Status: finding.StatusOpen},
	}
	pdf, err := NewRenderer().Render(context.Background(), eng, findings, ports.ReportInsight{}, at, "v1")
	if err != nil {
		t.Fatal(err)
	}
	text := strings.Join(strings.Fields(extractPDFText(t, pdf)), " ")
	for _, want := range []string{"cannot draw some characters in 1 item(s): finding title (1).", "no glyphs for wide spaces", "Affected findings: F-wide."} {
		if !strings.Contains(text, want) {
			t.Fatalf("PDF text does not contain %q:\n%s", want, text)
		}
	}
	if strings.Contains(text, "F-plain.") || strings.Contains(text, "F-plain,") {
		t.Fatal("a title with only ASCII spaces must not be listed")
	}
}

// A character above the Basic Multilingual Plane used to panic gofpdf's writer
// (index out of range [65536]). It is now drawn as a white square and disclosed.
func TestCharactersAbovePlaneRenderAndAreDisclosed(t *testing.T) {
	at := time.Date(2026, 12, 22, 8, 0, 0, 0, time.UTC)
	cases := map[string]string{
		"extension B han": "Name " + extensionBHan + " leaks",
		"emoji":           "Release notes " + faceEmoji + " leak tokens",
	}
	for name, title := range cases {
		t.Run(name+" in a security report", func(t *testing.T) {
			eng := &engagement.Engagement{Name: title}
			findings := []finding.Finding{{ID: "F-plane", Title: title, Severity: shared.SeverityHigh, Status: finding.StatusOpen}}
			pdf, err := NewRenderer().Render(context.Background(), eng, findings, ports.ReportInsight{}, at, "v1")
			if err != nil {
				t.Fatal(err)
			}
			text := strings.Join(strings.Fields(extractPDFText(t, pdf)), " ")
			for _, want := range []string{
				"cannot draw some characters in 2 item(s): engagement name (1), finding title (1).",
				"2 character(s) outside the Basic Multilingual Plane, such as emoji, are replaced by a white square",
				"the HTML and DOCX exports show the full text.",
				"Affected findings: F-plane.",
				string(pdfPlaceholder),
			} {
				if !strings.Contains(text, want) {
					t.Fatalf("PDF text does not contain %q:\n%s", want, text)
				}
			}
			if strings.ContainsAny(text, extensionBHan+faceEmoji) {
				t.Fatal("an unencodable character reached the PDF")
			}
			if strings.Contains(text, "no glyphs for") {
				t.Fatalf("replaced characters must not also be reported as missing glyphs:\n%s", text)
			}
		})
		t.Run(name+" in a document artifact", func(t *testing.T) {
			artifact := ports.DocumentArtifact{Title: title, Paragraphs: []string{title}, SourceRevision: "rev-1", GeneratedAt: at}
			pdf, err := NewRenderer().RenderDocumentArtifact(context.Background(), artifact)
			if err != nil {
				t.Fatal(err)
			}
			text := strings.Join(strings.Fields(extractPDFText(t, pdf)), " ")
			for _, want := range []string{
				"cannot draw some characters in 2 item(s): paragraph (1), title (1).",
				"replaced by a white square",
				"This document has no other export; the text layer keeps the other original characters.",
			} {
				if !strings.Contains(text, want) {
					t.Fatalf("PDF text does not contain %q:\n%s", want, text)
				}
			}
		})
	}
}

func TestDrawablePDFTextLeavesEncodableTextUnchanged(t *testing.T) {
	for _, s := range []string{"", "plain", vietnamesePDFText, "年度報告書", "Quarterly\u3000review"} {
		if got := drawablePDFText(s); got != s {
			t.Fatalf("drawablePDFText(%q) = %q, want unchanged", s, got)
		}
	}
	if got := drawablePDFText("a" + extensionBHan + "b" + faceEmoji); got != "a\u25A1b\u25A1" {
		t.Fatalf("drawablePDFText replaced to %q", got)
	}
}

// Every PDF text must pass through drawablePDFText. A direct maroto text
// constructor outside glyph_coverage.go could hand gofpdf a rune it cannot
// encode, so it fails this test.
func TestPDFTextGoesThroughDrawableWrappers(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") || name == "glyph_coverage.go" {
			continue
		}
		src, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		for _, call := range []string{"text.NewCol(", "text.NewRow(", "text.New("} {
			if strings.Contains(string(src), call) {
				t.Errorf("%s calls %s directly; use drawableCol or drawableRow", name, call)
			}
		}
	}
}
