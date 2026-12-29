package report

import (
	"bytes"
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/engagement"
	"github.com/KKloudTarus/synapse-ce/internal/domain/finding"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

func TestUndrawableRunesFollowTheEmbeddedFonts(t *testing.T) {
	cases := []struct {
		name string
		text string
		want string
	}{
		{name: "latin", text: "SQL injection in /api/search?q= (CVE-2026-0001)", want: ""},
		{name: "vietnamese", text: vietnamesePDFText, want: ""},
		{name: "german", text: "Prüfung der Zugriffsrechte für Größe und Maß", want: ""},
		{name: "cyrillic", text: "Отчёт о проверке безопасности", want: ""},
		{name: "chinese", text: "年度報告書", want: "年度報告書"},
		{name: "japanese kana", text: "セキュリティ報告", want: "セキュリティ報告"},
		{name: "korean", text: "보안 보고서", want: "보안고서"},
		{name: "mixed keeps first appearance and drops repeats", text: "Lỗi 年度 report 年", want: "年度"},
		{name: "white space drawn as a space", text: "a \t\r\n\u0085\u1680\u2028\u2029\u205f\u3000\u00a0b", want: ""},
		{name: "control characters are drawn as boxes", text: "a\x00\x1b[31m\u009b", want: "\x00\x1b\u009b"},
		{name: "above the two-byte range", text: "𠮷野家 😀", want: "𠮷野家😀"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := undrawableRunes(tc.text)
			if err != nil {
				t.Fatal(err)
			}
			if string(got) != tc.want {
				t.Fatalf("undrawable runes = %q, want %q", string(got), tc.want)
			}
		})
	}
}

func TestRenderingNote(t *testing.T) {
	var many []finding.Finding
	for i := range 12 {
		many = append(many, finding.Finding{ID: shared.ID(fmt.Sprintf("F-%02d", i+1)), Title: "보안"})
	}
	cases := []struct {
		name     string
		drawn    string
		findings []finding.Finding
		want     string
	}{
		{name: "fully drawable text adds no note", drawn: vietnamesePDFText + "Отчёт"},
		{
			name:     "titles without IDs still warn without listing blank IDs",
			drawn:    "שלום",
			findings: []finding.Finding{{Title: "שלום"}, {ID: " ", Title: "שלום"}},
			want:     "Rendering note: Hebrew text appears left to right instead of right to left. The HTML and DOCX exports keep the original text.",
		},
		{
			name:     "mixed scripts distinguish missing glyphs from reading order",
			drawn:    "年度 Report שלום Plain",
			findings: []finding.Finding{{ID: "F-1", Title: "年度"}, {ID: "F-2", Title: "Report שלום"}, {ID: "F-3", Title: "Plain"}},
			want: "Rendering note: this PDF cannot draw some characters. The embedded font has no glyphs for Chinese characters, so they appear as empty boxes." +
				" The text layer keeps the characters behind the boxes. Hebrew text appears left to right instead of right to left." +
				" The HTML and DOCX exports keep the original text. Affected finding titles: F-1, F-2.",
		},
		{
			name:     "scripts and affected findings are named",
			drawn:    "年度報告書 exposed Plain title セキュリティ",
			findings: []finding.Finding{{ID: "F-1", Title: "年度報告書 exposed"}, {ID: "F-2", Title: "Plain title"}},
			want: "Rendering note: this PDF cannot draw some characters. The embedded font has no glyphs for Chinese characters, Japanese kana, so they appear as empty boxes." +
				" The text layer keeps the characters behind the boxes. The HTML and DOCX exports keep the original text. Affected finding titles: F-1.",
		},
		{
			name:     "long finding lists are bounded",
			drawn:    "보안",
			findings: many,
			want: "Rendering note: this PDF cannot draw some characters. The embedded font has no glyphs for Korean Hangul, so they appear as empty boxes." +
				" The text layer keeps the characters behind the boxes. The HTML and DOCX exports keep the original text." +
				" Affected finding titles: F-01, F-02, F-03, F-04, F-05, F-06, F-07, F-08, F-09, F-10 and 2 more.",
		},
		{
			name:  "characters written as codes are not called boxes",
			drawn: "😀",
			want: `Rendering note: this PDF cannot draw some characters. The embedded font has no glyphs for other characters, so they appear as codes such as \U0001f600.` +
				" The HTML and DOCX exports keep the original text.",
		},
		{
			name:  "boxes and codes are both named",
			drawn: "𠮷野",
			want: `Rendering note: this PDF cannot draw some characters. The embedded font has no glyphs for Chinese characters, so they appear as empty boxes or codes such as \U0001f600.` +
				" The text layer keeps the characters behind the boxes. The HTML and DOCX exports keep the original text.",
		},
		{
			name:  "no other format shows a control character",
			drawn: "a\x1bb",
			want: "Rendering note: this PDF cannot draw some characters. The embedded font has no glyphs for control characters, so they appear as empty boxes." +
				" The text layer keeps the characters behind the boxes.",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			note, err := renderingNote(tc.drawn, tc.findings, true)
			if err != nil {
				t.Fatal(err)
			}
			if note != tc.want {
				t.Fatalf("note = %q\nwant   %q", note, tc.want)
			}
			if missing, err := undrawableRunes(note); err != nil || len(missing) != 0 {
				t.Fatalf("the note itself must be drawable, missing %q, err %v", string(missing), err)
			}
		})
	}
}

func cjkReportFindings() []finding.Finding {
	return []finding.Finding{
		{ID: "F-cjk-1", Title: "年度報告書 leaks account data", Severity: shared.SeverityHigh, Status: finding.StatusOpen, RiskScore: 7.5},
		{ID: "F-cjk-2", Title: "보안 설정 누락", Severity: shared.SeverityMedium, Status: finding.StatusOpen, RiskScore: 5},
		{ID: "F-vi", Title: vietnamesePDFText, Severity: shared.SeverityLow, Status: finding.StatusOpen, RiskScore: 2},
	}
}

func TestReportStatesTextItCannotDraw(t *testing.T) {
	at := time.Date(2026, 12, 22, 8, 0, 0, 0, time.UTC)
	eng := &engagement.Engagement{Name: "Quarterly review", Client: "Отчёт клиента"}
	renderer := NewRenderer()

	first, err := renderer.Render(context.Background(), eng, cjkReportFindings(), ports.ReportInsight{}, at, "v1")
	if err != nil {
		t.Fatal(err)
	}
	second, err := renderer.Render(context.Background(), eng, cjkReportFindings(), ports.ReportInsight{}, at, "v1")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(first, second) {
		t.Fatal("repeated exports with a rendering note differ")
	}

	text := drawnText(t, first)
	for _, want := range []string{
		"Rendering note: this PDF cannot draw some characters.",
		"Affected finding titles: F-cjk-1, F-cjk-2.",
		"HTML and DOCX exports keep the original text.",
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("PDF text does not contain %q:\n%s", want, text)
		}
	}
	if note := strings.Index(text, "Rendering note:"); note < strings.Index(text, "Generated ") || note > strings.Index(text, "Engagement summary") {
		t.Fatalf("the note is not between the title block and the first section:\n%s", text)
	}
	if strings.Contains(text, "F-vi.") || strings.Contains(text, "F-vi,") {
		t.Fatal("a Vietnamese title the font draws must not be listed as affected")
	}
}

func TestFullyDrawableReportHasNoRenderingNote(t *testing.T) {
	at := time.Date(2026, 12, 22, 8, 0, 0, 0, time.UTC)
	eng := &engagement.Engagement{Name: vietnamesePDFText, Client: "Отчёт клиента"}
	findings := []finding.Finding{
		{ID: "F-1", Title: "Prüfung der Zugriffsrechte", Severity: shared.SeverityHigh, Status: finding.StatusOpen},
		{ID: "F-2", Title: vietnamesePDFText, Severity: shared.SeverityLow, Status: finding.StatusOpen},
	}
	first, err := NewRenderer().Render(context.Background(), eng, findings, ports.ReportInsight{}, at, "v1")
	if err != nil {
		t.Fatal(err)
	}
	second, err := NewRenderer().Render(context.Background(), eng, findings, ports.ReportInsight{}, at, "v1")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(first, second) {
		t.Fatal("repeated exports differ")
	}
	if strings.Contains(drawnText(t, first), "Rendering note") {
		t.Fatal("a report whose text the font draws must not carry a rendering note")
	}
}

func TestDocumentArtifactStatesTextItCannotDraw(t *testing.T) {
	artifact := ports.DocumentArtifact{
		Title:          "年度報告書",
		Paragraphs:     []string{"Summary in English.", "セキュリティ"},
		SourceRevision: "rev-1",
		GeneratedAt:    time.Date(2026, 12, 22, 8, 0, 0, 0, time.UTC),
	}
	first, err := NewRenderer().RenderDocumentArtifact(context.Background(), artifact)
	if err != nil {
		t.Fatal(err)
	}
	second, err := NewRenderer().RenderDocumentArtifact(context.Background(), artifact)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(first, second) {
		t.Fatal("repeated document artifact exports differ")
	}
	text := drawnText(t, first)
	if !strings.Contains(text, "no glyphs for Chinese characters, Japanese kana, so they appear as empty boxes.") {
		t.Fatalf("document artifact PDF does not state the undrawable text:\n%s", text)
	}
	if strings.Contains(text, "HTML") || strings.Contains(text, "DOCX") {
		t.Fatalf("a document artifact has no HTML or DOCX export to point to:\n%s", text)
	}
}

// #2705: the font has Hebrew glyphs, but gofpdf places them left to right.
func TestReportWarnsAboutHebrewReadingOrder(t *testing.T) {
	at := time.Date(2026, 12, 22, 8, 0, 0, 0, time.UTC)
	eng := &engagement.Engagement{Name: "Script review", Client: "Ledger Lab"}
	const title = "בדיקת הדוח השנתי"
	findings := []finding.Finding{{ID: "F-1", Title: title, Severity: shared.SeverityHigh, Status: finding.StatusOpen}}
	render := func() []byte {
		pdf, err := NewRenderer().Render(context.Background(), eng, findings, ports.ReportInsight{}, at, "v1")
		if err != nil {
			t.Fatal(err)
		}
		return pdf
	}
	first := render()
	if !bytes.Equal(first, render()) {
		t.Fatal("repeated exports with Hebrew text differ")
	}

	var words []string
	for _, run := range pdfPlacedRuns(t, first) {
		if run.page == 1 {
			words = append(words, strings.Fields(run.text)...)
		}
	}
	page := strings.Join(words, " ")
	const warning = "Rendering note: Hebrew text appears left to right instead of right to left."
	if pos := strings.Index(page, warning); pos < 0 || pos > strings.Index(page, "Engagement summary") {
		t.Fatalf("missing Hebrew warning before the summary on page one: %s", page)
	}
	if !strings.Contains(page, "Affected finding titles: F-1.") || strings.Contains(page, "no glyphs") {
		t.Fatalf("incorrect rendering note: %s", page)
	}
	if strings.Count(page, title) < 2 {
		t.Fatalf("expected the title in both the summary and the table: %s", page)
	}
}
