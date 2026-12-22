package report

import (
	"bytes"
	"context"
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

func TestGlyphGapsNote(t *testing.T) {
	cases := []struct {
		name   string
		items  []pdfTextItem
		want   []string
		absent []string
	}{
		{
			name:  "fully drawable text adds no note",
			items: []pdfTextItem{{label: "finding title", ref: "F-1", text: vietnamesePDFText}, {label: "client", text: "Отчёт"}},
		},
		{
			name: "chinese finding titles are counted and named",
			items: []pdfTextItem{
				{label: "finding title", ref: "F-1", text: "年度報告書 exposed"},
				{label: "finding title", ref: "F-2", text: "Plain title"},
				{label: "engagement name", text: "セキュリティ"},
			},
			want: []string{
				"cannot draw some characters in 2 item(s): engagement name (1), finding title (1).",
				"no glyphs for Chinese characters, Japanese kana,",
				"Affected findings: F-1.",
			},
			absent: []string{"F-2"},
		},
		{
			name: "long finding lists are bounded",
			items: func() []pdfTextItem {
				var items []pdfTextItem
				for _, id := range []string{"F-01", "F-02", "F-03", "F-04", "F-05", "F-06", "F-07", "F-08", "F-09", "F-10", "F-11", "F-12"} {
					items = append(items, pdfTextItem{label: "finding title", ref: id, text: "보안 " + id})
				}
				return items
			}(),
			want:   []string{"12 item(s): finding title (12)", "Korean Hangul", "F-10 and 2 more."},
			absent: []string{"F-11"},
		},
		{
			name:   "characters written as codes are not called boxes",
			items:  []pdfTextItem{{label: "client", text: "😀"}},
			want:   []string{`so they appear as codes such as \U0001f600.`, "HTML and DOCX exports keep the original text."},
			absent: []string{"boxes", "text layer"},
		},
		{
			name:  "boxes and codes are both named",
			items: []pdfTextItem{{label: "client", text: "𠮷野"}},
			want:  []string{`so they appear as empty boxes or codes such as \U0001f600.`, "text layer keeps the characters behind the boxes."},
		},
		{
			name:   "no other format shows a control character",
			items:  []pdfTextItem{{label: "client", text: "a\x1bb"}},
			want:   []string{"no glyphs for control characters, so they appear as empty boxes."},
			absent: []string{"HTML", "DOCX"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			gaps, err := findGlyphGaps(tc.items)
			if err != nil {
				t.Fatal(err)
			}
			note := gaps.note(true)
			if len(tc.want) == 0 {
				if note != "" {
					t.Fatalf("note = %q, want none", note)
				}
				return
			}
			for _, want := range tc.want {
				if !strings.Contains(note, want) {
					t.Fatalf("note = %q, want it to contain %q", note, want)
				}
			}
			for _, absent := range tc.absent {
				if strings.Contains(note, absent) {
					t.Fatalf("note = %q, must not contain %q", note, absent)
				}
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
		"Rendering note: this PDF cannot draw some characters in 2 item(s): finding title (2).",
		"Affected findings: F-cjk-1, F-cjk-2.",
		"HTML and DOCX exports keep the original text.",
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("PDF text does not contain %q:\n%s", want, text)
		}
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
	if !strings.Contains(text, "cannot draw some characters in 2 item(s): paragraph (1), title (1).") {
		t.Fatalf("document artifact PDF does not state the undrawable text:\n%s", text)
	}
	if strings.Contains(text, "HTML") || strings.Contains(text, "DOCX") {
		t.Fatalf("a document artifact has no HTML or DOCX export to point to:\n%s", text)
	}
}
