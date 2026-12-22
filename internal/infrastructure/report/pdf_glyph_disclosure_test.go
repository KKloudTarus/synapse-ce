package report

import (
	"bytes"
	"context"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode"

	"golang.org/x/image/font/sfnt"

	"github.com/KKloudTarus/synapse-ce/internal/domain/engagement"
	"github.com/KKloudTarus/synapse-ce/internal/domain/finding"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

const (
	glyphChinese        = "年度報告書"
	glyphJapanese       = "日本語テスト"
	glyphKana           = "脆弱性レポート"
	glyphKorean         = "보안 점검"
	glyphNotice         = "Glyph notice: %d distinct characters could not be drawn with the embedded PDF font and may appear as empty boxes; original text is preserved and remains available in HTML or JSON export."
	glyphSingularNotice = "Glyph notice: 1 distinct character could not be drawn with the embedded PDF font and may appear as empty boxes; original text is preserved and remains available in HTML or JSON export."
)

type glyphFace struct {
	name string
	data []byte
}

func glyphFaces() []glyphFace {
	return []glyphFace{
		{name: "regular", data: reportRegularFont},
		{name: "bold", data: reportBoldFont},
	}
}

func glyphRunes(text string) []rune {
	var runes []rune
	for _, r := range text {
		if unicode.IsGraphic(r) && !unicode.IsSpace(r) {
			runes = append(runes, r)
		}
	}
	return runes
}

func TestPDFGlyphCoverageBothEmbeddedFaces(t *testing.T) {
	// Verify the production font parser loads both regular and bold faces.
	prodRegular, prodBold, err := reportFontFaces()
	if err != nil {
		t.Fatalf("reportFontFaces: %v", err)
	}
	if prodRegular == nil || prodBold == nil || prodRegular == prodBold {
		t.Fatalf("reportFontFaces must return distinct non-nil regular and bold fonts")
	}
	// Both faces are parsed and independently checked: text style decides
	// which face draws it, so unsupported coverage must hold in both.
	for _, face := range []struct {
		name string
		font *sfnt.Font
	}{
		{name: "regular", font: prodRegular},
		{name: "bold", font: prodBold},
	} {
		t.Run(face.name, func(t *testing.T) {
			font := face.font
			var buf sfnt.Buffer
			for _, text := range []string{glyphChinese, glyphJapanese, glyphKana, glyphKorean, "보안보고서"} {
				for _, r := range glyphRunes(text) {
					glyph, err := font.GlyphIndex(&buf, r)
					if err != nil {
						t.Fatalf("look up %q in %s font: %v", r, face.name, err)
					}
					if glyph != 0 {
						t.Errorf("%s font unexpectedly has a glyph for CJK %q (%U)", face.name, r, r)
					}
				}
			}
			for _, text := range []string{
				vietnamesePDFText,
				"Übung Größe Straße",
				"Отчёт по безопасности",
				"Security Assessment Report",
				"Latin ASCII 0123456789",
			} {
				for _, r := range glyphRunes(text) {
					glyph, err := font.GlyphIndex(&buf, r)
					if err != nil {
						t.Fatalf("look up %q in %s font: %v", r, face.name, err)
					}
					if glyph == 0 {
						t.Errorf("%s font has no glyph for supported rune %q (%U)", face.name, r, r)
					}
				}
			}
			for _, r := range glyphRunes(fmt.Sprintf(glyphNotice, 18)) {
				glyph, err := font.GlyphIndex(&buf, r)
				if err != nil {
					t.Fatalf("look up notice rune %q in %s font: %v", r, face.name, err)
				}
				if glyph == 0 {
					t.Errorf("%s font cannot draw notice rune %q (%U)", face.name, r, r)
				}
			}
		})
	}
}

func TestPDFRenderCJKFindingTitlesDiscloseUnsupportedGlyphs(t *testing.T) {
	at := time.Date(2026, 12, 22, 9, 0, 0, 0, time.UTC)
	titles := []string{
		glyphChinese,
		glyphKana,
		glyphKorean,
		"Báo cáo 安全 Отчёт",
	}
	findings := make([]finding.Finding, 0, len(titles))
	for i, title := range titles {
		findings = append(findings, finding.Finding{
			ID:        shared.ID(fmt.Sprintf("FND-%03d", i+1)),
			Title:     title,
			Severity:  shared.SeverityHigh,
			Status:    finding.StatusOpen,
			RiskScore: float64(90-i) / 10,
		})
	}
	render := func() []byte {
		t.Helper()
		pdf, err := NewRenderer().Render(context.Background(), sampleEngagement(), findings, ports.ReportInsight{}, at, "v1")
		if err != nil {
			t.Fatalf("render: %v", err)
		}
		return pdf
	}
	pdf := render()
	if again := render(); !bytes.Equal(pdf, again) {
		t.Fatal("repeat export with fixed timestamp is not byte-identical")
	}
	runs := pdfPlacedRuns(t, pdf)
	all := glyphNormalizedRunText(runs)
	for _, title := range titles {
		if !strings.Contains(all, title) {
			t.Errorf("rendered PDF lost original title %q", title)
		}
	}
	// Distinct unsupported runes: 年度報告書 (5) + 脆弱性レポート (7) + 보안점검 (4) + 安全 (2).
	notice := glyphExtractNotice(t, runs)
	if want := fmt.Sprintf(glyphNotice, 18); notice != want {
		t.Errorf("disclosure notice = %q, want %q", notice, want)
	}
	glyphAssertNoticeDrawable(t, notice)
	extracted := strings.Join(strings.Fields(extractPDFText(t, pdf)), " ")
	for _, title := range titles {
		if !strings.Contains(extracted, title) {
			t.Errorf("pdftotext extraction lost original title %q", title)
		}
	}
	if !strings.Contains(extracted, notice) {
		t.Errorf("pdftotext extraction missing disclosure notice %q", notice)
	}
}

func TestPDFRenderCJKNonTitleFieldDisclosesUnsupportedGlyphs(t *testing.T) {
	at := time.Date(2026, 12, 22, 9, 0, 0, 0, time.UTC)
	baseFindings := []finding.Finding{{
		ID:       shared.ID("FND-001"),
		Title:    "Ordinary ASCII finding",
		Severity: shared.SeverityMedium,
		Status:   finding.StatusOpen,
	}}
	cases := []struct {
		name     string
		eng      *engagement.Engagement
		wantText string
		want     int
	}{
		{
			name: "engagement client",
			eng: &engagement.Engagement{
				Name:   "acme-q3",
				Client: glyphChinese,
				Scope:  engagement.Scope{InScope: []engagement.Target{{Kind: engagement.TargetRepo, Value: "/srv/app"}}},
			},
			wantText: glyphChinese,
			want:     5,
		},
		{
			name: "scope target",
			eng: &engagement.Engagement{
				Name:   "acme-q3",
				Client: "Acme",
				Scope:  engagement.Scope{InScope: []engagement.Target{{Kind: engagement.TargetRepo, Value: "/srv/" + glyphJapanese}}},
			},
			wantText: "/srv/" + glyphJapanese,
			want:     6,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			render := func() []byte {
				t.Helper()
				pdf, err := NewRenderer().Render(context.Background(), tc.eng, baseFindings, ports.ReportInsight{}, at, "v1")
				if err != nil {
					t.Fatalf("render: %v", err)
				}
				return pdf
			}
			pdf := render()
			if again := render(); !bytes.Equal(pdf, again) {
				t.Fatal("repeat export with fixed timestamp is not byte-identical")
			}
			runs := pdfPlacedRuns(t, pdf)
			all := glyphNormalizedRunText(runs)
			if !strings.Contains(all, tc.wantText) {
				t.Errorf("rendered PDF lost original text %q", tc.wantText)
			}
			notice := glyphExtractNotice(t, runs)
			if want := fmt.Sprintf(glyphNotice, tc.want); notice != want {
				t.Errorf("disclosure notice = %q, want %q", notice, want)
			}
			glyphAssertNoticeDrawable(t, notice)
		})
	}
}

func TestPDFRenderDocumentArtifactCJKGlyphDisclosure(t *testing.T) {
	at := time.Date(2026, 12, 22, 9, 0, 0, 0, time.UTC)
	artifact := ports.DocumentArtifact{
		Title:          glyphChinese,
		Paragraphs:     []string{glyphJapanese, glyphKorean, "Báo cáo bảo mật"},
		SourceRevision: "test-revision",
		GeneratedAt:    at,
	}
	render := func() []byte {
		t.Helper()
		pdf, err := NewRenderer().RenderDocumentArtifact(context.Background(), artifact)
		if err != nil {
			t.Fatalf("render document artifact: %v", err)
		}
		return pdf
	}
	pdf := render()
	if again := render(); !bytes.Equal(pdf, again) {
		t.Fatal("repeat document artifact export with fixed timestamp is not byte-identical")
	}
	runs := pdfPlacedRuns(t, pdf)
	all := glyphNormalizedRunText(runs)
	for _, text := range []string{artifact.Title, artifact.Paragraphs[0], artifact.Paragraphs[1]} {
		if !strings.Contains(all, text) {
			t.Errorf("rendered document artifact lost original text %q", text)
		}
	}
	// Distinct unsupported runes: 年度報告書 (5) + 日本語テスト (6) + 보안점검 (4).
	notice := glyphExtractNotice(t, runs)
	if want := fmt.Sprintf(glyphNotice, 15); notice != want {
		t.Errorf("disclosure notice = %q, want %q", notice, want)
	}
	glyphAssertNoticeDrawable(t, notice)
	extracted := strings.Join(strings.Fields(extractPDFText(t, pdf)), " ")
	for _, wantText := range []string{artifact.Title, artifact.Paragraphs[0], artifact.Paragraphs[1], notice} {
		if !strings.Contains(extracted, wantText) {
			t.Errorf("pdftotext extraction missing %q", wantText)
		}
	}
}

func TestPDFRenderSingleUnsupportedGlyphUsesSingularNotice(t *testing.T) {
	at := time.Date(2026, 12, 22, 9, 0, 0, 0, time.UTC)
	findings := []finding.Finding{{
		ID:       shared.ID("FND-001"),
		Title:    "Release 年 check 年",
		Severity: shared.SeverityHigh,
		Status:   finding.StatusOpen,
	}}
	pdf, err := NewRenderer().Render(context.Background(), sampleEngagement(), findings, ports.ReportInsight{}, at, "v1")
	if err != nil {
		t.Fatalf("render: %v", err)
	}
	runs := pdfPlacedRuns(t, pdf)
	notice := glyphExtractNotice(t, runs)
	if notice != glyphSingularNotice {
		t.Errorf("singular disclosure notice = %q, want %q", notice, glyphSingularNotice)
	}
	glyphAssertNoticeDrawable(t, notice)
}

func TestPDFRenderConcurrentGlyphChecksDeterministic(t *testing.T) {
	at := time.Date(2026, 12, 22, 9, 0, 0, 0, time.UTC)
	cjkFindings := []finding.Finding{{
		ID:       shared.ID("FND-001"),
		Title:    glyphChinese,
		Severity: shared.SeverityHigh,
		Status:   finding.StatusOpen,
	}}
	asciiFindings := []finding.Finding{{
		ID:       shared.ID("FND-001"),
		Title:    "Security Assessment Report",
		Severity: shared.SeverityHigh,
		Status:   finding.StatusOpen,
	}}
	artifact := ports.DocumentArtifact{
		Title:          glyphChinese,
		Paragraphs:     []string{glyphJapanese},
		SourceRevision: "test-revision",
		GeneratedAt:    at,
	}
	wantCJK, err := NewRenderer().Render(context.Background(), sampleEngagement(), cjkFindings, ports.ReportInsight{}, at, "v1")
	if err != nil {
		t.Fatalf("baseline CJK render: %v", err)
	}
	wantASCII, err := NewRenderer().Render(context.Background(), sampleEngagement(), asciiFindings, ports.ReportInsight{}, at, "v1")
	if err != nil {
		t.Fatalf("baseline ASCII render: %v", err)
	}
	wantDoc, err := NewRenderer().RenderDocumentArtifact(context.Background(), artifact)
	if err != nil {
		t.Fatalf("baseline artifact render: %v", err)
	}
	var wg sync.WaitGroup
	errs := make(chan error, 12)
	for i := 0; i < 4; i++ {
		wg.Add(3)
		go func() {
			defer wg.Done()
			got, err := NewRenderer().Render(context.Background(), sampleEngagement(), cjkFindings, ports.ReportInsight{}, at, "v1")
			if err != nil {
				errs <- err
				return
			}
			if !bytes.Equal(got, wantCJK) {
				errs <- fmt.Errorf("concurrent CJK render diverged")
			}
		}()
		go func() {
			defer wg.Done()
			got, err := NewRenderer().Render(context.Background(), sampleEngagement(), asciiFindings, ports.ReportInsight{}, at, "v1")
			if err != nil {
				errs <- err
				return
			}
			if !bytes.Equal(got, wantASCII) {
				errs <- fmt.Errorf("concurrent ASCII render diverged")
			}
		}()
		go func() {
			defer wg.Done()
			got, err := NewRenderer().RenderDocumentArtifact(context.Background(), artifact)
			if err != nil {
				errs <- err
				return
			}
			if !bytes.Equal(got, wantDoc) {
				errs <- fmt.Errorf("concurrent artifact render diverged")
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}
}

func TestPDFRenderSupportedScriptsControlNoGlyphDisclosure(t *testing.T) {
	at := time.Date(2026, 12, 22, 9, 0, 0, 0, time.UTC)
	supported := []string{
		vietnamesePDFText,
		"Übung Größe Straße",
		"Отчёт по безопасности",
		"Security Assessment Report",
	}
	eng := &engagement.Engagement{
		Name:   "acme-q3",
		Client: supported[0],
		Scope:  engagement.Scope{InScope: []engagement.Target{{Kind: engagement.TargetRepo, Value: supported[2]}}},
	}
	findings := make([]finding.Finding, 0, len(supported))
	for i, text := range supported {
		findings = append(findings, finding.Finding{
			ID:       shared.ID(fmt.Sprintf("FND-%03d", i+1)),
			Title:    text,
			Severity: shared.SeverityHigh,
			Status:   finding.StatusOpen,
		})
	}
	cases := []struct {
		name   string
		render func() ([]byte, error)
	}{
		{
			name: "Render",
			render: func() ([]byte, error) {
				return NewRenderer().Render(context.Background(), eng, findings, ports.ReportInsight{}, at, "v1")
			},
		},
		{
			name: "RenderDocumentArtifact",
			render: func() ([]byte, error) {
				return NewRenderer().RenderDocumentArtifact(context.Background(), ports.DocumentArtifact{
					Title:          supported[3],
					Paragraphs:     supported,
					SourceRevision: "test-revision",
					GeneratedAt:    at,
				})
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			pdf, err := tc.render()
			if err != nil {
				t.Fatalf("render: %v", err)
			}
			again, err := tc.render()
			if err != nil {
				t.Fatalf("repeat render: %v", err)
			}
			if !bytes.Equal(pdf, again) {
				t.Fatal("repeat export with fixed timestamp is not byte-identical")
			}
			runs := pdfPlacedRuns(t, pdf)
			all := glyphNormalizedRunText(runs)
			if strings.Contains(all, "Glyph notice:") {
				t.Fatalf("supported-script report unexpectedly emitted a glyph disclosure: %q", all)
			}
			for _, text := range supported {
				if !strings.Contains(all, text) {
					t.Errorf("supported-script report lost original text %q", text)
				}
			}
		})
	}
}

func glyphNormalizedRunText(runs []pdfPlacedRun) string {
	parts := make([]string, 0, len(runs))
	for _, run := range runs {
		parts = append(parts, run.text)
	}
	return strings.Join(strings.Fields(strings.Join(parts, " ")), " ")
}

func glyphExtractNotice(t *testing.T, runs []pdfPlacedRun) string {
	t.Helper()
	start := -1
	for i, run := range runs {
		if strings.HasPrefix(run.text, "Glyph notice:") {
			start = i
			break
		}
	}
	if start < 0 {
		t.Fatalf("no glyph disclosure notice in rendered PDF runs (%d runs)", len(runs))
	}
	var parts []string
	for _, run := range runs[start:] {
		parts = append(parts, run.text)
		joined := strings.Join(strings.Fields(strings.Join(parts, " ")), " ")
		if strings.HasSuffix(joined, ".") {
			return joined
		}
	}
	t.Fatalf("glyph disclosure notice never ended: %q", strings.Join(parts, " "))
	return ""
}

func glyphAssertNoticeDrawable(t *testing.T, notice string) {
	t.Helper()
	if notice == "" {
		t.Fatal("empty glyph disclosure notice")
	}
	for _, face := range glyphFaces() {
		font, err := sfnt.Parse(face.data)
		if err != nil {
			t.Fatalf("parse %s font: %v", face.name, err)
		}
		var buf sfnt.Buffer
		for _, r := range glyphRunes(notice) {
			glyph, err := font.GlyphIndex(&buf, r)
			if err != nil {
				t.Fatalf("look up notice rune %q in %s font: %v", r, face.name, err)
			}
			if glyph == 0 {
				t.Errorf("%s font cannot draw notice rune %q (%U)", face.name, r, r)
			}
		}
	}
}
