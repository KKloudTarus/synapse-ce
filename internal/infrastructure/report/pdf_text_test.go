package report

import (
	"bytes"
	"context"
	"strings"
	"testing"
	"time"
	"unicode"

	"github.com/johnfercher/maroto/v2"
	"golang.org/x/image/font/sfnt"

	"github.com/KKloudTarus/synapse-ce/internal/domain/engagement"
	"github.com/KKloudTarus/synapse-ce/internal/domain/finding"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

var pdfTextAt = time.Date(2026, 12, 22, 8, 0, 0, 0, time.UTC)

// drawnText joins the text the page content streams show, so it needs no external tool.
func drawnText(t *testing.T, pdf []byte) string {
	t.Helper()
	var words []string
	for _, run := range pdfPlacedRuns(t, pdf) {
		words = append(words, strings.Fields(run.text)...)
	}
	return strings.Join(words, " ")
}

// storedText maps each kind of stored text the PDF draws to its value. Absent keys read "plain".
type storedText map[string]string

func renderStoredText(t *testing.T, text storedText) []byte {
	t.Helper()
	get := func(label string) string {
		if value, ok := text[label]; ok {
			return value
		}
		return "plain"
	}
	eng := &engagement.Engagement{Name: get("engagement name"), Client: get("client"), Status: engagement.Status(get("engagement status")), Scope: engagement.Scope{
		InScope:    []engagement.Target{{Kind: engagement.TargetKind(get("scope kind")), Value: get("scope target")}},
		OutOfScope: []engagement.Target{{Kind: engagement.TargetDomain, Value: get("excluded target")}},
	}}
	findings := []finding.Finding{
		{ID: shared.ID(get("finding ID")), Title: get("finding title"), Severity: shared.Severity(get("severity")), Status: finding.Status(get("finding status"))},
	}
	insight := ports.ReportInsight{
		HasScan:          true,
		CompletenessNote: get("completeness note"),
		CoverageWarnings: []string{get("coverage warning")},
		PinnedInputs:     []string{get("pinned input")},
		GrypeDBVersion:   get("grype version"),
		VulnDBSnapshot:   get("vulnerability snapshot"),
		ExecutionMode:    get("execution mode"),
		EvidenceIntact:   true,
		EvidenceCount:    1,
		EvidenceHead:     get("evidence head"),
		EvidenceAttested: true,
		EvidenceKeyID:    get("evidence key"),
		RiskRationales:   []ports.RiskRationale{{Subject: get("AI subject"), Drivers: []string{get("AI driver")}}},
		CorrelationNotes: []ports.CorrelationNote{{Subject: get("AI cross-check"), Reporters: []string{"plain"}, Missing: []string{"plain"}}},
		DASTPhases:       []ports.ReportDASTPhase{{EvidenceID: get("DAST phase"), Phase: get("DAST name"), State: ports.ReportDASTPhaseComplete}},
	}
	pdf, err := NewRenderer().Render(context.Background(), eng, findings, insight, pdfTextAt, get("version"))
	if err != nil {
		t.Fatal(err)
	}
	return pdf
}

var storedTextFields = []string{
	"engagement name", "client", "engagement status", "scope kind", "scope target", "excluded target",
	"finding ID", "finding title", "finding status", "severity", "completeness note", "coverage warning",
	"pinned input", "grype version", "vulnerability snapshot", "execution mode", "evidence head", "evidence key",
	"AI subject", "AI driver", "AI cross-check", "DAST phase", "DAST name", "version",
}

func renderArtifact(t *testing.T, title, revision, head, paragraph string) []byte {
	t.Helper()
	pdf, err := NewRenderer().RenderDocumentArtifact(context.Background(), ports.DocumentArtifact{
		Title: title, SourceRevision: revision, EvidenceHead: head, Paragraphs: []string{paragraph}, GeneratedAt: pdfTextAt,
	})
	if err != nil {
		t.Fatal(err)
	}
	return pdf
}

// Each stored text must be checked on its own: a character the fonts lack in one field alone still
// needs the note, and one gofpdf cannot place must not stop the render.
func TestEveryStoredTextIsDisclosedAndRendered(t *testing.T) {
	for _, field := range storedTextFields {
		t.Run(field, func(t *testing.T) {
			pdf := renderStoredText(t, storedText{field: "𠮷野 \U00010000"})
			if !bytes.Equal(pdf, renderStoredText(t, storedText{field: "𠮷野 \U00010000"})) {
				t.Fatal("repeated exports differ")
			}
			text := drawnText(t, pdf)
			if !strings.Contains(text, "Rendering note:") {
				t.Errorf("the PDF does not state that it cannot draw some characters:\n%s", text)
			}
			if !strings.Contains(strings.ReplaceAll(text, " ", ""), `\U00020bb7野\U00010000`) {
				t.Errorf("the character above U+FFFF is not written as a code:\n%s", text)
			}
		})
	}
	artifacts := map[string][4]string{
		"title":           {"𠮷野", "rev", "head", "body"},
		"source revision": {"title", "𠮷野", "head", "body"},
		"evidence head":   {"title", "rev", "𠮷野", "body"},
		"paragraph":       {"title", "rev", "head", "𠮷野"},
	}
	for label, a := range artifacts {
		t.Run("artifact "+label, func(t *testing.T) {
			text := drawnText(t, renderArtifact(t, a[0], a[1], a[2], a[3]))
			if !strings.Contains(text, "Rendering note:") {
				t.Errorf("the PDF does not state that it cannot draw some characters:\n%s", text)
			}
			if !strings.Contains(text, `\U00020bb7野`) {
				t.Errorf("the character above U+FFFF is not written as a code:\n%s", text)
			}
		})
	}
}

// White space without a glyph is drawn exactly as a plain space and needs no note.
func TestWhiteSpaceWithoutAGlyphIsDrawnAsASpace(t *testing.T) {
	const odd, plain = "alpha\u3000beta\tgamma\u2028delta", "alpha beta gamma delta"
	oddText, plainText := storedText{}, storedText{}
	for _, field := range storedTextFields {
		oddText[field], plainText[field] = odd, plain
	}
	// A title longer than its column must also wrap at that white space.
	oddText["finding title"] = strings.Repeat(odd+"\u3000", 20)
	plainText["finding title"] = strings.Repeat(plain+" ", 20)
	if !bytes.Equal(renderStoredText(t, oddText), renderStoredText(t, plainText)) {
		t.Error("the report draws white space without a glyph differently from a plain space")
	}
	if !bytes.Equal(renderArtifact(t, odd, odd, odd, odd), renderArtifact(t, plain, plain, plain, plain)) {
		t.Error("the document artifact draws white space without a glyph differently from a plain space")
	}
}

func TestDrawnAsSpaceFollowsTheEmbeddedFonts(t *testing.T) {
	fonts, err := reportFonts()
	if err != nil {
		t.Fatal(err)
	}
	var buffer sfnt.Buffer
	for r := rune(0); r <= maxPlacedRune; r++ {
		missing := false
		for _, font := range fonts {
			glyph, err := font.GlyphIndex(&buffer, r)
			if err != nil {
				t.Fatal(err)
			}
			missing = missing || glyph == 0
		}
		if want := missing && unicode.IsSpace(r); drawnAsSpace(r) != want {
			t.Errorf("drawnAsSpace(%U) = %v, want %v", r, !want, want)
		}
	}
}

// A code is wider than the character it stands for, so a title must be measured as it is drawn.
func TestTitleOfCodesStaysInsideItsColumn(t *testing.T) {
	pdf := renderStoredText(t, storedText{"finding title": strings.Repeat("😀", 60)})
	cfg, err := documentConfig(pdfTextAt)
	if err != nil {
		t.Fatal(err)
	}
	measure, err := newColumnMeasurer(maroto.New(cfg))
	if err != nil {
		t.Fatal(err)
	}
	const ptPerMM = 72 / 25.4
	titleLeft := (cfg.Margins.Left + measure.content*2/12) * ptPerMM
	statusLeft := (cfg.Margins.Left + measure.content*8/12) * ptPerMM
	measure.pdf.SetFont(reportFontFamily, "", 8)
	lines := 0
	for _, run := range pdfPlacedRuns(t, pdf) {
		if run.size != 8 || run.x < titleLeft-1 || !strings.Contains(run.text, "0001f600") {
			continue
		}
		lines++
		if right := run.x + measure.pdf.GetStringWidth(run.text)*ptPerMM; right > statusLeft {
			t.Errorf("title line %q ends at %.2fpt, past the status column at %.2fpt", run.text, right, statusLeft)
		}
	}
	if lines < 2 {
		t.Fatalf("found %d title lines, want a wrapped title", lines)
	}
}
