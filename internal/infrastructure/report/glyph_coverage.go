package report

import (
	"fmt"
	"slices"
	"sort"
	"strings"
	"sync"
	"unicode"

	"github.com/johnfercher/maroto/v2/pkg/components/text"
	"github.com/johnfercher/maroto/v2/pkg/core"
	"github.com/johnfercher/maroto/v2/pkg/props"
	"golang.org/x/image/font/sfnt"

	"github.com/KKloudTarus/synapse-ce/internal/domain/engagement"
	"github.com/KKloudTarus/synapse-ce/internal/domain/finding"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/report/narrative"
)

// The embedded fonts have no glyphs for Chinese, Japanese or Korean text. gofpdf
// draws such a character as an empty box while the PDF text layer still carries
// the original character, so a check on extracted text cannot see the loss. The
// renderer therefore checks each text against the fonts' own cmap tables and
// states in the PDF which items it could not draw.
//
// gofpdf also keeps a width table of exactly 65,536 entries and indexes it with
// every rune it has drawn, so one character outside the Basic Multilingual Plane
// (an emoji, or a CJK Extension B character such as U+20BB7) panics the PDF
// writer. Every text the report draws therefore passes through drawablePDFText,
// which replaces such characters with a drawable placeholder before maroto sees
// them, and the rendering note counts each replacement.

// pdfPlaneLimit is the highest rune gofpdf can encode.
const pdfPlaneLimit = 0xFFFF

// pdfPlaceholder replaces a character gofpdf cannot encode. The embedded fonts
// draw it (U+25A1 WHITE SQUARE), so the substitute is itself visible.
const pdfPlaceholder = '\u25A1'

// drawablePDFText returns s with every rune above the Basic Multilingual Plane
// replaced by pdfPlaceholder. Text without such runes is returned unchanged, so
// a fully drawable report keeps its exact bytes.
func drawablePDFText(s string) string {
	if !hasRuneAbovePlane(s) {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if r > pdfPlaneLimit {
			b.WriteRune(pdfPlaceholder)
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

func hasRuneAbovePlane(s string) bool {
	for _, r := range s {
		if r > pdfPlaneLimit {
			return true
		}
	}
	return false
}

// drawableCol and drawableRow are the only way the PDF renderers
// add text, so no caller can hand gofpdf a rune it cannot encode.
func drawableCol(size int, value string, ps ...props.Text) core.Col {
	return text.NewCol(size, drawablePDFText(value), ps...)
}

func drawableRow(height float64, value string, ps ...props.Text) core.Row {
	return text.NewRow(height, drawablePDFText(value), ps...)
}

// reportFonts holds the parsed embedded fonts. The parsed fonts are immutable,
// so parsing once and sharing them is safe for concurrent renders.
var reportFonts = sync.OnceValues(func() ([]*sfnt.Font, error) {
	fonts := make([]*sfnt.Font, 0, 2)
	for _, data := range [][]byte{reportRegularFont, reportBoldFont} {
		font, err := sfnt.Parse(data)
		if err != nil {
			return nil, fmt.Errorf("parse embedded PDF font: %w", err)
		}
		fonts = append(fonts, font)
	}
	return fonts, nil
})

// undrawableRunes returns the distinct characters of s that either embedded
// font lacks, in order of first appearance. Control characters and the ASCII
// space are layout, not glyphs, and are skipped. Every other character, including
// whitespace such as the ideographic space U+3000, must have a glyph: gofpdf
// draws a missing one as an empty box whatever its category. A character above
// the Basic Multilingual Plane is always reported, because the renderer replaces
// it with pdfPlaceholder.
func undrawableRunes(s string) ([]rune, error) {
	fonts, err := reportFonts()
	if err != nil {
		return nil, err
	}
	var buffer sfnt.Buffer
	var missing []rune
	for _, r := range s {
		if r == ' ' || unicode.IsControl(r) || slices.Contains(missing, r) {
			continue
		}
		if r > pdfPlaneLimit {
			missing = append(missing, r)
			continue
		}
		for _, font := range fonts {
			glyph, err := font.GlyphIndex(&buffer, r)
			if err != nil {
				return nil, fmt.Errorf("look up glyph for %U: %w", r, err)
			}
			if glyph == 0 {
				missing = append(missing, r)
				break
			}
		}
	}
	return missing, nil
}

// pdfTextItem is one piece of stored data the PDF draws, with the label the
// rendering note uses for it. Finding titles carry their finding ID.
type pdfTextItem struct {
	label string
	ref   string
	text  string
}

// glyphGaps collects the items whose text the PDF cannot fully draw.
// replaced counts the characters above the Basic Multilingual Plane that the
// renderer drew as pdfPlaceholder.
type glyphGaps struct {
	items    int
	labels   map[string]int
	refs     []string
	scripts  map[string]bool
	replaced int
}

const maxNotedRefs = 10

func findGlyphGaps(items []pdfTextItem) (glyphGaps, error) {
	gaps := glyphGaps{labels: map[string]int{}, scripts: map[string]bool{}}
	for _, item := range items {
		missing, err := undrawableRunes(item.text)
		if err != nil {
			return glyphGaps{}, err
		}
		if len(missing) == 0 {
			continue
		}
		gaps.items++
		gaps.labels[item.label]++
		if item.ref != "" && !slices.Contains(gaps.refs, item.ref) {
			gaps.refs = append(gaps.refs, item.ref)
		}
		for _, r := range missing {
			if r <= pdfPlaneLimit {
				gaps.scripts[scriptName(r)] = true
			}
		}
		for _, r := range item.text {
			if r > pdfPlaneLimit {
				gaps.replaced++
			}
		}
	}
	return gaps, nil
}

// scriptName names the writing system of a character the fonts lack, so the
// note can say what kind of text is affected without drawing it.
func scriptName(r rune) string {
	switch {
	case unicode.Is(unicode.Han, r):
		return "Chinese characters"
	case unicode.Is(unicode.Hiragana, r), unicode.Is(unicode.Katakana, r):
		return "Japanese kana"
	case unicode.Is(unicode.Hangul, r):
		return "Korean Hangul"
	case unicode.IsSpace(r):
		return "wide spaces"
	default:
		return "other characters"
	}
}

// note returns the rendering note, or "" when every item can be drawn. The note
// is plain Latin text, so it is itself always drawable. alternatives names the
// other formats this document kind is exported in, such as "the HTML and DOCX
// exports"; it is empty for a document that has no other export, and the note
// then claims none.
func (g glyphGaps) note(alternatives string) string {
	if g.items == 0 {
		return ""
	}
	scripts := make([]string, 0, len(g.scripts))
	for script := range g.scripts {
		scripts = append(scripts, script)
	}
	sort.Strings(scripts)
	labels := make([]string, 0, len(g.labels))
	for label := range g.labels {
		labels = append(labels, label)
	}
	sort.Strings(labels)
	parts := make([]string, 0, len(labels))
	for _, label := range labels {
		parts = append(parts, fmt.Sprintf("%s (%d)", label, g.labels[label]))
	}
	var b strings.Builder
	fmt.Fprintf(&b, "Rendering note: this PDF cannot draw some characters in %d item(s): %s. ", g.items, strings.Join(parts, ", "))
	if len(scripts) > 0 {
		fmt.Fprintf(&b, "The embedded font has no glyphs for %s, so they appear as empty boxes. ", strings.Join(scripts, ", "))
	}
	if g.replaced > 0 {
		fmt.Fprintf(&b, "%d character(s) outside the Basic Multilingual Plane, such as emoji, are replaced by a white square in both the drawn text and the text layer. ", g.replaced)
	}
	switch {
	case alternatives != "" && g.replaced > 0:
		fmt.Fprintf(&b, "The text layer keeps the other original characters, and %s show the full text.", alternatives)
	case alternatives != "":
		fmt.Fprintf(&b, "The text layer keeps the original characters, and %s show them.", alternatives)
	case g.replaced > 0:
		b.WriteString("This document has no other export; the text layer keeps the other original characters.")
	default:
		b.WriteString("This document has no other export; the text layer keeps the original characters, so copying or searching the PDF text recovers them.")
	}
	if len(g.refs) > 0 {
		shown := g.refs
		if len(shown) > maxNotedRefs {
			shown = shown[:maxNotedRefs]
		}
		fmt.Fprintf(&b, " Affected findings: %s", strings.Join(shown, ", "))
		if more := len(g.refs) - len(shown); more > 0 {
			fmt.Fprintf(&b, " and %d more", more)
		}
		b.WriteString(".")
	}
	return b.String()
}

// Alternatives each PDF kind can name in its rendering note. The security
// report is also exported as HTML and DOCX; a document artifact (an assessment
// closure report or a project quality summary) is published only as this PDF
// and its page projection, so its note names no other export.
const (
	securityReportAlternatives   = "the HTML and DOCX exports"
	documentArtifactAlternatives = ""
)

// addRenderingNote adds the note as an auto-height row when any item cannot be
// drawn. A report whose text is fully drawable gets no row, so its bytes are
// unchanged.
func addRenderingNote(m core.Maroto, items []pdfTextItem, alternatives string) error {
	gaps, err := findGlyphGaps(items)
	if err != nil {
		return err
	}
	if note := gaps.note(alternatives); note != "" {
		m.AddAutoRow(drawableCol(12, note, props.Text{Size: 8, Color: &props.Color{Red: 160, Green: 70, Blue: 0}}))
	}
	return nil
}

// reportTextItems lists the stored data the security report draws. Fixed labels
// and numbers are Latin and need no check.
func reportTextItems(eng *engagement.Engagement, findings []finding.Finding, insight ports.ReportInsight) []pdfTextItem {
	items := []pdfTextItem{
		{label: "engagement name", text: eng.Name},
		{label: "client", text: eng.Client},
	}
	for _, target := range append(slices.Clone(eng.Scope.InScope), eng.Scope.OutOfScope...) {
		items = append(items, pdfTextItem{label: "scope target", text: target.Value})
	}
	for _, f := range findings {
		items = append(items, pdfTextItem{label: "finding title", ref: f.ID.String(), text: f.Title})
	}
	for _, rr := range insight.RiskRationales {
		items = append(items, pdfTextItem{label: "AI analysis", text: rr.Subject + " " + strings.Join(rr.Drivers, " ")})
	}
	for _, cn := range insight.CorrelationNotes {
		items = append(items, pdfTextItem{label: "AI analysis", text: cn.Subject + " " + strings.Join(cn.Reporters, " ") + " " + strings.Join(cn.Missing, " ")})
	}
	for _, paragraph := range narrative.Methodology(findings, insight) {
		items = append(items, pdfTextItem{label: "methodology", text: paragraph})
	}
	if insight.HasScan {
		for _, note := range append([]string{insight.CompletenessNote}, insight.CoverageWarnings...) {
			items = append(items, pdfTextItem{label: "scan coverage note", text: pdfCoverageText(note)})
		}
		provenance := append([]string{insight.ExecutionMode, insight.GrypeDBVersion, insight.VulnDBSnapshot}, narrative.Reproducibility(insight)...)
		for _, line := range provenance {
			items = append(items, pdfTextItem{label: "reproducibility", text: line})
		}
	}
	if insight.HasScan || insight.EvidenceCount > 0 {
		items = append(items, pdfTextItem{label: "evidence", text: insight.EvidenceHead + " " + insight.EvidenceKeyID})
	}
	lines, rows := narrative.DASTPhases(insight)
	for _, line := range lines {
		items = append(items, pdfTextItem{label: "DAST phase", text: line})
	}
	for _, row := range rows {
		items = append(items, pdfTextItem{label: "DAST phase", text: strings.Join(row, " ")})
	}
	return items
}

// documentArtifactTextItems lists the stored text a document artifact draws.
func documentArtifactTextItems(artifact ports.DocumentArtifact) []pdfTextItem {
	items := []pdfTextItem{
		{label: "title", text: artifact.Title},
		{label: "source revision", text: artifact.SourceRevision},
		{label: "evidence head", text: artifact.EvidenceHead},
	}
	for _, paragraph := range artifact.Paragraphs {
		items = append(items, pdfTextItem{label: "paragraph", text: paragraph})
	}
	return items
}
