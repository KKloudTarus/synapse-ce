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
// the original character, so a check on extracted text cannot see the loss. It
// cannot place a character above U+FFFF at all, so pdfText writes a code. The
// renderer therefore checks each text against the fonts' own cmap tables and
// states in the PDF which items are affected.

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
// font lacks, in order of first appearance. White space that pdfText draws as a
// plain space loses nothing and is skipped.
func undrawableRunes(s string) ([]rune, error) {
	fonts, err := reportFonts()
	if err != nil {
		return nil, err
	}
	var buffer sfnt.Buffer
	var missing []rune
	for _, r := range s {
		if drawnAsSpace(r) || slices.Contains(missing, r) {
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
type glyphGaps struct {
	items   int
	labels  map[string]int
	refs    []string
	scripts map[string]bool
	boxed   bool // some characters appear as empty boxes
	coded   bool // some characters appear as codes
	visible bool // some characters are not control characters, so another format can show them
}

const (
	maxNotedRefs  = 10
	maxPlacedRune = 0xFFFF // gofpdf embeds a two-byte character map
)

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
			gaps.scripts[scriptName(r)] = true
			gaps.boxed = gaps.boxed || r <= maxPlacedRune
			gaps.coded = gaps.coded || r > maxPlacedRune
			gaps.visible = gaps.visible || !unicode.IsControl(r)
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
	case unicode.IsControl(r):
		return "control characters"
	default:
		return "other characters"
	}
}

// note returns the rendering note, or "" when every item can be drawn. The note
// is plain Latin text, so it is itself always drawable. hasExports says whether
// the same document is also available as HTML and DOCX.
func (g glyphGaps) note(hasExports bool) string {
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
	var shownAs []string
	if g.boxed {
		shownAs = append(shownAs, "empty boxes")
	}
	if g.coded {
		shownAs = append(shownAs, `codes such as \U0001f600`)
	}
	fmt.Fprintf(&b, "The embedded font has no glyphs for %s, so they appear as %s.", strings.Join(scripts, ", "), strings.Join(shownAs, " or "))
	if g.boxed {
		b.WriteString(" The text layer keeps the characters behind the boxes.")
	}
	if hasExports && g.visible {
		b.WriteString(" The HTML and DOCX exports keep the original text.")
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

// addRenderingNote adds the note as an auto-height row when any item cannot be
// drawn. A report whose text is fully drawable gets no row, so its bytes are
// unchanged.
func addRenderingNote(m core.Maroto, items []pdfTextItem, hasExports bool) error {
	gaps, err := findGlyphGaps(items)
	if err != nil {
		return err
	}
	if note := gaps.note(hasExports); note != "" {
		m.AddAutoRow(text.NewCol(12, note, props.Text{Size: 8, Color: &props.Color{Red: 160, Green: 70, Blue: 0}}))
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
			items = append(items, pdfTextItem{label: "scan coverage note", text: note})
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
