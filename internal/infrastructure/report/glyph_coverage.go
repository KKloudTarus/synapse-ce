package report

import (
	"fmt"
	"slices"
	"strings"
	"sync"
	"unicode"

	"golang.org/x/image/font/sfnt"

	"github.com/KKloudTarus/synapse-ce/internal/domain/finding"
)

// The embedded fonts have no glyphs for Chinese, Japanese or Korean text. gofpdf
// draws such a character as an empty box while the PDF text layer still carries
// the original character, so a check on extracted text cannot see the loss. It
// cannot place a character above U+FFFF at all, so pdfText writes a code. The
// renderer therefore checks the text it draws against the fonts' own cmap tables
// and states in the PDF which characters are affected.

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
	seen := map[rune]bool{}
	for _, r := range s {
		if seen[r] || drawnAsSpace(r) {
			continue
		}
		seen[r] = true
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

const (
	maxNotedFindings = 10
	maxPlacedRune    = 0xFFFF // gofpdf embeds a two-byte character map
)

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

// renderingNote states which characters of drawn, the text of the whole PDF, the
// fonts lack, and which findings have them in the title. It returns "" when there
// are none. The note is plain Latin text, so it is itself always drawable.
// hasExports says whether the document is also available as HTML and DOCX.
func renderingNote(drawn string, findings []finding.Finding, hasExports bool) (string, error) {
	missing, err := undrawableRunes(drawn)
	if err != nil || len(missing) == 0 {
		return "", err
	}
	var scripts, shownAs, affected []string
	for _, r := range missing {
		scripts = append(scripts, scriptName(r))
	}
	slices.Sort(scripts)
	if slices.ContainsFunc(missing, func(r rune) bool { return r <= maxPlacedRune }) {
		shownAs = append(shownAs, "empty boxes")
	}
	if slices.ContainsFunc(missing, func(r rune) bool { return r > maxPlacedRune }) {
		shownAs = append(shownAs, `codes such as \U0001f600`)
	}
	for _, f := range findings {
		inTitle, err := undrawableRunes(f.Title)
		if err != nil {
			return "", err
		}
		if len(inTitle) > 0 {
			affected = append(affected, f.ID.String())
		}
	}
	var b strings.Builder
	fmt.Fprintf(&b, "Rendering note: this PDF cannot draw some characters. The embedded font has no glyphs for %s, so they appear as %s.",
		strings.Join(slices.Compact(scripts), ", "), strings.Join(shownAs, " or "))
	if shownAs[0] == "empty boxes" {
		b.WriteString(" The text layer keeps the characters behind the boxes.")
	}
	if hasExports && slices.ContainsFunc(missing, func(r rune) bool { return !unicode.IsControl(r) }) {
		b.WriteString(" The HTML and DOCX exports keep the original text.")
	}
	if len(affected) > 0 {
		shown := affected[:min(len(affected), maxNotedFindings)]
		fmt.Fprintf(&b, " Affected finding titles: %s", strings.Join(shown, ", "))
		if more := len(affected) - len(shown); more > 0 {
			fmt.Fprintf(&b, " and %d more", more)
		}
		b.WriteString(".")
	}
	return b.String(), nil
}
