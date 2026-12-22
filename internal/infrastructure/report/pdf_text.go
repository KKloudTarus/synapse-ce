package report

import (
	"strings"
	"unicode"

	"github.com/johnfercher/maroto/v2/pkg/components/row"
	"github.com/johnfercher/maroto/v2/pkg/core"
	"github.com/johnfercher/maroto/v2/pkg/core/entity"
	"github.com/johnfercher/maroto/v2/pkg/props"
)

// pdfText returns s as the PDF draws it. White space the fonts have no glyph for, such as a tab, a
// line break or the ideographic space, becomes a plain space, and a character above U+FFFF, which
// makes gofpdf panic, becomes a code. Any other text is returned unchanged.
func pdfText(s string) string {
	return strings.Map(func(r rune) rune {
		if drawnAsSpace(r) {
			return ' '
		}
		return r
	}, pdfCoverageText(s))
}

// drawnAsSpace reports whether r is white space that neither embedded font has a glyph for.
func drawnAsSpace(r rune) bool {
	switch r {
	case '\u1680', '\u2028', '\u2029', '\u205f', '\u3000':
		return true
	}
	return unicode.IsSpace(r) && unicode.IsControl(r)
}

// drawableMaroto passes every text that its rows measure or draw through pdfText, so no caller can
// hand gofpdf a character it cannot place.
type drawableMaroto struct{ core.Maroto }

func (m drawableMaroto) AddRows(rows ...core.Row) {
	for _, r := range rows {
		m.Maroto.AddRows(drawableRow{r})
	}
}

func (m drawableMaroto) AddRow(height float64, cols ...core.Col) core.Row {
	r := row.New(height).Add(cols...)
	m.AddRows(r)
	return r
}

func (m drawableMaroto) AddAutoRow(cols ...core.Col) core.Row {
	r := row.New().Add(cols...)
	m.AddRows(r)
	return r
}

type drawableRow struct{ core.Row }

func (r drawableRow) GetHeight(provider core.Provider, cell *entity.Cell) float64 {
	return r.Row.GetHeight(drawableProvider{provider}, cell)
}

func (r drawableRow) Render(provider core.Provider, cell entity.Cell) {
	r.Row.Render(drawableProvider{provider}, cell)
}

type drawableProvider struct{ core.Provider }

func (p drawableProvider) AddText(s string, cell *entity.Cell, prop *props.Text) {
	p.Provider.AddText(pdfText(s), cell, prop)
}

func (p drawableProvider) GetLinesQuantity(s string, prop *props.Text, width float64) int {
	return p.Provider.GetLinesQuantity(pdfText(s), prop, width)
}
