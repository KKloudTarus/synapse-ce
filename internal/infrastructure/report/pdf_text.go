package report

import (
	"slices"
	"strings"
	"unicode"

	"github.com/johnfercher/go-tree/node"
	"github.com/johnfercher/maroto/v2/pkg/components/row"
	"github.com/johnfercher/maroto/v2/pkg/components/text"
	"github.com/johnfercher/maroto/v2/pkg/core"
	"github.com/johnfercher/maroto/v2/pkg/core/entity"
	"github.com/johnfercher/maroto/v2/pkg/props"

	"github.com/KKloudTarus/synapse-ce/internal/domain/finding"
)

// pdfText returns s as the PDF draws it: white space the fonts have no glyph for becomes a plain
// space, and a character above U+FFFF, which makes gofpdf panic, becomes a code.
func pdfText(s string) string { return pdfCoverageText(plainSpaces(s)) }

// plainSpaces replaces white space the fonts have no glyph for, such as a tab, a line break or the
// ideographic space, with a plain space.
func plainSpaces(s string) string {
	return strings.Map(func(r rune) rune {
		if drawnAsSpace(r) {
			return ' '
		}
		return r
	}, s)
}

// drawnAsSpace reports whether r is white space that neither embedded font has a glyph for.
func drawnAsSpace(r rune) bool {
	switch r {
	case '\u1680', '\u2028', '\u2029', '\u205f', '\u3000':
		return true
	}
	return unicode.IsSpace(r) && unicode.IsControl(r)
}

// drawableMaroto holds the rows of a document until it is generated. It can then check every text
// the document draws, state above the rows what the fonts cannot show, and pass all text through
// pdfText, so no caller can hand gofpdf a character it cannot place. FitlnCurrentPage is only
// meaningful while a row is measured, because rows are laid out in Generate.
type drawableMaroto struct {
	core.Maroto
	rows       []core.Row
	noteAt     int
	findings   []finding.Finding
	hasExports bool
}

// placeNote puts the rendering note, if one is needed, after the rows added so far.
func (m *drawableMaroto) placeNote(findings []finding.Finding, hasExports bool) {
	m.noteAt, m.findings, m.hasExports = len(m.rows), findings, hasExports
}

func (m *drawableMaroto) AddRows(rows ...core.Row) {
	for _, r := range rows {
		m.rows = append(m.rows, drawableRow{r})
	}
}

func (m *drawableMaroto) AddRow(height float64, cols ...core.Col) core.Row {
	r := row.New(height).Add(cols...)
	m.AddRows(r)
	return r
}

func (m *drawableMaroto) AddAutoRow(cols ...core.Col) core.Row {
	r := row.New().Add(cols...)
	m.AddRows(r)
	return r
}

func (m *drawableMaroto) Generate() (core.Document, error) {
	var drawn strings.Builder
	for _, r := range m.rows {
		collectText(&drawn, r.GetStructure())
	}
	note, err := renderingNote(drawn.String(), m.findings, m.hasExports)
	if err != nil {
		return nil, err
	}
	rows := m.rows
	if note != "" {
		style := props.Text{Size: 8, Color: &props.Color{Red: 160, Green: 70, Blue: 0}}
		rows = slices.Insert(slices.Clone(rows), m.noteAt, row.New().Add(text.NewCol(12, note, style)))
	}
	m.Maroto.AddRows(rows...)
	return m.Maroto.Generate()
}

func collectText(b *strings.Builder, n *node.Node[core.Structure]) {
	if value, ok := n.GetData().Value.(string); ok {
		b.WriteString(value)
	}
	for _, child := range n.GetNexts() {
		collectText(b, child)
	}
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
