package report

import (
	_ "embed"
	"fmt"
	"sync"
	"time"
	"unicode"

	"golang.org/x/image/font/sfnt"

	"github.com/johnfercher/go-tree/node"
	"github.com/johnfercher/maroto/v2/pkg/components/text"
	"github.com/johnfercher/maroto/v2/pkg/config"
	"github.com/johnfercher/maroto/v2/pkg/consts/fontstyle"
	"github.com/johnfercher/maroto/v2/pkg/core"
	"github.com/johnfercher/maroto/v2/pkg/core/entity"
	"github.com/johnfercher/maroto/v2/pkg/fontrepository"
	"github.com/johnfercher/maroto/v2/pkg/props"
)

const reportFontFamily = "LiberationSans"

// Liberation Sans 2.1.5, supplied by the local ttf-liberation 2.1.5-2
// package and embedded under the SIL Open Font License 1.1. The exact license
// and source checksums are retained in assets/README.md.
//
//go:embed assets/LiberationSans-Regular.ttf
var reportRegularFont []byte

//go:embed assets/LiberationSans-Bold.ttf
var reportBoldFont []byte

// documentConfig embeds fonts with Vietnamese glyph coverage for every PDF
// render. A new repository is created per document so the renderer has no
// mutable shared font state and remains deterministic under concurrent use.
func documentConfig(createdAt time.Time) (*entity.Config, error) {
	fonts, err := fontrepository.New().
		AddUTF8FontFromBytes(reportFontFamily, fontstyle.Normal, reportRegularFont).
		AddUTF8FontFromBytes(reportFontFamily, fontstyle.Bold, reportBoldFont).
		Load()
	if err != nil {
		return nil, fmt.Errorf("load PDF fonts: %w", err)
	}
	return config.NewBuilder().
		WithCreationDate(createdAt).
		WithCustomFonts(fonts).
		WithDefaultFont(&props.Font{Family: reportFontFamily}).
		Build(), nil
}

// The embedded faces are parsed once and only read afterwards. Every glyph
// lookup uses a local sfnt.Buffer, so concurrent renders share no mutable
// parser state.
var (
	reportFontsOnce   sync.Once
	reportRegularSFNT *sfnt.Font
	reportBoldSFNT    *sfnt.Font
	reportFontsErr    error
)

func reportFontFaces() (*sfnt.Font, *sfnt.Font, error) {
	reportFontsOnce.Do(func() {
		reportRegularSFNT, reportFontsErr = sfnt.Parse(reportRegularFont)
		if reportFontsErr != nil {
			reportFontsErr = fmt.Errorf("parse embedded regular PDF font: %w", reportFontsErr)
			return
		}
		reportBoldSFNT, reportFontsErr = sfnt.Parse(reportBoldFont)
		if reportFontsErr != nil {
			reportFontsErr = fmt.Errorf("parse embedded bold PDF font: %w", reportFontsErr)
		}
	})
	return reportRegularSFNT, reportBoldSFNT, reportFontsErr
}

func unsupportedGlyphNotice(missing int) string {
	if missing == 0 {
		return ""
	}
	noun := "characters"
	if missing == 1 {
		noun = "character"
	}
	return fmt.Sprintf("Glyph notice: %d distinct %s could not be drawn with the embedded PDF font and may appear as empty boxes; original text is preserved and remains available in HTML or JSON export.", missing, noun)
}

// glyphDisclosureMaroto records unsupported glyphs for every text drawn
// through the shared Maroto document path, using the face (regular or bold)
// that will draw it. It adds a notice only when at least one distinct rune
// has no glyph, leaving supported reports unchanged.
type glyphDisclosureMaroto struct {
	core.Maroto
	unsupported map[rune]struct{}
	fontErr     error
}

func newGlyphDisclosureMaroto(m core.Maroto) *glyphDisclosureMaroto {
	return &glyphDisclosureMaroto{Maroto: m, unsupported: make(map[rune]struct{})}
}

func (m *glyphDisclosureMaroto) AddRows(rows ...core.Row) {
	for _, r := range rows {
		m.scanStructure(r.GetStructure())
	}
	m.Maroto.AddRows(rows...)
}

func (m *glyphDisclosureMaroto) AddRow(height float64, cols ...core.Col) core.Row {
	for _, c := range cols {
		m.scanStructure(c.GetStructure())
	}
	return m.Maroto.AddRow(height, cols...)
}

func (m *glyphDisclosureMaroto) AddAutoRow(cols ...core.Col) core.Row {
	for _, c := range cols {
		m.scanStructure(c.GetStructure())
	}
	return m.Maroto.AddAutoRow(cols...)
}

func (m *glyphDisclosureMaroto) RegisterHeader(rows ...core.Row) error {
	for _, r := range rows {
		m.scanStructure(r.GetStructure())
	}
	return m.Maroto.RegisterHeader(rows...)
}

func (m *glyphDisclosureMaroto) RegisterFooter(rows ...core.Row) error {
	for _, r := range rows {
		m.scanStructure(r.GetStructure())
	}
	return m.Maroto.RegisterFooter(rows...)
}

func (m *glyphDisclosureMaroto) AddPages(pages ...core.Page) {
	for _, p := range pages {
		m.scanStructure(p.GetStructure())
	}
	m.Maroto.AddPages(pages...)
}

func (m *glyphDisclosureMaroto) scanStructure(n *node.Node[core.Structure]) {
	if n == nil {
		return
	}
	s := n.GetData()
	if s.Type == "text" {
		if value, ok := s.Value.(string); ok {
			style, _ := s.Details["prop_font_style"].(fontstyle.Type)
			m.scanText(value, style)
		}
	}
	for _, child := range n.GetNexts() {
		m.scanStructure(child)
	}
}

func (m *glyphDisclosureMaroto) scanText(value string, style fontstyle.Type) {
	if m.fontErr != nil {
		return
	}
	regular, bold, err := reportFontFaces()
	if err != nil {
		m.fontErr = err
		return
	}
	face := regular
	if style == fontstyle.Bold {
		face = bold
	}
	var buf sfnt.Buffer
	for _, r := range value {
		if !unicode.IsGraphic(r) || unicode.IsSpace(r) {
			continue
		}
		glyph, err := face.GlyphIndex(&buf, r)
		if err != nil {
			m.fontErr = fmt.Errorf("look up glyph %U in embedded PDF font: %w", r, err)
			return
		}
		if glyph == 0 {
			m.unsupported[r] = struct{}{}
		}
	}
}

func (m *glyphDisclosureMaroto) addGlyphDisclosure() error {
	if m.fontErr != nil {
		return m.fontErr
	}
	if len(m.unsupported) == 0 {
		return nil
	}
	m.Maroto.AddAutoRow(text.NewCol(12, unsupportedGlyphNotice(len(m.unsupported)), props.Text{Size: 9, Style: fontstyle.Bold}))
	return nil
}
