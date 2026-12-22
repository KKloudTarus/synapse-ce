package report

import (
	"fmt"

	"github.com/johnfercher/go-tree/node"
	"github.com/johnfercher/maroto/v2/pkg/components/row"
	"github.com/johnfercher/maroto/v2/pkg/components/text"
	"github.com/johnfercher/maroto/v2/pkg/consts/align"
	"github.com/johnfercher/maroto/v2/pkg/consts/fontstyle"
	"github.com/johnfercher/maroto/v2/pkg/core"
	"github.com/johnfercher/maroto/v2/pkg/core/entity"
	"github.com/johnfercher/maroto/v2/pkg/props"

	"github.com/KKloudTarus/synapse-ce/internal/domain/finding"
)

// findingTitleGap is the space, in millimetres, every finding title line keeps before the
// status column. maroto wraps a title to the full column width by default, so a line that
// fills the column would end against the status text ("ssti-arithmeticopen").
const findingTitleGap = 2.0

// findingRowGap is the space, in millimetres, below every finding row. A row is as tall as
// its wrapped title, so without it a title's continuation lines sit exactly one line pitch
// from the next finding and a reader cannot see where one finding ends.
const findingRowGap = 1.5

func addFindingTable(m core.Maroto, measure *columnMeasurer, findings []finding.Finding) {
	for i, f := range findings {
		title := f.Title
		if f.ID != "" {
			title = f.ID.String() + " – " + title
		}
		if f.KEV {
			title += "  [KEV]"
		}
		detail := &findingTableRow{Row: row.New().Add(
			text.NewCol(2, string(f.Severity), props.Text{Size: 8, Style: fontstyle.Bold, Color: sevColor(f.Severity), Bottom: findingRowGap}),
			text.NewCol(6, measure.fitInset(title, 6, 8, findingTitleGap), props.Text{Size: 8, Right: findingTitleGap, Bottom: findingRowGap}),
			text.NewCol(2, statusText(f.Status), props.Text{Size: 8, Bottom: findingRowGap}),
			text.NewCol(2, fmt.Sprintf("%.2f", f.RiskScore), props.Text{Size: 8, Align: align.Right, Bottom: findingRowGap}),
		)}
		if i == 0 {
			detail.prefix = []core.Row{
				text.NewRow(4, ""),
				text.NewRow(7, "Findings", props.Text{Size: 12, Style: fontstyle.Bold}),
				findingTableLabels(),
			}
		} else {
			detail.fits = m.FitlnCurrentPage
		}
		m.AddRows(detail)
	}
}

func findingTableLabels() core.Row {
	return row.New(6).Add(
		text.NewCol(2, "SEVERITY", hdr()),
		text.NewCol(6, "FINDING", hdr()),
		text.NewCol(2, "STATUS", hdr()),
		text.NewCol(2, "RISK", hdr()),
	)
}

// findingTableRow lets Maroto paginate a header and its first detail as one row.
type findingTableRow struct {
	core.Row
	prefix []core.Row
	fits   func(float64) bool
	cfg    *entity.Config
}

func (r *findingTableRow) SetConfig(cfg *entity.Config) {
	r.cfg = cfg
	r.Row.SetConfig(cfg)
	for _, prefix := range r.prefix {
		prefix.SetConfig(cfg)
	}
}

func (r *findingTableRow) GetHeight(provider core.Provider, cell *entity.Cell) float64 {
	height := r.Row.GetHeight(provider, cell)
	if r.fits != nil {
		// Maroto measures the candidate before adding it to the current page.
		// Check once so measuring already placed rows cannot repeat the fit check.
		fits := r.fits
		r.fits = nil
		if !fits(height) {
			labels := findingTableLabels()
			labels.SetConfig(r.cfg)
			r.prefix = []core.Row{labels}
		}
	}
	for _, prefix := range r.prefix {
		height += prefix.GetHeight(provider, cell)
	}
	return height
}

func (r *findingTableRow) Render(provider core.Provider, cell entity.Cell) {
	for _, prefix := range r.prefix {
		prefix.Render(provider, cell)
		cell.Y += prefix.GetHeight(provider, &cell)
	}
	r.Row.Render(provider, cell)
}

func (r *findingTableRow) GetStructure() *node.Node[core.Structure] {
	detail := r.Row.GetStructure()
	if len(r.prefix) == 0 {
		return detail
	}
	group := node.New(core.Structure{Type: "finding table start"})
	for _, prefix := range r.prefix {
		group.AddNext(prefix.GetStructure())
	}
	group.AddNext(detail)
	return group
}
