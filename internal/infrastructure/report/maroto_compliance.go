package report

import (
	"github.com/johnfercher/maroto/v2/pkg/components/text"
	"github.com/johnfercher/maroto/v2/pkg/consts/fontstyle"
	"github.com/johnfercher/maroto/v2/pkg/core"
	"github.com/johnfercher/maroto/v2/pkg/props"

	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

// addComplianceMapping lays out the control mapping section that HTML and DOCX render from
// the same builder, so the default PDF carries the same totals, categories, mapping version,
// source revision and the warning that partial mapping cannot certify compliance.
func addComplianceMapping(m core.Maroto, sec ports.ReportSection) {
	if len(sec.Paragraphs) == 0 {
		section(m, sec.Heading)
	} else {
		sectionWithFirstValue(m, sec.Heading, text.NewCol(12, sec.Paragraphs[0], props.Text{Size: 9, Style: fontstyle.Bold}))
	}
	for i, paragraph := range sec.Paragraphs {
		if i == 0 {
			continue
		}
		m.AddAutoRow(text.NewCol(12, paragraph, props.Text{Size: 8, Color: gray()}))
	}
	if sec.Table == nil || len(sec.Table.Headers) != 4 {
		return
	}
	widths := [4]int{3, 3, 3, 3}
	header := make([]core.Col, 0, 4)
	for i, h := range sec.Table.Headers {
		header = append(header, text.NewCol(widths[i], h, hdr()))
	}
	m.AddRow(6, header...)
	for _, row := range sec.Table.Rows {
		if len(row) != 4 {
			continue
		}
		cols := make([]core.Col, 0, 4)
		for i, cell := range row {
			style := props.Text{Size: 8}
			if i == 0 {
				style.Style = fontstyle.Bold
			}
			cols = append(cols, text.NewCol(widths[i], cell, style))
		}
		m.AddAutoRow(cols...)
	}
}
