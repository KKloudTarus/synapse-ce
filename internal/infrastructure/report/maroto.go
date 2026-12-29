// Package report renders engagement PDF reports with maroto v2. The output is
// deterministic – the PDF creation-date metadata is
// pinned to the caller-supplied generatedAt and the content is a pure function
// of the stored engagement + findings (no LLM in the report path).
package report

import (
	"context"
	"fmt"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/johnfercher/go-tree/node"
	"github.com/johnfercher/maroto/v2"
	"github.com/johnfercher/maroto/v2/pkg/components/row"
	"github.com/johnfercher/maroto/v2/pkg/components/text"
	"github.com/johnfercher/maroto/v2/pkg/consts/align"
	"github.com/johnfercher/maroto/v2/pkg/consts/fontstyle"
	"github.com/johnfercher/maroto/v2/pkg/core"
	"github.com/johnfercher/maroto/v2/pkg/core/entity"
	"github.com/johnfercher/maroto/v2/pkg/props"
	"github.com/phpdave11/gofpdf"

	"github.com/KKloudTarus/synapse-ce/internal/domain/engagement"
	"github.com/KKloudTarus/synapse-ce/internal/domain/finding"
	"github.com/KKloudTarus/synapse-ce/internal/domain/scanrun"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/report/narrative"
)

// gofpdf assigns font/image object ids by Go map-iteration order unless
// catalog-sort is enabled, which would make the PDF bytes – and thus the SHA-256
// seal – non-reproducible from the same data. Enable it process-wide so every
// report is deterministic (maroto builds its Fpdf internally, inheriting this).
func init() { gofpdf.SetDefaultCatalogSort(true) }

// Renderer implements ports.ReportRenderer using maroto v2.
type Renderer struct{}

// NewRenderer returns a PDF report renderer.
func NewRenderer() *Renderer { return &Renderer{} }

var _ ports.ReportRenderer = (*Renderer)(nil)

// Render builds the engagement report PDF. It never calls an LLM or external
// service – the document is derived solely from eng + findings.
func (Renderer) Render(_ context.Context, eng *engagement.Engagement, findings []finding.Finding, insight ports.ReportInsight, generatedAt time.Time, version string) ([]byte, error) {
	at := generatedAt.UTC()
	cfg, err := documentConfig(at)
	if err != nil {
		return nil, err
	}
	m := &drawableMaroto{Maroto: maroto.New(cfg)}
	// A hair of footer space keeps float drift from starting a page early and leaving a blank page.
	if err := m.RegisterFooter(row.New(0.001)); err != nil {
		return nil, fmt.Errorf("register PDF footer: %w", err)
	}
	measure, err := newColumnMeasurer(m)
	if err != nil {
		return nil, err
	}

	// Title block.
	m.AddRow(16, text.NewCol(12, "Security Assessment Report", props.Text{Size: 20, Style: fontstyle.Bold, Align: align.Center}))
	measure.addField(m, nonEmpty(eng.Name, "Untitled engagement"), 12, 8, props.Text{Size: 13, Style: fontstyle.Bold, Align: align.Center})
	sub := "Generated " + at.Format("2006-01-02 15:04 UTC") + "  ·  Synapse " + version
	if eng.Client != "" {
		sub = "Client: " + eng.Client + "  ·  " + sub
	}
	measure.addField(m, sub, 12, 6, props.Text{Size: 9, Align: align.Center, Color: gray()})
	m.placeNote(findings, true)

	// Engagement summary – who the report is for + the testing window, up front so the
	// deliverable reads as a client report.
	section(m, "Engagement summary")
	measure.addField(m, "Client: "+nonEmpty(eng.Client, "–"), 6, 5, props.Text{Size: 9},
		text.NewCol(6, "Status: "+nonEmpty(string(eng.Status), "–"), props.Text{Size: 9, Color: gray()}))
	m.AddRow(5,
		text.NewCol(6, "Authorization window: "+narrative.AuthorizationWindow(eng), props.Text{Size: 9, Color: gray()}),
		text.NewCol(6, "Report date: "+at.Format("2006-01-02 15:04 UTC"), props.Text{Size: 9, Color: gray()}))
	m.AddRow(5, text.NewCol(12, "Prepared by Synapse "+version, props.Text{Size: 8, Color: gray()}))

	// Historical advisories stay separate from remediation items.
	current, historical := narrative.SplitFindings(findings)
	open := narrative.OpenFindings(current)
	crit, high := severityOf(open, "critical"), severityOf(open, "high")

	// Finding quality – shown BEFORE any vulnerability count so the headline numbers
	// are never misread (a flood of stale first-party advisories is not "criticals").
	section(m, "Finding quality")
	m.AddRow(5,
		text.NewCol(4, fmt.Sprintf("Findings: %d", len(current)), props.Text{Size: 9, Style: fontstyle.Bold}),
		text.NewCol(4, fmt.Sprintf("First-party historical advisories: %d", len(historical)), props.Text{Size: 9, Color: gray()}),
		text.NewCol(4, fmt.Sprintf("Dependency confidence: %s", confidenceWord(insight)), props.Text{Size: 9}))
	if insight.HasScan {
		m.AddRow(5,
			text.NewCol(4, fmt.Sprintf("Raw findings: %d", insight.RawFindings), props.Text{Size: 8, Color: gray()}),
			text.NewCol(4, fmt.Sprintf("Actionable: %d", insight.Actionable), props.Text{Size: 8, Style: fontstyle.Bold}),
			text.NewCol(4, fmt.Sprintf("Background: %d", insight.Background), props.Text{Size: 8, Color: gray()}))
		m.AddRow(5,
			text.NewCol(4, fmt.Sprintf("Production: %d", insight.Production), props.Text{Size: 8, Color: gray()}),
			text.NewCol(4, fmt.Sprintf("Development: %d", insight.Development), props.Text{Size: 8, Color: gray()}),
			text.NewCol(4, fmt.Sprintf("Example/Test: %d", insight.ExampleTest), props.Text{Size: 8, Color: gray()}))
		m.AddRow(5,
			text.NewCol(6, fmt.Sprintf("Version coverage: %.0f%%", insight.VersionCoveragePct), props.Text{Size: 8, Color: gray()}),
			text.NewCol(6, fmt.Sprintf("Dependency-path coverage: %.0f%%", insight.PathCoveragePct), props.Text{Size: 8, Color: gray()}))
		if len(insight.PriorityCounts) > 0 {
			m.AddRow(5,
				text.NewCol(12, "Risk priority – "+priorityLine(insight.PriorityCounts), props.Text{Size: 8, Color: gray()}))
		}
	}

	// Accepted AI judgments – closed tokens only (risk rationale drivers/priority, cross-check source
	// names). No model prose ever reaches the PDF (the report path is LLM-free).
	if len(insight.RiskRationales) > 0 || len(insight.CorrelationNotes) > 0 {
		section(m, "AI analysis (accepted)")
		for _, rr := range insight.RiskRationales {
			m.AddRow(5, text.NewCol(12, fmt.Sprintf("AI risk rationale — %s: priority %d, drivers %s", rr.Subject, rr.Priority, strings.Join(rr.Drivers, ", ")), props.Text{Size: 8, Color: gray()}))
		}
		for _, cn := range insight.CorrelationNotes {
			m.AddRow(5, text.NewCol(12, fmt.Sprintf("Cross-check — %s: reported by [%s]; not reported by [%s]", cn.Subject, strings.Join(cn.Reporters, ", "), strings.Join(cn.Missing, ", ")), props.Text{Size: 8, Color: gray()}))
		}
	}

	// Executive summary – posture in one line + headline numbers.
	section(m, "Executive summary")
	m.AddAutoRow(text.NewCol(12, narrative.Posture(crit, high, len(open), insight), props.Text{Size: 10}))
	m.AddRow(5,
		text.NewCol(4, fmt.Sprintf("Open findings: %d", len(open)), props.Text{Size: 9, Style: fontstyle.Bold}),
		text.NewCol(4, fmt.Sprintf("Critical: %d", crit), props.Text{Size: 9, Style: fontstyle.Bold, Color: sevColor("critical")}),
		text.NewCol(4, fmt.Sprintf("High: %d", high), props.Text{Size: 9, Style: fontstyle.Bold, Color: sevColor("high")}))

	// Top remediation priorities – what to fix first.
	if len(open) > 0 {
		section(m, "Top remediation priorities")
		for i, f := range open {
			if i >= 5 {
				break
			}
			label := f.Title
			if f.KEV {
				label += "  [KEV]"
			}
			// An auto row grows with the wrapped title, so a multi-line item never runs
			// into the next item or the following section.
			m.AddAutoRow(
				text.NewCol(1, fmt.Sprintf("%d.", i+1), props.Text{Size: 9}),
				text.NewCol(2, string(f.Severity), props.Text{Size: 9, Style: fontstyle.Bold, Color: sevColor(f.Severity)}),
				text.NewCol(9, measure.fit(label, 9, 9), props.Text{Size: 9}))
		}
	}

	// Scope.
	section(m, "Scope")
	if len(eng.Scope.InScope) == 0 {
		m.AddRow(5, text.NewCol(12, "  (no in-scope targets recorded)", props.Text{Size: 9, Color: gray()}))
	}
	for _, t := range eng.Scope.InScope {
		measure.addField(m, "  in   "+string(t.Kind)+"   "+t.Value, 12, 5, props.Text{Size: 9})
	}
	for _, t := range eng.Scope.OutOfScope {
		measure.addField(m, "  out  "+string(t.Kind)+"   "+t.Value, 12, 5, props.Text{Size: 9, Color: gray()})
	}
	m.AddRow(5, text.NewCol(12, "Authorization window: "+narrative.AuthorizationWindow(eng), props.Text{Size: 9, Color: gray()}))

	section(m, "Methodology")
	for _, paragraph := range narrative.Methodology(findings, insight) {
		m.AddAutoRow(text.NewCol(12, paragraph, props.Text{Size: 8, Color: gray()}))
	}

	// Severity summary. The table keeps every current record, including closed
	// ones, so the disposition history stays reconcilable next to the open-only
	// executive summary; the label and note say which population is counted.
	section(m, "Findings by severity (including closed findings)")
	m.AddAutoRow(text.NewCol(12,
		"Includes closed findings (remediated or false positive) and excludes first-party historical advisories. The executive summary counts open findings only.",
		props.Text{Size: 8, Color: gray()}))
	counts := severityCounts(current)
	if len(counts) == 0 {
		m.AddRow(5, text.NewCol(12, "No current findings are included in this report.", props.Text{Size: 9, Color: gray()}))
	}
	for _, c := range counts {
		m.AddRow(5,
			text.NewCol(3, c.sev, props.Text{Size: 9, Style: fontstyle.Bold, Color: sevColor(shared.Severity(c.sev))}),
			text.NewCol(9, fmt.Sprintf("%d", c.n), props.Text{Size: 9}))
	}

	// Findings detail.
	addFindingTable(m, measure, current)
	for _, f := range current {
		if reason := insight.UndecidedReachability[f.ID.String()]; reason != "" {
			m.AddAutoRow(text.NewCol(12, f.ID.String()+": "+reason, props.Text{Size: 8, Color: gray()}))
		}
	}

	// First-party historical advisories – informational, clearly separated. These
	// are matched against the project's own unversioned modules and cannot be
	// confirmed; they are NOT remediation items.
	if len(historical) > 0 {
		section(m, fmt.Sprintf("First-party historical advisories (%d) – informational", len(historical)))
		m.AddRow(6, text.NewCol(12,
			"These records concern the project's own modules without a resolvable version. Current risk counts exclude them.",
			props.Text{Size: 8, Color: gray()}))
		for _, f := range historical {
			m.AddAutoRow(text.NewCol(12, "  "+f.ID.String()+"  "+f.Title, props.Text{Size: 8, Color: gray()}))
		}
	}

	addComplianceMapping(m, narrative.ComplianceSection(current))

	if insight.HasScan {
		// License summary.
		sectionWithFirstValue(m, "License summary",
			text.NewCol(6, fmt.Sprintf("Coverage: %.0f%%", insight.LicensePct), props.Text{Size: 9, Style: fontstyle.Bold}),
			text.NewCol(3, fmt.Sprintf("Detected: %d", insight.LicenseDetected), props.Text{Size: 9, Color: gray()}),
			text.NewCol(3, fmt.Sprintf("Unknown: %d", insight.LicenseUnknown), props.Text{Size: 9, Color: gray()}))

		// Required-engine coverage is distinct from dependency resolution confidence.
		coverage := reportEngineCoverage(insight)
		sectionWithFirstValue(m, "Scan completeness", text.NewCol(12, fmt.Sprintf("Required-engine coverage: %s (%d/%d completed).", coverage.Status, coverage.Completed, coverage.Required), props.Text{Size: 9, Style: fontstyle.Bold}))
		if insight.ExecutionMode != "" {
			m.AddAutoRow(text.NewCol(12, "Current execution mode: "+insight.ExecutionMode+".", props.Text{Size: 8, Color: gray()}))
		}
		if insight.IncludesPreviousResults {
			m.AddAutoRow(text.NewCol(12, "This report includes retained findings from a previous result. Required-engine coverage applies only to the current execution and does not establish whole-assessment coverage.", props.Text{Size: 8, Color: gray()}))
		}
		if len(insight.CoverageWarnings) == 0 {
			if insight.CompletenessNote != "" {
				m.AddAutoRow(text.NewCol(12, insight.CompletenessNote, props.Text{Size: 9, Color: gray()}))
			}
		} else if err := addCoverageNotes(m, append([]string{insight.CompletenessNote}, insight.CoverageWarnings...)); err != nil {
			return nil, err
		}
		if outcomes := reportEngineOutcomes(insight.EngineOutcomes); len(outcomes) > 0 {
			m.AddRow(5,
				text.NewCol(3, "ENGINE", hdr()),
				text.NewCol(3, "EXECUTION", hdr()),
				text.NewCol(3, "COVERAGE", hdr()),
				text.NewCol(3, "REASON", hdr()))
			for _, outcome := range outcomes {
				m.AddRow(5,
					text.NewCol(3, outcome.Engine, props.Text{Size: 8}),
					text.NewCol(3, string(outcome.Execution), props.Text{Size: 8}),
					text.NewCol(3, string(outcome.Coverage), props.Text{Size: 8}),
					text.NewCol(3, string(outcome.Reason), props.Text{Size: 8, Color: gray()}))
			}
		}
	}

	if insight.HasScan || insight.EvidenceCount > 0 {
		sectionWithFirstValue(m, "Evidence integrity", text.NewCol(12, evidenceStatus(insight), props.Text{Size: 9, Style: fontstyle.Bold}))
		m.AddRow(5, text.NewCol(12, fmt.Sprintf("Evidence entries: %d", insight.EvidenceCount), props.Text{Size: 8, Color: gray()}))
		if insight.EvidenceHead != "" {
			m.AddRow(5, text.NewCol(12, "Chain head (sha256): "+insight.EvidenceHead, props.Text{Size: 8, Color: gray()}))
		}
		if insight.EvidenceAttested {
			m.AddRow(5, text.NewCol(12, "Origin attested (ed25519) by key "+insight.EvidenceKeyID+" – proves origin, not just integrity.", props.Text{Size: 8, Color: gray()}))
		}
	}

	if insight.HasScan {
		// Reproducibility.
		if inputs := narrative.Reproducibility(insight); len(inputs) > 0 {
			sectionWithFirstValue(m, "Reproducibility", text.NewCol(12, inputs[0], props.Text{Size: 9, Style: fontstyle.Bold}))
			for _, line := range inputs[1:] {
				m.AddAutoRow(text.NewCol(12, line, props.Text{Size: 8, Color: gray()}))
			}
		}
		if insight.GrypeDBVersion != "" {
			m.AddRow(5, text.NewCol(12, "Grype DB: "+insight.GrypeDBVersion, props.Text{Size: 8, Color: gray()}))
		}
		if insight.VulnDBSnapshot != "" {
			m.AddRow(5, text.NewCol(12, "Vuln DB snapshot: "+insight.VulnDBSnapshot, props.Text{Size: 8, Color: gray()}))
		}
	}

	addDASTPhases(m, insight)

	// Footer / provenance note.
	section(m, "")
	m.AddRow(10, text.NewCol(12,
		"Templated from stored data – no AI is in the report path. "+
			"The delivered PDF is sealed with a SHA-256 returned at download.",
		props.Text{Size: 7, Align: align.Center, Color: gray()}))

	doc, err := m.Generate()
	if err != nil {
		return nil, fmt.Errorf("generate pdf: %w", err)
	}
	return pinModDate(doc.GetBytes()), nil
}

var (
	creationDateRe = regexp.MustCompile(`/CreationDate \((D:[^)]*)\)`)
	modDateRe      = regexp.MustCompile(`/ModDate \(D:[^)]*\)`)
	nonBMP         = regexp.MustCompile(`[\x{10000}-\x{10ffff}]`)
)

// gofpdf embeds a two-byte character map. Keep supplementary code points identifiable in
// PDF text while leaving the original filename intact in storage and other formats.
func pdfCoverageText(s string) string {
	return nonBMP.ReplaceAllStringFunc(s, func(ch string) string {
		r, _ := utf8.DecodeRuneInString(ch)
		return fmt.Sprintf(`\U%08x`, r)
	})
}

// addCoverageNotes lays out individual lines so a long path can wrap within the margins and a
// long warning can continue on the next page. The font and units match the PDF renderer.
func addCoverageNotes(m core.Maroto, notes []string) error {
	const size = 9
	cfg := m.GetCurrentConfig()
	width := cfg.Dimensions.Width - cfg.Margins.Left - cfg.Margins.Right
	font := gofpdf.New("P", "mm", "A4", "")
	font.AddUTF8FontFromBytes(reportFontFamily, "", reportRegularFont)
	font.SetFont(reportFontFamily, "", size)
	if err := font.Error(); err != nil {
		return fmt.Errorf("measure coverage text: %w", err)
	}
	style := props.Text{Size: size, Color: gray()}
	for _, note := range notes {
		start, lastSpace := 0, -1
		var used float64
		for i := 0; i < len(note); {
			ch, n := utf8.DecodeRuneInString(note[i:])
			glyphWidth := font.GetStringWidth(pdfText(note[i : i+n]))
			if ch == '\n' || (i > start && used+glyphWidth > width) {
				end := i
				if ch != '\n' && lastSpace > start {
					end = lastSpace
				}
				m.AddAutoRow(text.NewCol(12, note[start:end], style))
				i = end
				if i < len(note) && (note[i] == ' ' || note[i] == '\n') {
					i++
				}
				start, lastSpace, used = i, -1, 0
				continue
			}
			if ch == ' ' {
				lastSpace = i
			}
			used += glyphWidth
			i += n
		}
		if start < len(note) {
			m.AddAutoRow(text.NewCol(12, note[start:], style))
		}
	}
	return nil
}

// columnMeasurer measures text in the report fonts so a token wider than its column
// can be split at the column edge. maroto wraps only at spaces, so an unbroken reference such
// as a long URL or package path would otherwise run past the page edge.
type columnMeasurer struct {
	pdf     *gofpdf.Fpdf
	content float64
}

func newColumnMeasurer(m core.Maroto) (*columnMeasurer, error) {
	cfg := m.GetCurrentConfig()
	pdf := gofpdf.New("P", "mm", "A4", "")
	pdf.AddUTF8FontFromBytes(reportFontFamily, "", reportRegularFont)
	pdf.AddUTF8FontFromBytes(reportFontFamily, string(fontstyle.Bold), reportBoldFont)
	if err := pdf.Error(); err != nil {
		return nil, fmt.Errorf("load PDF measuring font: %w", err)
	}
	return &columnMeasurer{pdf: pdf, content: cfg.Dimensions.Width - cfg.Margins.Left - cfg.Margins.Right}, nil
}

// fit returns s with every space-separated word that is wider than a cols-of-12 column split
// into pieces that each fit, joined by single spaces. Each piece except the last fills the
// column up to the next glyph, so maroto places every inserted space at a line end: the text
// gains line breaks only, and no character is dropped or replaced except white space the font
// lacks. Words that already fit are left unchanged.
func (c *columnMeasurer) fit(s string, cols int, size float64) string {
	return c.fitInset(s, cols, size, 0)
}

// fitInset is fit for a column whose text keeps inset millimetres clear of its right edge.
// It must match the Right padding passed to maroto for that column, so a split word and
// maroto's own wrapping agree on the usable width.
func (c *columnMeasurer) fitInset(s string, cols int, size, inset float64) string {
	return c.fitStyle(s, cols, size, inset, fontstyle.Normal)
}

func (c *columnMeasurer) fitStyle(s string, cols int, size, inset float64, style fontstyle.Type) string {
	s = plainSpaces(s)
	c.pdf.SetFont(reportFontFamily, string(style), size)
	width := c.content*float64(cols)/12 - inset
	words := strings.Split(s, " ")
	changed := false
	for i, word := range words {
		if word == "" || c.pdf.GetStringWidth(pdfText(word)) <= width {
			continue
		}
		words[i] = strings.Join(c.splitWord(word, width), " ")
		changed = true
	}
	if !changed {
		return s
	}
	return strings.Join(words, " ")
}

// splitWord breaks word greedily by rune into pieces no wider than width. A piece always holds
// at least one rune, so a single glyph wider than the column still advances.
func (c *columnMeasurer) splitWord(word string, width float64) []string {
	var pieces []string
	// Accumulate glyph units once per rune and convert as gofpdf.GetStringWidth
	// does, without rescanning every prefix of an unbroken value.
	_, size := c.pdf.GetFontSize()
	start, used := 0, 0
	for i, ch := range word {
		units := c.pdf.GetStringSymbolWidth(pdfText(string(ch)))
		if i > start && float64(used+units)*size/1000 > width {
			pieces = append(pieces, word[start:i])
			start, used = i, 0
		}
		used += units
	}
	return append(pieces, word[start:])
}

// pinModDate copies the pinned /CreationDate onto /ModDate. maroto v2 only exposes
// WithCreationDate; the underlying gofpdf fills /ModDate with the wall clock, which
// would make the bytes – and thus the SHA-256 seal – non-reproducible from the same
// stored data. Both dates share gofpdf's fixed format, so this is a same-length
// rewrite that keeps the xref byte offsets valid.
func pinModDate(pdf []byte) []byte {
	m := creationDateRe.FindSubmatch(pdf)
	if m == nil {
		return pdf
	}
	return modDateRe.ReplaceAll(pdf, []byte("/ModDate ("+string(m[1])+")"))
}

// section adds vertical space and a bold section header (skipped when empty).
func section(m core.Maroto, title string) {
	m.AddRows(sectionRows(title)...)
}

func sectionRows(title string) []core.Row {
	rows := []core.Row{text.NewRow(4, "")}
	if title != "" {
		rows = append(rows, text.NewRow(7, title, props.Text{Size: 12, Style: fontstyle.Bold}))
	}
	return rows
}

func sectionWithFirstValue(m core.Maroto, title string, cols ...core.Col) {
	m.AddRows(sectionStart{Row: row.New().Add(cols...), prefix: sectionRows(title)})
}

// addField lets Maroto break a field across pages. A row is indivisible, so
// emit a row per line and keep adjacent columns on the first line only.
func (c *columnMeasurer) addField(m core.Maroto, value string, cols int, singleHeight float64, style props.Text, adjacent ...core.Col) {
	fitted := c.fitStyle(value, cols, style.Size, 0, style.Style)
	width := c.content * float64(cols) / 12
	// Preserve spacing and fixed heights for single-line fields.
	if c.pdf.GetStringWidth(pdfText(fitted)) <= width {
		m.AddRows(row.New(singleHeight).Add(text.NewCol(cols, fitted, style)).Add(adjacent...))
		return
	}

	var line strings.Builder
	var used float64
	space := c.pdf.GetStringWidth(" ")
	for word := range strings.SplitSeq(fitted, " ") {
		if word == "" {
			continue
		}
		w := c.pdf.GetStringWidth(pdfText(word))
		if line.Len() > 0 && used+space+w > width {
			m.AddRows(row.New().Add(text.NewCol(cols, line.String(), style)).Add(adjacent...))
			adjacent = nil
			line.Reset()
			used = 0
		}
		if line.Len() > 0 {
			line.WriteByte(' ')
			used += space
		}
		line.WriteString(word)
		used += w
	}
	style.Bottom = 1
	m.AddRows(row.New().Add(text.NewCol(cols, line.String(), style)).Add(adjacent...))
}

// sectionStart gives Maroto one height to paginate while rendering each row at
// its own position. Later section rows can still break across pages normally.
type sectionStart struct {
	core.Row
	prefix []core.Row
}

func (s sectionStart) SetConfig(cfg *entity.Config) {
	for _, r := range s.prefix {
		r.SetConfig(cfg)
	}
	s.Row.SetConfig(cfg)
}

func (s sectionStart) GetHeight(provider core.Provider, cell *entity.Cell) float64 {
	height := sectionValueHeight(s.Row.GetHeight(provider, cell))
	for _, r := range s.prefix {
		height += r.GetHeight(provider, cell)
	}
	return height
}

func (s sectionStart) Render(provider core.Provider, cell entity.Cell) {
	for _, r := range s.prefix {
		r.Render(provider, cell)
		cell.Y += r.GetHeight(provider, &cell)
	}
	s.Row.Render(provider, cell)
	valueHeight := s.Row.GetHeight(provider, &cell)
	provider.CreateRow(sectionValueHeight(valueHeight) - valueHeight)
}

func sectionValueHeight(textHeight float64) float64 {
	// Keep the 5 mm single-line spacing and leave clearance below wrapped text.
	return max(5, textHeight+0.5)
}

func (s sectionStart) GetStructure() *node.Node[core.Structure] {
	group := node.New(core.Structure{Type: "section start"})
	for _, r := range s.prefix {
		group.AddNext(r.GetStructure())
	}
	group.AddNext(s.Row.GetStructure())
	return group
}

// addDASTPhases prints the recorded DAST phases with the same lines and rows as the HTML and DOCX
// reports. It adds nothing when no phase record is stored.
func addDASTPhases(m core.Maroto, insight ports.ReportInsight) {
	lines, rows := narrative.DASTPhases(insight)
	if len(rows) == 0 {
		return
	}
	section(m, "Recorded DAST phases")
	for _, line := range lines {
		m.AddAutoRow(text.NewCol(12, line, props.Text{Size: 8, Color: gray()}))
	}
	widths := []int{3, 1, 1, 2, 1, 1, 1, 1, 1}
	labels := []string{"RECORD", "PHASE", "STATE", "REASON", "REQUESTS", "PREP/CHK", "POINTS", "SKIPPED", "PROOFS"}
	header := make([]core.Col, len(labels))
	for i, label := range labels {
		header[i] = text.NewCol(widths[i], label, hdr())
	}
	m.AddRow(5, header...)
	for _, row := range rows {
		cols := make([]core.Col, len(row))
		for i, value := range row {
			cols[i] = text.NewCol(widths[i], value, props.Text{Size: 7})
		}
		m.AddAutoRow(cols...)
	}
}

func hdr() props.Text {
	return props.Text{Size: 7, Style: fontstyle.Bold, Color: gray()}
}

func gray() *props.Color { return &props.Color{Red: 110, Green: 116, Blue: 130} }

func sevColor(s shared.Severity) *props.Color {
	// Severity words sit on the plain white page. These match the web
	// light-theme severity *text* tokens in web/src/index.css
	// (--color-criticaltext .. --color-lowtext), which were tuned to clear
	// WCAG AA (4.5:1) on light backgrounds; the previous saturated colors
	// measured 1.6-4.0:1. Keep the two palettes in sync.
	switch s {
	case shared.SeverityCritical:
		return &props.Color{Red: 0xc0, Green: 0x24, Blue: 0x3c} // #c0243c
	case shared.SeverityHigh:
		return &props.Color{Red: 0xa9, Green: 0x4a, Blue: 0x15} // #a94a15
	case shared.SeverityMedium:
		return &props.Color{Red: 0x8e, Green: 0x5d, Blue: 0x0b} // #8e5d0b
	case shared.SeverityLow:
		return &props.Color{Red: 0x17, Green: 0x5c, Blue: 0xd3} // #175cd3
	default:
		return gray()
	}
}

type sevCount struct {
	sev string
	n   int
}

// priorityLine renders the priority distribution deterministically (P1..P5).
func priorityLine(counts map[int]int) string {
	parts := make([]string, 0, 5)
	for p := 1; p <= 5; p++ {
		if n, ok := counts[p]; ok && n > 0 {
			parts = append(parts, fmt.Sprintf("P%d: %d", p, n))
		}
	}
	if len(parts) == 0 {
		return "none"
	}
	return strings.Join(parts, "   ")
}

// severityOf counts findings of a given severity.
func severityOf(findings []finding.Finding, sev shared.Severity) int {
	n := 0
	for _, f := range findings {
		if f.Severity == sev {
			n++
		}
	}
	return n
}

func reportEngineCoverage(insight ports.ReportInsight) scanrun.EngineCoverage {
	canonical, err := scanrun.CanonicalEngineOutcomes(insight.EngineOutcomes)
	if err != nil {
		return scanrun.EngineCoverage{Status: scanrun.CoverageUnknown}
	}
	return scanrun.ComputeEngineCoverage(canonical)
}

func reportEngineOutcomes(outcomes []scanrun.EngineOutcome) []scanrun.EngineOutcome {
	if len(outcomes) == 0 || len(outcomes) > 64 {
		return nil
	}
	canonical, err := scanrun.CanonicalEngineOutcomes(outcomes)
	if err != nil {
		return nil
	}
	return canonical
}

func confidenceWord(insight ports.ReportInsight) string {
	if !insight.HasScan {
		return "n/a"
	}
	if insight.Confident {
		return "high"
	}
	return "partial"
}

// severityCounts returns the non-zero severity tallies in fixed display order
// (deterministic – never map iteration order). Any non-standard severity is
// bucketed as unknown.
func severityCounts(findings []finding.Finding) []sevCount {
	order := []shared.Severity{
		shared.SeverityCritical, shared.SeverityHigh, shared.SeverityMedium,
		shared.SeverityLow, shared.SeverityInfo, shared.SeverityUnknown,
	}
	n := map[shared.Severity]int{}
	for _, f := range findings {
		switch f.Severity {
		case shared.SeverityCritical, shared.SeverityHigh, shared.SeverityMedium, shared.SeverityLow, shared.SeverityInfo:
			n[f.Severity]++
		default:
			n[shared.SeverityUnknown]++
		}
	}
	out := make([]sevCount, 0, len(order))
	for _, s := range order {
		if n[s] > 0 {
			out = append(out, sevCount{string(s), n[s]})
		}
	}
	return out
}

func statusText(s finding.Status) string {
	if s == "" {
		return "open"
	}
	out := []rune(string(s))
	for i, r := range out {
		if r == '_' {
			out[i] = ' '
		}
	}
	return string(out)
}

func nonEmpty(s, fallback string) string {
	if s == "" {
		return fallback
	}
	return s
}

// evidenceStatus states the stored custody verdict. A failed verdict is reported as FAILED at
// every record count, so a broken or unverified empty ledger never reads as "no evidence".
func evidenceStatus(insight ports.ReportInsight) string {
	switch {
	case !insight.EvidenceIntact:
		return "FAILED – evidence chain broken"
	case insight.EvidenceCount == 0:
		return "no evidence recorded"
	default:
		return "VERIFIED – evidence chain intact"
	}
}
