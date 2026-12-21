package report

import (
	"bytes"
	"context"
	"fmt"
	"math"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/johnfercher/maroto/v2"
	"github.com/johnfercher/maroto/v2/pkg/components/text"

	"github.com/KKloudTarus/synapse-ce/internal/domain/finding"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

func TestFindingTableRepeatsLabelsOnlyOnDetailPages(t *testing.T) {
	at := time.Date(2026, 6, 20, 12, 0, 0, 0, time.UTC)
	for _, count := range []int{0, 1, 50, 500, 1001} {
		t.Run(fmt.Sprint(count), func(t *testing.T) {
			findings := findingTableFixture(count)
			insight := ports.ReportInsight{HasScan: true, EvidenceIntact: true}
			render := func() []byte {
				t.Helper()
				pdf, err := NewRenderer().Render(context.Background(), sampleEngagement(), findings, insight, at, "v1")
				if err != nil {
					t.Fatal(err)
				}
				return pdf
			}
			pdf := render()
			if !bytes.Equal(pdf, render()) {
				t.Fatal("repeat PDF export changed with fixed inputs")
			}
			pages := assertFindingTableLayout(t, pdf, at, findings)
			if count == 1 && len(pages) != 1 {
				t.Errorf("single finding covers table pages %v, want one", pages)
			}
			if count >= 50 && len(pages) < 2 {
				t.Errorf("%d findings cover table pages %v, want a continuation", count, pages)
			}
		})
	}
}

// TestFindingTableKeepsLongTitleReportsInPageOrder sweeps report sizes whose
// wrapped titles make the label row and first detail row end exactly at the
// page-break threshold, where float rounding can split a page early.
func TestFindingTableKeepsLongTitleReportsInPageOrder(t *testing.T) {
	at := time.Date(2026, 6, 20, 12, 0, 0, 0, time.UTC)
	insight := ports.ReportInsight{HasScan: true, EvidenceIntact: true}
	for count := 40; count <= 60; count++ {
		t.Run(fmt.Sprint(count), func(t *testing.T) {
			findings := findingTableFixture(count)
			for i := range findings {
				findings[i].Title = fmt.Sprintf("Item%04d ", i) + strings.Repeat("wrapped title words ", 3+i%17) + "End"
			}
			pdf, err := NewRenderer().Render(context.Background(), sampleEngagement(), findings, insight, at, "v1")
			if err != nil {
				t.Fatal(err)
			}
			assertFindingTableLayout(t, pdf, at, findings)
		})
	}
}

// TestFindingTableKeepsLabelsWithTheNextRowAtPageBreaks moves the table down the
// page in small steps, so the page break falls before the first row, inside the
// wrapped second row, and at every point in between.
func TestFindingTableKeepsLabelsWithTheNextRowAtPageBreaks(t *testing.T) {
	at := time.Unix(0, 0).UTC()
	cfg, err := documentConfig(at)
	if err != nil {
		t.Fatal(err)
	}
	usable := cfg.Dimensions.Height - cfg.Margins.Top - cfg.Margins.Bottom
	findings := findingTableFixture(12)[10:] // A short row, then a wrapped one.
	layouts := map[string]bool{}
	for filler := usable - 50; filler < usable; filler += 0.5 {
		m := maroto.New(cfg)
		measure, err := newColumnMeasurer(m)
		if err != nil {
			t.Fatal(err)
		}
		m.AddRows(text.NewRow(filler, "Previous page content"))
		addFindingTable(m, measure, findings)
		m.AddRows(text.NewRow(usable, "Later section"))
		doc, err := m.Generate()
		if err != nil {
			t.Fatal(err)
		}
		layouts[fmt.Sprint(assertFindingTableLayout(t, doc.GetBytes(), at, findings))] = true
		if t.Failed() {
			t.Fatalf("layout failed with %.1fmm before the table", filler)
		}
	}
	// The table starts on the first page, splits across both, or moves whole.
	for _, want := range []string{"[1]", "[1 2]", "[2]"} {
		if !layouts[want] {
			t.Errorf("no step produced table pages %s; got %v", want, layouts)
		}
	}
}

func findingTableFixture(count int) []finding.Finding {
	findings := make([]finding.Finding, count)
	for i := range findings {
		title := fmt.Sprintf("Item%04d", i)
		if i%11 == 0 {
			title += " " + strings.Repeat("wrapped title ", 8) + fmt.Sprintf("End%04d", i)
		}
		findings[i] = finding.Finding{
			ID: shared.ID(fmt.Sprintf("FND-%04d", i)), Title: title, Kind: finding.KindManual,
			Severity:  []shared.Severity{shared.SeverityMedium, shared.SeverityHigh}[i%2],
			Status:    []finding.Status{finding.StatusConfirmed, finding.StatusOpen}[i%2],
			RiskScore: float64(i%100) / 10,
		}
	}
	return findings
}

// assertFindingTableLayout reads the page content streams and checks that each
// page with detail rows has exactly one label set directly above its first row,
// other pages have none, no text leaves the page body, and every row appears
// once in order with its values. It returns the pages that hold detail rows.
func assertFindingTableLayout(t *testing.T, pdf []byte, at time.Time, findings []finding.Finding) []int {
	t.Helper()
	cfg, err := documentConfig(at)
	if err != nil {
		t.Fatal(err)
	}
	const ptPerMM = 72 / 25.4
	content := cfg.Dimensions.Width - cfg.Margins.Left - cfg.Margins.Right
	colStart := func(col int) float64 { return (cfg.Margins.Left + content*float64(col)/12) * ptPerMM }
	near := func(a, b float64) bool { return math.Abs(a-b) < 0.05 }
	labelCols := map[string]int{"SEVERITY": 0, "FINDING": 2, "STATUS": 8, "RISK": 10}
	top := (cfg.Dimensions.Height - cfg.Margins.Top) * ptPerMM
	bottom := cfg.Margins.Bottom * ptPerMM

	runs := pdfPlacedRuns(t, pdf)
	for i := 1; i < len(runs); i++ {
		// Text runs down each page; a jump back up of half a page means a row or
		// section was drawn out of order on a page the layout already filled.
		if prev, r := runs[i-1], runs[i]; r.page == prev.page && r.y-prev.y > (top-bottom)/2 {
			t.Errorf("page %d text %q at %.2fpt is drawn after %q at %.2fpt", r.page, r.text, r.y, prev.text, prev.y)
		}
	}
	type rowStart struct {
		index int
		run   pdfPlacedRun
	}
	var starts []rowStart
	labels := map[int][]pdfPlacedRun{}
	for i, r := range runs {
		if r.y > top+0.05 || r.y < bottom-0.05 {
			t.Errorf("page %d text %q at %.2fpt is outside the page body", r.page, r.text, r.y)
		}
		if col, ok := labelCols[r.text]; ok && r.size == 7 && near(r.x, colStart(col)) {
			labels[r.page] = append(labels[r.page], r)
		}
		if r.size == 8 && near(r.x, colStart(2)) && strings.HasPrefix(r.text, "FND-") {
			starts = append(starts, rowStart{i, r})
		}
	}
	if len(starts) != len(findings) {
		t.Fatalf("got %d detail rows, want %d", len(starts), len(findings))
	}
	var pages []int
	var prevLine *pdfPlacedRun
	for n, s := range starts {
		f := findings[n]
		if n == 0 || s.run.page != starts[n-1].run.page {
			pages = append(pages, s.run.page)
			got := labels[s.run.page]
			if len(got) != len(labelCols) {
				t.Errorf("page %d has %d column labels, want %d", s.run.page, len(got), len(labelCols))
			}
			for _, l := range got {
				// One 6 mm label row just above the first row, leaving no room for other text between.
				if !near(l.y, got[0].y) || l.y-s.run.y < l.size-0.05 || l.y-s.run.y > 6*ptPerMM+s.run.size {
					t.Errorf("page %d label %s at %.2fpt is not directly above the first row at %.2fpt", l.page, l.text, l.y, s.run.y)
				}
			}
		}
		end := len(runs)
		if n+1 < len(starts) {
			end = starts[n+1].index
		}
		var title strings.Builder
		values := map[string]bool{}
		// The severity cell is shown just before the title, then status and risk.
		for _, r := range runs[s.index-1 : end] {
			if r.page != s.run.page {
				break
			}
			switch {
			case r.size != 8:
			case near(r.x, colStart(2)):
				title.WriteString(strings.ReplaceAll(r.text, " ", ""))
				// Title lines, within a row and across rows, never overlap.
				if prevLine != nil && prevLine.page == r.page && prevLine.y-r.y < r.size-0.05 {
					t.Errorf("page %d title lines %q and %q overlap", r.page, prevLine.text, r.text)
				}
				prevLine = &r
			case !near(r.y, s.run.y):
			case r.x < colStart(2)-0.05:
				values["severity "+r.text] = true
			case r.x > colStart(8)-0.05 && r.x < colStart(10)-0.05:
				values["status "+r.text] = true
			case r.x > colStart(10)-0.05:
				values["risk "+r.text] = true
			}
		}
		if want := strings.ReplaceAll(f.ID.String()+" – "+f.Title, " ", ""); title.String() != want {
			t.Errorf("row %d title reads %q, want %q", n, title.String(), want)
		}
		for _, want := range []string{"severity " + string(f.Severity), "status " + statusText(f.Status), "risk " + fmt.Sprintf("%.2f", f.RiskScore)} {
			if !values[want] {
				t.Errorf("row %s is missing %q, got %v", f.ID, want, values)
			}
		}
	}
	for page := range labels {
		if !slices.Contains(pages, page) {
			t.Errorf("page %d has column labels but no detail rows", page)
		}
	}
	return pages
}
