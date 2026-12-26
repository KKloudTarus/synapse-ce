package report

import (
	"context"
	"fmt"
	"sort"
	"testing"
	"time"

	"github.com/johnfercher/maroto/v2"

	"github.com/KKloudTarus/synapse-ce/internal/domain/finding"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

// TestFindingRowsAreSeparatedFromWrappedTitles renders findings whose titles alternate
// between one line and three wrapped lines, then reads the baselines of the title column.
// The step from one finding's last line to the next finding's first line must exceed the
// line pitch inside a wrapped title by a visible margin; before the row gap both were 8 pt.
func TestFindingRowsAreSeparatedFromWrappedTitles(t *testing.T) {
	const long = "Prototype pollution in the request body parser lets a remote caller overwrite object defaults and reach the template renderer with attacker controlled values"
	var findings []finding.Finding
	for i := range 9 {
		title := "short title"
		if i%2 == 0 {
			title = long
		}
		findings = append(findings, finding.Finding{
			ID:        shared.ID(fmt.Sprintf("F-%d", i)),
			Title:     title,
			Severity:  shared.SeverityHigh,
			Status:    finding.StatusOpen,
			RiskScore: float64(9 - i),
		})
	}
	at := time.Date(2026, 12, 22, 9, 0, 0, 0, time.UTC)
	pdf, err := NewRenderer().Render(context.Background(), sampleEngagement(), findings, ports.ReportInsight{}, at, "v1")
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := documentConfig(at)
	if err != nil {
		t.Fatal(err)
	}
	measure, err := newColumnMeasurer(maroto.New(cfg))
	if err != nil {
		t.Fatal(err)
	}
	const ptPerMM = 72 / 25.4
	colStart := func(col int) float64 {
		return (cfg.Margins.Left + measure.content*float64(col)/12) * ptPerMM
	}

	// One entry per title-column line, in reading order; rowStart marks a finding's first
	// line, recognised by the severity cell printed on the same baseline.
	type line struct {
		page     int
		y        float64
		rowStart bool
	}
	severityAt := map[[2]float64]bool{}
	var lines []line
	for _, r := range pdfPlacedRuns(t, pdf) {
		if r.size != 8 {
			continue
		}
		switch {
		case r.text == "high" && r.x > colStart(0)-0.05 && r.x < colStart(0)+0.05:
			severityAt[[2]float64{float64(r.page), r.y}] = true
		case r.x > colStart(2)-0.05 && r.x < colStart(2)+0.05:
			lines = append(lines, line{page: r.page, y: r.y})
		}
	}
	for i := range lines {
		lines[i].rowStart = severityAt[[2]float64{float64(lines[i].page), lines[i].y}]
	}
	// PDF y grows upwards, so reading order is page ascending, y descending.
	sort.SliceStable(lines, func(i, j int) bool {
		if lines[i].page != lines[j].page {
			return lines[i].page < lines[j].page
		}
		return lines[i].y > lines[j].y
	})

	starts := 0
	var inside, between []float64
	for i, l := range lines {
		if l.rowStart {
			starts++
		}
		if i == 0 || lines[i-1].page != l.page {
			continue
		}
		step := lines[i-1].y - l.y
		if l.rowStart {
			between = append(between, step)
		} else {
			inside = append(inside, step)
		}
	}
	if starts != len(findings) {
		t.Fatalf("found %d finding rows in the title column, want %d", starts, len(findings))
	}
	if len(inside) == 0 || len(between) == 0 {
		t.Fatalf("need wrapped and consecutive rows to compare: %d inside steps, %d between steps", len(inside), len(between))
	}
	maxInside := 0.0
	for _, s := range inside {
		maxInside = max(maxInside, s)
	}
	// 1.5 mm is about 4.25 pt; demand at least 3 pt more than a line step so a smaller gap fails.
	const minExtra = 3.0
	for _, s := range between {
		if s < maxInside+minExtra {
			t.Fatalf("step between findings is %.2f pt, line step inside a title is %.2f pt; want at least %.2f pt more", s, maxInside, minExtra)
		}
	}
}
