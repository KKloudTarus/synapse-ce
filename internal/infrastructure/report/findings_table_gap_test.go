package report

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/johnfercher/maroto/v2"

	"github.com/KKloudTarus/synapse-ce/internal/domain/finding"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

// gapFixture builds rows whose title lines fill the column. Short words let
// maroto end a line within a glyph or two of the usable width, which is where a
// title without a reserved gap runs into the status text.
func gapFixture() []finding.Finding {
	words := []string{"a", "bc", "def", "x", "yz"}
	var findings []finding.Finding
	for i := range 24 {
		var b strings.Builder
		b.WriteString("Runtime-confirmed:")
		for j := 0; j < 40+i; j++ {
			b.WriteString(" ")
			b.WriteString(words[(i+j)%len(words)])
		}
		b.WriteString(" ssti-arithmetic")
		findings = append(findings, finding.Finding{
			ID:        shared.ID(fmt.Sprintf("DAST-%02d", i)),
			Title:     b.String(),
			Severity:  shared.SeverityHigh,
			Status:    finding.StatusOpen,
			RiskScore: float64(90-i) / 10,
		})
	}
	findings = append(findings,
		finding.Finding{ID: "DAST-90", Title: "Runtime-confirmed: xss-reflected", Severity: shared.SeverityMedium, Status: finding.StatusOpen, RiskScore: 5},
		finding.Finding{ID: "DAST-91", Title: "Advisory https://example.test/advisories/" + strings.Repeat("a1B2c3D4", 20), Severity: shared.SeverityMedium, Status: finding.StatusOpen, RiskScore: 4.9},
		finding.Finding{ID: "DAST-92", Title: strings.Repeat("安全漏洞依赖包", 30), Severity: shared.SeverityLow, Status: finding.StatusOpen, RiskScore: 4.8},
	)
	return findings
}

func TestFindingTitlesKeepAGapBeforeTheStatusColumn(t *testing.T) {
	findings := gapFixture()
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
	titleLeft, statusLeft := colStart(2), colStart(8)
	const minGap = 5.67 // 2 mm, stated here so that a smaller gap in the code fails

	runs := pdfPlacedRuns(t, pdf)
	measure.pdf.SetFont(reportFontFamily, "", 8)
	lines, statuses := 0, 0
	tightest := statusLeft
	for _, r := range runs {
		if r.size != 8 {
			continue
		}
		switch {
		case r.text == "open" && r.x > statusLeft-0.05 && r.x < statusLeft+0.05:
			statuses++
		case r.x > titleLeft-0.05 && r.x < titleLeft+0.05:
			lines++
			right := r.x + measure.pdf.GetStringWidth(r.text)*ptPerMM
			gap := statusLeft - right
			if gap < tightest {
				tightest = gap
			}
			if gap < minGap-0.05 {
				t.Errorf("title line %q on page %d ends %.2fpt before the status column, want at least %.2fpt", r.text, r.page, gap, minGap)
			}
		}
	}
	if statuses != len(findings) {
		t.Fatalf("found %d status cells at the status column, want %d", statuses, len(findings))
	}
	if lines < 2*len(findings) {
		t.Fatalf("found %d title lines, want multi-line titles (at least %d)", lines, 2*len(findings))
	}
	// The fixture must actually reach the reserved gap, or the check above proves nothing.
	if tightest > minGap+3 {
		t.Fatalf("tightest title line leaves %.2fpt, fixture never fills the column", tightest)
	}

	var all strings.Builder
	for _, r := range runs {
		if !otherCell.MatchString(r.text) {
			all.WriteString(strings.ReplaceAll(r.text, " ", ""))
		}
	}
	recovered := all.String()
	for _, f := range findings {
		want := f.ID.String() + "–" + strings.ReplaceAll(f.Title, " ", "")
		if !strings.Contains(recovered, want) {
			t.Errorf("title for %s was not recovered intact", f.ID)
		}
	}
	assertFirstFindingWithHeader(t, runs, findings[0].ID.String())
}

func assertFirstFindingWithHeader(t *testing.T, runs []pdfPlacedRun, firstID string) {
	t.Helper()
	header, first := 0, 0
	for _, r := range runs {
		if header == 0 && r.text == "Findings" && r.size == 12 {
			header = r.page
		}
		if first == 0 && strings.HasPrefix(r.text, firstID+" ") && r.size == 8 {
			first = r.page
		}
	}
	if header == 0 || first == 0 {
		t.Fatalf("header page %d, first row page %d: both must be found", header, first)
	}
	if header != first {
		t.Fatalf("Findings header is on page %d but the first row %s is on page %d", header, firstID, first)
	}
}

func TestFitInsetReservesTheGapForSplitWords(t *testing.T) {
	cfg, err := documentConfig(time.Unix(0, 0))
	if err != nil {
		t.Fatal(err)
	}
	measure, err := newColumnMeasurer(maroto.New(cfg))
	if err != nil {
		t.Fatal(err)
	}
	reference := "https://example.test/" + strings.Repeat("a1B2c3D4", 17)
	got := measure.fitInset("ID – "+reference, 6, 8, findingTitleGap)
	if strings.ReplaceAll(got, " ", "") != strings.ReplaceAll("ID – "+reference, " ", "") {
		t.Fatalf("fitInset lost or changed characters: %q", got)
	}
	usable := measure.content*6/12 - findingTitleGap
	measure.pdf.SetFont(reportFontFamily, "", 8)
	for _, piece := range strings.Split(got, " ") {
		if w := measure.pdf.GetStringWidth(piece); w > usable {
			t.Fatalf("piece %q is %.2fmm wide, usable width is %.2fmm", piece, w, usable)
		}
	}
	if plain := measure.fit("ID – "+reference, 6, 8); plain == got {
		t.Fatal("fitInset with a gap split the same as fit without one")
	}
}
