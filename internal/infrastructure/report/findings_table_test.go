package report

import (
	"bytes"
	"context"
	"fmt"
	"os/exec"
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
	pdftotext := findingTableTextTool(t)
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
			pages := assertFindingTableLayout(t, pdfWordPositions(t, pdftotext, pdf), findings)
			if count == 1 && len(pages) != 1 {
				t.Errorf("single finding covers %d table pages, want 1", len(pages))
			}
			if count >= 50 && len(pages) < 2 {
				t.Errorf("%d findings cover %d table pages, want a continuation", count, len(pages))
			}
		})
	}
}

func TestFindingTableStartsOnNextPageWhenFirstRowDoesNotFit(t *testing.T) {
	pdftotext := findingTableTextTool(t)
	cfg, err := documentConfig(time.Unix(0, 0).UTC())
	if err != nil {
		t.Fatal(err)
	}
	usable := cfg.Dimensions.Height - cfg.Margins.Top - cfg.Margins.Bottom
	m := maroto.New(cfg)
	measure, err := newColumnMeasurer(m)
	if err != nil {
		t.Fatal(err)
	}
	// Leave room for the title and labels, but not the wrapped first row.
	m.AddRows(text.NewRow(usable-18, "Previous page content"))
	findings := findingTableFixture(1)
	addFindingTable(m, measure, findings)
	m.AddRows(text.NewRow(usable, "Later section"))
	doc, err := m.Generate()
	if err != nil {
		t.Fatal(err)
	}
	words := pdfWordPositions(t, pdftotext, doc.GetBytes())
	pages := assertFindingTableLayout(t, words, findings)
	if !slices.Equal(pages, []int{2}) {
		t.Errorf("table pages = %v, want [2]", pages)
	}
	for _, marker := range []struct {
		word string
		page int
	}{{"Previous", 1}, {"Later", 3}} {
		position, found := wordPosition(words, marker.word)
		if !found || position.page != marker.page {
			t.Errorf("%q on page %d, want %d", marker.word, position.page, marker.page)
		}
	}
}

func findingTableTextTool(t *testing.T) string {
	t.Helper()
	path, err := exec.LookPath("pdftotext")
	if err != nil {
		t.Skip("pdftotext is not installed")
	}
	return path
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

func assertFindingTableLayout(t *testing.T, words []pdfWord, findings []finding.Finding) []int {
	t.Helper()
	labels := []struct {
		text        string
		left, right float64
	}{
		{"SEVERITY", 28, 118}, {"FINDING", 118, 388}, {"STATUS", 388, 477}, {"RISK", 477, 568},
	}
	byPage := make(map[int][]pdfWord)
	var detailPositions []pdfWord
	for _, word := range words {
		byPage[word.page] = append(byPage[word.page], word)
		if strings.HasPrefix(word.text, "FND-") {
			detailPositions = append(detailPositions, word)
		}
	}
	if len(detailPositions) != len(findings) {
		t.Fatalf("got %d detail IDs, want %d", len(detailPositions), len(findings))
	}
	var detailPages []int
	for i, id := range detailPositions {
		f := findings[i]
		if id.text != f.ID.String() {
			t.Fatalf("detail row %d ID = %s, want %s", i, id.text, f.ID)
		}
		if i == 0 || id.page != detailPositions[i-1].page {
			detailPages = append(detailPages, id.page)
			for _, label := range labels {
				for _, word := range byPage[id.page] {
					if word.text == label.text && word.right > label.left && word.right <= label.right && word.bottom > id.y {
						t.Errorf("page %d label %s overlaps or follows the first detail row", id.page, label.text)
					}
				}
			}
		}
		nextY := float64(842 - 28) // A4 points less the 10 mm bottom margin.
		if i+1 < len(detailPositions) && detailPositions[i+1].page == id.page {
			nextY = detailPositions[i+1].y
		}
		var title, values []string
		for _, word := range byPage[id.page] {
			if word.y < id.y || word.y >= nextY || word.text == id.text || word.text == "&#8211;" || word.text == "–" {
				continue
			}
			// The title occupies columns 3 through 8 of the twelve-column grid.
			if word.right > 118 && word.right <= 388 {
				title = append(title, word.text)
			} else if word.y == id.y {
				values = append(values, word.text)
			}
		}
		if got := strings.Join(title, " "); !strings.HasPrefix(got, f.Title) {
			t.Errorf("%s title = %q, want %q", id.text, got, f.Title)
		}
		for _, value := range []string{string(f.Severity), statusText(f.Status), fmt.Sprintf("%.2f", f.RiskScore)} {
			if !slices.Contains(values, value) {
				t.Errorf("%s missing %q from row values %v", id.text, value, values)
			}
		}
	}
	for page, words := range byPage {
		want := 0
		if slices.Contains(detailPages, page) {
			want = 1
		}
		for _, label := range labels {
			count := 0
			for _, word := range words {
				if word.text == label.text && word.right > label.left && word.right <= label.right {
					count++
				}
			}
			if count != want {
				t.Errorf("page %d label %q count = %d, want %d", page, label.text, count, want)
			}
		}
	}
	return detailPages
}
