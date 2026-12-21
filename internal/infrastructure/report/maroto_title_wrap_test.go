package report

import (
	"bytes"
	"context"
	"fmt"
	"os/exec"
	"regexp"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/johnfercher/maroto/v2"

	"github.com/KKloudTarus/synapse-ce/internal/domain/finding"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

func TestColumnMeasurerFitSplitsOnlyOverlongWords(t *testing.T) {
	cfg, err := documentConfig(time.Unix(0, 0))
	if err != nil {
		t.Fatal(err)
	}
	measure, err := newColumnMeasurer(maroto.New(cfg))
	if err != nil {
		t.Fatal(err)
	}
	reference := "https://example.test/" + strings.Repeat("a1B2c3D4", 17)
	cases := []struct {
		name  string
		text  string
		cols  int
		size  float64
		split bool
	}{
		{name: "short control", text: "CVE-2020-7471 in django@2.2.0", cols: 9, size: 9},
		{name: "natural wrap", text: strings.Repeat("remote code execution in the parser ", 4), cols: 6, size: 8},
		{name: "double space before marker", text: "Denied license  [KEV]", cols: 9, size: 9},
		{name: "unbroken reference in priorities", text: "See " + reference + " for details", cols: 9, size: 9, split: true},
		{name: "unbroken reference in detail", text: "ID – " + reference, cols: 6, size: 8, split: true},
		{name: "vietnamese reference", text: strings.Repeat("ĐđƯưẠạỹ", 40), cols: 6, size: 8, split: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := measure.fit(tc.text, tc.cols, tc.size)
			if !tc.split {
				if got != tc.text {
					t.Fatalf("fit changed text that fits: %q -> %q", tc.text, got)
				}
				return
			}
			if strings.ReplaceAll(got, " ", "") != strings.ReplaceAll(tc.text, " ", "") {
				t.Fatalf("fit lost or changed characters:\n in  %q\n out %q", tc.text, got)
			}
			width := measure.content * float64(tc.cols) / 12
			measure.pdf.SetFont(reportFontFamily, "", tc.size)
			for _, piece := range strings.Split(got, " ") {
				if w := measure.pdf.GetStringWidth(piece); w > width {
					t.Fatalf("piece %q is %.2fmm wide, column is %.2fmm", piece, w, width)
				}
			}
		})
	}
}

var otherCell = regexp.MustCompile(`^(critical|high|open|[0-9]+\.[0-9]{2})$`)

func TestPDFKeepsLongFindingTitlesInsideTheirRows(t *testing.T) {
	pdftotext, err := exec.LookPath("pdftotext")
	if err != nil {
		t.Skip("pdftotext is not installed")
	}
	reference := "pkg:golang/example.test/" + strings.Repeat("ModuleSegment", 10) + "@v1.2.3"
	natural := "Prototype pollution in the request body parser lets a remote caller overwrite object defaults and reach the template renderer with attacker controlled values today"
	var findings []finding.Finding
	for i := range 35 {
		f := finding.Finding{
			ID:        shared.ID(fmt.Sprintf("F-%02d", i)),
			Severity:  shared.SeverityHigh,
			Status:    finding.StatusOpen,
			RiskScore: float64(90-i) / 10,
		}
		switch {
		case i < 3:
			f.Severity = shared.SeverityCritical
			f.Title = fmt.Sprintf("%02d %s", i, natural)
		case i < 5:
			f.Severity = shared.SeverityCritical
			f.Title = fmt.Sprintf("%02d Vulnerable dependency %s Bảo mật", i, reference)
			f.KEV = true
		default:
			f.Title = fmt.Sprintf("Short control %02d", i)
		}
		findings = append(findings, f)
	}
	at := time.Date(2026, 12, 21, 9, 0, 0, 0, time.UTC)
	pdf, err := NewRenderer().Render(context.Background(), sampleEngagement(), findings, ports.ReportInsight{}, at, "v1")
	if err != nil {
		t.Fatal(err)
	}
	again, err := NewRenderer().Render(context.Background(), sampleEngagement(), findings, ports.ReportInsight{}, at, "v1")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(pdf, again) {
		t.Fatal("repeat export at a fixed time is not byte-identical")
	}

	words := pdfWordPositions(t, pdftotext, pdf)
	var all strings.Builder
	for _, w := range words {
		// A4 is 595.28pt wide with a 10mm (28.35pt) margin.
		if w.right > 569 {
			t.Fatalf("word runs past the right margin: %+v", w)
		}
		// Status, risk and severity cells share the first line of a wrapped row, so
		// pdftotext interleaves them with the title. Drop them before comparing.
		if !otherCell.MatchString(w.text) {
			all.WriteString(w.text)
		}
	}
	recovered := all.String()
	for _, f := range findings {
		want := strings.ReplaceAll(f.ID.String()+"–"+f.Title, " ", "")
		if !strings.Contains(recovered, want) {
			t.Errorf("detail row for %s was not recovered intact", f.ID)
		}
	}
	if !strings.Contains(recovered, "[KEV]") {
		t.Error("KEV marker missing")
	}
	if words[len(words)-1].page < 2 {
		t.Error("fixture does not cross a page boundary")
	}

	// The priority list sits between its heading and the Scope heading. Distinct line
	// baselines in that span must be at least one 9pt line apart.
	start, end := -1, -1
	for i, w := range words {
		if start < 0 && w.text == "remediation" && i+1 < len(words) && words[i+1].text == "priorities" {
			start = i + 2
		}
		if start >= 0 && i > start && w.text == "Scope" {
			end = i
			break
		}
	}
	if start < 0 || end < 0 {
		t.Fatal("priority list bounds not found")
	}
	var lines []float64
	for _, w := range words[start:end] {
		if len(lines) == 0 || w.bottom-lines[len(lines)-1] > 0.5 || lines[len(lines)-1]-w.bottom > 0.5 {
			lines = append(lines, w.bottom)
		}
	}
	sort.Float64s(lines)
	for i := 1; i < len(lines); i++ {
		if gap := lines[i] - lines[i-1]; gap > 0.5 && gap < 8 {
			t.Fatalf("priority lines overlap: baselines %.2f and %.2f are %.2fpt apart", lines[i-1], lines[i], gap)
		}
	}
	for i := 0; i < 5; i++ {
		if !strings.Contains(recovered, strings.ReplaceAll(findings[i].Title, " ", "")) {
			t.Errorf("priority %d title not recovered", i+1)
		}
	}
}
