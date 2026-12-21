package report

import (
	"bytes"
	"compress/zlib"
	"context"
	"fmt"
	"regexp"
	"strconv"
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
		{name: "unspaced cjk", text: strings.Repeat("安全漏洞依赖包", 30), cols: 9, size: 9, split: true},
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

// pdfPlacedRun is one text show in an uncompressed page content stream: its
// baseline origin in points (y grows upward) and the font size in effect.
type pdfPlacedRun struct {
	text       string
	page       int
	x, y, size float64
}

var pdfPlacedOpPattern = regexp.MustCompile(`/F\S+ ([0-9.]+) Tf|BT (-?[0-9.]+) (-?[0-9.]+) Td \(((?:\\.|[^\\)])*)\) Tj ET`)

// pdfPlacedRuns reads every page content stream in page order. Font and CMap
// streams are Flate-compressed and skipped; page streams are not.
func pdfPlacedRuns(t *testing.T, pdf []byte) []pdfPlacedRun {
	t.Helper()
	parse := func(b []byte) float64 {
		v, err := strconv.ParseFloat(string(b), 64)
		if err != nil {
			t.Fatalf("parse content stream number %q: %v", b, err)
		}
		return v
	}
	var runs []pdfPlacedRun
	page := 0
	for _, m := range pdfStreamPattern.FindAllSubmatch(pdf, -1) {
		if _, err := zlib.NewReader(bytes.NewReader(m[1])); err == nil || !bytes.Contains(m[1], []byte(" Tj ET")) {
			continue
		}
		page++
		size := 0.0
		for _, op := range pdfPlacedOpPattern.FindAllSubmatch(m[1], -1) {
			if op[1] != nil {
				size = parse(op[1])
				continue
			}
			if size == 0 {
				t.Fatalf("text shown before a font size on page %d", page)
			}
			runs = append(runs, pdfPlacedRun{text: decodePDFUTF16(op[4]), page: page, x: parse(op[2]), y: parse(op[3]), size: size})
		}
	}
	if len(runs) == 0 {
		t.Fatal("no text runs found in the rendered page content")
	}
	return runs
}

var otherCell = regexp.MustCompile(`^(critical|high|open|[0-9]+\.[0-9]{2})$`)

func TestPDFKeepsLongFindingTitlesInsideTheirRows(t *testing.T) {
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
		case i == 3:
			// Starts with the unbroken token, so the priority label has no lead-in word.
			f.Severity = shared.SeverityCritical
			f.Title = reference + " Bảo mật"
			f.KEV = true
		case i == 4:
			f.Severity = shared.SeverityCritical
			f.Title = fmt.Sprintf("%02d Vulnerable dependency %s Bảo mật", i, reference)
			f.KEV = true
		case i == 20:
			f.Title = "Advisory https://example.test/advisories/" + strings.Repeat("a1B2c3D4", 20)
		case i == 21:
			f.Title = strings.Repeat("安全漏洞依赖包", 30)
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
	// Priority titles fill columns 3-12 at 9pt. Detail titles fill columns 2-8 at
	// 8pt and must stay clear of the status column that starts at column 8.
	titleColumns := []struct {
		name        string
		left, right float64
		size        float64
	}{
		{name: "priority", left: colStart(3), right: colStart(12), size: 9},
		{name: "detail", left: colStart(2), right: colStart(8), size: 8},
	}

	runs := pdfPlacedRuns(t, pdf)
	detailPages := map[int]bool{}
	for _, col := range titleColumns {
		var prev *pdfPlacedRun
		for i := range runs {
			r := &runs[i]
			if r.size != col.size || r.x < col.left-0.05 || r.x > col.left+0.05 {
				continue
			}
			measure.pdf.SetFont(reportFontFamily, "", r.size)
			if right := r.x + measure.pdf.GetStringWidth(r.text)*ptPerMM; right > col.right+0.05 {
				t.Errorf("%s title line %q ends at %.2fpt, past the column edge at %.2fpt", col.name, r.text, right, col.right)
			}
			if col.name == "detail" {
				detailPages[r.page] = true
			}
			// Each line, a continuation or the next row, sits at least one line
			// height below the previous line in the same column.
			if prev != nil && prev.page == r.page && prev.y-r.y < r.size-0.05 {
				t.Errorf("%s title lines overlap on page %d: %q at %.2fpt and %q at %.2fpt", col.name, r.page, prev.text, prev.y, r.text, r.y)
			}
			prev = r
		}
	}
	if len(detailPages) < 2 {
		t.Errorf("findings table spans pages %v, want a page boundary", detailPages)
	}

	// Severity, status and risk cells follow the title in each row; drop them so
	// a row's title lines read back contiguously in content-stream order.
	var all strings.Builder
	for _, r := range runs {
		if !otherCell.MatchString(r.text) {
			all.WriteString(strings.ReplaceAll(r.text, " ", ""))
		}
	}
	recovered := all.String()
	for _, f := range findings {
		want := f.ID.String() + "–" + strings.ReplaceAll(f.Title, " ", "")
		if f.KEV {
			want += "[KEV]"
		}
		if !strings.Contains(recovered, want) {
			t.Errorf("detail row for %s was not recovered intact", f.ID)
		}
	}

	// Priority items keep their number, severity and complete title in order, and
	// the last line clears the following Scope heading.
	start, end := -1, -1
	for i, r := range runs {
		if start < 0 && r.text == "Top remediation priorities" {
			start = i + 1
		}
		if start >= 0 && r.text == "Scope" {
			end = i
			break
		}
	}
	if start < 0 || end < 0 {
		t.Fatal("priority list bounds not found")
	}
	var got, want strings.Builder
	for _, r := range runs[start:end] {
		got.WriteString(strings.ReplaceAll(r.text, " ", ""))
	}
	for i, f := range findings[:5] {
		fmt.Fprintf(&want, "%d.%s%s", i+1, f.Severity, strings.ReplaceAll(f.Title, " ", ""))
		if f.KEV {
			want.WriteString("[KEV]")
		}
	}
	if got.String() != want.String() {
		t.Errorf("priority list reads back as\n %s\nwant\n %s", got.String(), want.String())
	}
	last, scope := runs[end-1], runs[end]
	if last.page == scope.page && last.y-scope.y < last.size-0.05 {
		t.Errorf("last priority line at %.2fpt runs into the Scope heading at %.2fpt", last.y, scope.y)
	}
}
