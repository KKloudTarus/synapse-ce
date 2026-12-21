package report

import (
	"bytes"
	"compress/zlib"
	"context"
	"math"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"
	"unicode/utf16"

	"github.com/johnfercher/maroto/v2/pkg/props"

	"github.com/KKloudTarus/synapse-ce/internal/domain/finding"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

// luminance implements the WCAG 2.x relative-luminance formula for sRGB
// channels in [0, 1], the measurement used against the white page background.
func luminance(r, g, b float64) float64 {
	channel := func(s float64) float64 {
		if s <= 0.03928 {
			return s / 12.92
		}
		return math.Pow((s+0.055)/1.055, 2.4)
	}
	return 0.2126*channel(r) + 0.7152*channel(g) + 0.0722*channel(b)
}

func relativeLuminance(c *props.Color) float64 {
	return luminance(float64(c.Red)/255, float64(c.Green)/255, float64(c.Blue)/255)
}

func contrastOnWhite(c *props.Color) float64 {
	return 1.05 / (relativeLuminance(c) + 0.05)
}

func TestSevColorMeetsWCAGAAOnWhite(t *testing.T) {
	// Independent source of truth: the approved palette is the web light-theme
	// severity *text* tokens from web/src/index.css (--color-criticaltext and
	// siblings), already tuned to clear 4.5:1; keep the two in sync.
	cases := []struct {
		sev  shared.Severity
		want props.Color
	}{
		{shared.SeverityCritical, props.Color{Red: 0xc0, Green: 0x24, Blue: 0x3c}}, // #c0243c
		{shared.SeverityHigh, props.Color{Red: 0xa9, Green: 0x4a, Blue: 0x15}},     // #a94a15
		{shared.SeverityMedium, props.Color{Red: 0x8e, Green: 0x5d, Blue: 0x0b}},   // #8e5d0b
		{shared.SeverityLow, props.Color{Red: 0x17, Green: 0x5c, Blue: 0xd3}},      // #175cd3
	}
	for _, tc := range cases {
		got := sevColor(tc.sev)
		if got == nil || got.Red != tc.want.Red || got.Green != tc.want.Green || got.Blue != tc.want.Blue {
			t.Errorf("sevColor(%q) = %v, want #%02x%02x%02x", tc.sev, got, tc.want.Red, tc.want.Green, tc.want.Blue)
			continue
		}
		if r := contrastOnWhite(got); r < 4.5 {
			t.Errorf("sevColor(%q) #%02x%02x%02x contrast on white = %.3f:1, want >= 4.5:1", tc.sev, got.Red, got.Green, got.Blue, r)
		}
	}
	// The default branch (info/unknown labels) keeps gray(), which must clear
	// AA as well since it colors words the same way.
	for _, sev := range []shared.Severity{shared.SeverityInfo, shared.SeverityUnknown} {
		got := sevColor(sev)
		if got == nil || *got != *gray() {
			t.Errorf("sevColor(%q) = %v, want the shared gray()", sev, got)
		}
		if r := contrastOnWhite(got); r < 4.5 {
			t.Errorf("sevColor(%q) gray contrast on white = %.3f:1, want >= 4.5:1", sev, r)
		}
	}
}

// pdfTextRun is one positioned text show in an uncompressed page content
// stream, with the fill color in effect (black when none is set).
type pdfTextRun struct {
	text    string
	r, g, b float64
}

var (
	pdfStreamPattern  = regexp.MustCompile(`(?s)stream\r?\n(.*?)\r?\nendstream`)
	pdfTextRunPattern = regexp.MustCompile(`(?:q ([0-9.]+) ([0-9.]+) ([0-9.]+) rg )?BT -?[0-9.]+ -?[0-9.]+ Td \(((?:\\.|[^\\)])*)\) Tj ET`)
	pdfPathPattern    = regexp.MustCompile(`(?m) re$| re [fFbBS]|^[fFbB]\*?$`)
)

// pdfPageTextRuns reads the page content streams of a rendered PDF. Font and
// CMap streams are Flate-compressed and skipped; page streams are not.
func pdfPageTextRuns(t *testing.T, pdf []byte) []pdfTextRun {
	t.Helper()
	var runs []pdfTextRun
	for _, m := range pdfStreamPattern.FindAllSubmatch(pdf, -1) {
		if _, err := zlib.NewReader(bytes.NewReader(m[1])); err == nil || !bytes.Contains(m[1], []byte(" Tj ET")) {
			continue
		}
		// Nothing is painted behind the text, so its background is the white page.
		if loc := pdfPathPattern.FindIndex(m[1]); loc != nil {
			t.Fatalf("page content paints a path, so text may not sit on white: %q", m[1][loc[0]:loc[1]])
		}
		for _, run := range pdfTextRunPattern.FindAllSubmatch(m[1], -1) {
			var c [3]float64
			if run[1] != nil {
				for i := range c {
					v, err := strconv.ParseFloat(string(run[1+i]), 64)
					if err != nil {
						t.Fatalf("parse fill color %q: %v", run[0], err)
					}
					c[i] = v
				}
			}
			runs = append(runs, pdfTextRun{text: decodePDFUTF16(run[4]), r: c[0], g: c[1], b: c[2]})
		}
	}
	if len(runs) == 0 {
		t.Fatal("no text runs found in the rendered page content")
	}
	return runs
}

// decodePDFUTF16 undoes literal-string escaping and decodes the UTF-16BE text.
func decodePDFUTF16(escaped []byte) string {
	raw := make([]byte, 0, len(escaped))
	for i := 0; i < len(escaped); i++ {
		if escaped[i] == '\\' && i+1 < len(escaped) {
			i++
			if escaped[i] == 'r' {
				raw = append(raw, '\r')
				continue
			}
		}
		raw = append(raw, escaped[i])
	}
	units := make([]uint16, 0, len(raw)/2)
	for i := 0; i+1 < len(raw); i += 2 {
		units = append(units, uint16(raw[i])<<8|uint16(raw[i+1]))
	}
	return string(utf16.Decode(units))
}

func TestRenderedSeverityWordsMeetContrastOnWhitePage(t *testing.T) {
	at := time.Date(2026, 6, 20, 12, 0, 0, 0, time.UTC)
	allSeverities := []finding.Finding{
		{Title: "Critical issue", Severity: shared.SeverityCritical, Status: finding.StatusOpen},
		{Title: "High issue", Severity: shared.SeverityHigh, Status: finding.StatusOpen},
		{Title: "Medium issue", Severity: shared.SeverityMedium, Status: finding.StatusOpen},
		{Title: "Low issue", Severity: shared.SeverityLow, Status: finding.StatusOpen},
	}
	cases := []struct {
		name     string
		findings []finding.Finding
		// want counts each severity word's occurrences on the exported pages.
		want map[string]int
	}{
		{
			// Executive counters, priorities, severity table and findings table.
			name:     "every severity",
			findings: allSeverities,
			want:     map[string]int{"Critical: 1": 1, "High: 1": 1, "critical": 3, "high": 3, "medium": 3, "low": 3},
		},
		{
			name: "zero counts",
			want: map[string]int{"Critical: 0": 1, "High: 0": 1},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			pdf, err := NewRenderer().Render(context.Background(), sampleEngagement(), tc.findings, ports.ReportInsight{HasScan: true}, at, "v1")
			if err != nil {
				t.Fatalf("render: %v", err)
			}
			got := map[string]int{}
			for _, run := range pdfPageTextRuns(t, pdf) {
				text := strings.TrimSpace(run.text)
				if _, tracked := tc.want[text]; !tracked {
					continue
				}
				got[text]++
				// Compare the unrounded ratio of the color the PDF actually paints.
				if ratio := 1.05 / (luminance(run.r, run.g, run.b) + 0.05); ratio < 4.5 {
					t.Errorf("%q painted as %.3f %.3f %.3f rg has contrast %.4f:1 on white, want >= 4.5:1", text, run.r, run.g, run.b, ratio)
				}
			}
			for word, n := range tc.want {
				if got[word] != n {
					t.Errorf("found %d %q labels on the exported pages, want %d", got[word], word, n)
				}
			}
		})
	}
}
