package report

import (
	"context"
	"math"
	"os/exec"
	"testing"
	"time"

	"github.com/johnfercher/maroto/v2/pkg/props"

	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

// relativeLuminance implements the WCAG 2.x relative-luminance formula, the
// same measurement issue 2151 used against the white page background.
func relativeLuminance(c *props.Color) float64 {
	channel := func(v int) float64 {
		s := float64(v) / 255
		if s <= 0.03928 {
			return s / 12.92
		}
		return math.Pow((s+0.055)/1.055, 2.4)
	}
	return 0.2126*channel(c.Red) + 0.7152*channel(c.Green) + 0.0722*channel(c.Blue)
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

func TestRenderKeepsZeroCountSeverityWords(t *testing.T) {
	pdftotext, err := exec.LookPath("pdftotext")
	if err != nil {
		t.Fatalf("pdftotext is required for this regression check: %v", err)
	}
	// With no findings at all, the executive counters still show their bold
	// severity words beside the zero counts; they must survive extraction.
	pdf, err := NewRenderer().Render(context.Background(), sampleEngagement(), nil, ports.ReportInsight{HasScan: true}, time.Date(2026, 6, 20, 12, 0, 0, 0, time.UTC), "v1")
	if err != nil {
		t.Fatalf("render zero-count report: %v", err)
	}
	words := pdfWordPositions(t, pdftotext, pdf)
	for _, want := range []string{"Critical:", "High:"} {
		if _, ok := wordPosition(words, want); !ok {
			t.Errorf("zero-count report lost the %q executive label (words: %v)", want, words)
		}
	}
}
