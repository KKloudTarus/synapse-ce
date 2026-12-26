package report

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/engagement"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

// titleBlockBaselines returns the page-1 baselines of the engagement name lines (13 pt)
// and of the subtitle line that carries "Generated" (9 pt). PDF y grows upwards.
func titleBlockBaselines(t *testing.T, name string) (nameLines []float64, subtitle float64) {
	t.Helper()
	eng := &engagement.Engagement{Name: name, Client: "Công ty Cổ phần Thanh toán"}
	at := time.Date(2026, 12, 22, 9, 0, 0, 0, time.UTC)
	pdf, err := NewRenderer().Render(context.Background(), eng, sampleFindings(), ports.ReportInsight{}, at, "v1")
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range pdfPlacedRuns(t, pdf) {
		if r.page != 1 {
			continue
		}
		switch {
		case r.size == 13:
			nameLines = append(nameLines, r.y)
		case r.size == 9 && strings.Contains(r.text, "Generated"):
			subtitle = r.y
		}
	}
	if len(nameLines) == 0 || subtitle == 0 {
		t.Fatalf("title block not found: name lines %v, subtitle %v", nameLines, subtitle)
	}
	return nameLines, subtitle
}

// TestLongEngagementNameDoesNotOverlapTheSubtitle checks the gap between the last name
// line and the subtitle on the rendered PDF. The subtitle's capitals rise about 0.73 of
// its 9 pt size above its baseline and the name's descenders drop about 0.21 of 13 pt
// below its own; the two must not meet. Before the fix a two-line name left 5.68 pt
// between the baselines, so the lines printed over each other.
func TestLongEngagementNameDoesNotOverlapTheSubtitle(t *testing.T) {
	const capTop = 0.73 * 9
	const descent = 0.21 * 13
	long := "Đánh giá bảo mật toàn diện hệ thống thanh toán trực tuyến và cổng thông tin khách hàng doanh nghiệp quý bốn năm hai nghìn không trăm hai mươi sáu"

	names, subtitle := titleBlockBaselines(t, long)
	if len(names) < 2 {
		t.Fatalf("fixture name rendered on %d line(s), want it to wrap", len(names))
	}
	last := names[0]
	for _, y := range names {
		last = min(last, y)
	}
	if gap := (last - descent) - (subtitle + capTop); gap < 0 {
		t.Fatalf("subtitle capitals rise %.2f pt into the last name line (name baseline %.2f, subtitle baseline %.2f)", -gap, last, subtitle)
	}

	// A one-line name keeps the original 8 mm name row, so its subtitle sits where it did.
	shortNames, shortSubtitle := titleBlockBaselines(t, "acme-q3")
	if len(shortNames) != 1 {
		t.Fatalf("short name rendered on %d lines, want 1", len(shortNames))
	}
	const ptPerMM = 72 / 25.4
	// On main the subtitle baseline sat 18.68 pt below a one-line name's baseline.
	if step := shortNames[0] - shortSubtitle; step < 18.5 || step > 18.9 {
		t.Fatalf("short-name subtitle step is %.2f pt, want about 18.68 pt (an 8 mm row is %.2f pt)", step, 8*ptPerMM)
	}
}
