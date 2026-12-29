package report

import (
	"context"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/phpdave11/gofpdf"

	"github.com/KKloudTarus/synapse-ce/internal/domain/engagement"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

// Regressions for #2704 and #2706. Inspect the drawn lines, including the first baseline
// after each field. PDF coordinates are in points and y increases upwards.
func TestPDFEngagementFieldsFitTheirRows(t *testing.T) {
	at := time.Unix(0, 0).UTC()
	cfg, err := documentConfig(at)
	if err != nil {
		t.Fatal(err)
	}
	const ptPerMM = 72 / 25.4
	left, right := cfg.Margins.Left*ptPerMM, (cfg.Dimensions.Width-cfg.Margins.Right)*ptPerMM
	font := gofpdf.New("P", "pt", "A4", "")
	font.AddUTF8FontFromBytes(reportFontFamily, "", reportRegularFont)
	font.AddUTF8FontFromBytes(reportFontFamily, "B", reportBoldFont)
	if err := font.Error(); err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct{ label, name, client, url string }{
		{"short", "Client review", "Acme", "http://dast-fixture.test:8000/"},
		{"wrapped", strings.Repeat("RegionalLedgerReconciliationCommittee", 6), "The Regional Accounting Office and Document Review Committee of the Middle Atlantic", "http://dast-fixture.test:8000/" + strings.Repeat("publication/register/", 9)},
		{"multiple pages", strings.Repeat("RegionalLedgerReconciliationCommittee", 180), strings.Repeat("Regional Office ", 1100), "http://dast-fixture.test:8000/" + strings.Repeat("publication/register/", 700)},
		{"unbroken client", "Client review", strings.Repeat("RegionalLedger", 20), "https://example.test/"},
	} {
		t.Run(tc.label, func(t *testing.T) {
			eng := &engagement.Engagement{Name: tc.name, Client: tc.client, Scope: engagement.Scope{
				InScope:    []engagement.Target{{Kind: engagement.TargetURL, Value: tc.url + "0"}, {Kind: engagement.TargetURL, Value: tc.url + "1"}},
				OutOfScope: []engagement.Target{{Kind: engagement.TargetURL, Value: tc.url + "2"}},
			}}
			pdf, err := NewRenderer().Render(context.Background(), eng, sampleFindings()[1:], ports.ReportInsight{}, at, "v1")
			if err != nil {
				t.Fatal(err)
			}
			runs := slices.DeleteFunc(pdfPlacedRuns(t, pdf), func(r pdfPlacedRun) bool { return r.text == "" })
			index := func(label string) int {
				t.Helper()
				i := slices.IndexFunc(runs, func(r pdfPlacedRun) bool { return strings.HasPrefix(strings.TrimSpace(r.text), label) })
				if i < 0 {
					t.Fatalf("missing %q", label)
				}
				return i
			}
			compact := func(s string) string { return strings.ReplaceAll(s, " ", "") }
			check := func(lines []pdfPlacedRun, next pdfPlacedRun, want, style string, edge float64) {
				t.Helper()
				var got strings.Builder
				for i, r := range lines {
					got.WriteString(r.text)
					if r.y > (cfg.Dimensions.Height-cfg.Margins.Top)*ptPerMM-r.size+0.05 || r.y < cfg.Margins.Bottom*ptPerMM-0.05 {
						t.Fatalf("page %d baseline %.2f pt outside text area: %q", r.page, r.y, r.text)
					}
					font.SetFont(reportFontFamily, style, r.size)
					if end := r.x + font.GetStringWidth(r.text); r.x < left-0.05 || end > edge+0.05 {
						t.Errorf("%q spans %.2f..%.2f pt outside %.2f..%.2f", r.text, r.x, end, left, edge)
					}
					below := next
					if i+1 < len(lines) {
						below = lines[i+1]
					}
					if below.page < r.page || below.page > r.page+1 {
						t.Fatalf("unexpected page break from %d to %d", r.page, below.page)
					}
					if gap := r.y - below.y; r.page == below.page && gap < below.size-0.05 {
						t.Errorf("%q only %.2f pt above %q", r.text, gap, below.text)
					}
				}
				if compact(got.String()) != compact(want) {
					t.Errorf("rendered %q, want %q", got.String(), want)
				}
			}
			sub, summary := index("Client:"), index("Engagement summary")
			check(runs[1:sub], runs[sub], tc.name, "B", right)
			check(runs[sub:summary], runs[summary], "Client: "+tc.client+" · Generated 1970-01-01 00:00 UTC · Synapse v1", "", right)
			status, window := index("Status:"), index("Authorization window:")
			if runs[status].page != runs[summary+1].page || runs[status].y != runs[summary+1].y {
				t.Fatal("status must align with the first client line")
			}
			client := slices.Concat(runs[summary+1:status], runs[status+1:window])
			check(client, runs[window], "Client: "+tc.client, "", (left+right)/2)
			runs = runs[index("Scope")+1:]
			end := index("Authorization window:")
			check(runs[:end], runs[end], "in url "+tc.url+"0 in url "+tc.url+"1 out url "+tc.url+"2", "", right)
		})
	}
}
