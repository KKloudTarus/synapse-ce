package report

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/compliance"
	"github.com/KKloudTarus/synapse-ce/internal/domain/finding"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/report/narrative"
)

// publishedHistories are the acceptance inputs for the complete OWASP 2021 relation: CWE-259 alone
// (listed under A02 and A07), two findings carrying it, and one finding per published CWE. The CWEs
// come from the domain's reference fixture, transcribed from the publisher apart from the lookup.
func publishedHistories(t *testing.T) []mappingHistory {
	t.Helper()
	raw, err := os.ReadFile("../../domain/compliance/testdata/owasp2021_reference.json")
	if err != nil {
		t.Fatalf("read OWASP reference fixture: %v", err)
	}
	var f struct {
		Categories []struct {
			CWEs []string `json:"cwes"`
		} `json:"categories"`
	}
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatalf("decode OWASP reference fixture: %v", err)
	}
	seen := map[string]bool{}
	var cwes []string
	for _, c := range f.Categories {
		for _, cwe := range c.CWEs {
			if !seen[cwe] {
				seen[cwe] = true
				cwes = append(cwes, cwe)
			}
		}
	}
	sort.Strings(cwes)
	if len(cwes) != 196 {
		t.Fatalf("fixture has %d distinct CWEs, want 196", len(cwes))
	}
	every := make([]finding.Finding, 0, len(cwes))
	for i, cwe := range cwes {
		every = append(every, mappingFinding(fmt.Sprintf("p-%03d", i), cwe))
	}
	return []mappingHistory{
		{"CWE-259 alone", []finding.Finding{mappingFinding("f-259", "CWE-259")},
			[]string{"2 observed (A02:2021, A07:2021)", "Findings mapped: 1; category memberships: 2."}, "OWASP-2021 2 10 1"},
		{"two findings carrying CWE-259", []finding.Finding{mappingFinding("f-259a", "CWE-259"), mappingFinding("f-259b", "259")},
			[]string{"2 observed (A02:2021, A07:2021)", "Findings mapped: 2; category memberships: 4."}, "OWASP-2021 2 10 2"},
		{"one finding per published CWE", every,
			[]string{"10 observed (A01:2021, A02:2021, A03:2021, A04:2021, A05:2021, A06:2021, A07:2021, A08:2021, A09:2021, A10:2021)", "Findings mapped: 196; category memberships: 197."}, "OWASP-2021 10 10 196"},
	}
}

// TestPublishedOWASPCountsAgreeAcrossFormats renders the acceptance inputs through HTML, DOCX and the
// default PDF. Each format must print the same category summary (observed categories, findings mapped,
// category memberships, mapping version and source revision) and the same OWASP row, and repeat
// exports must be byte-identical.
func TestPublishedOWASPCountsAgreeAcrossFormats(t *testing.T) {
	at := time.Date(2026, 6, 20, 12, 0, 0, 0, time.UTC)
	ref := compliance.OWASPReference()
	for _, tc := range publishedHistories(t) {
		t.Run(tc.name, func(t *testing.T) {
			sec := narrative.ComplianceSection(tc.findings)
			wants := append([]string{"Mapping " + ref.MappingVersion, ref.Revision, squash(sec.Paragraphs[0]), tc.owasp}, tc.want...)
			doc := ports.ReportDocument{Title: "t", GeneratedAt: at, Version: "test", Sections: []ports.ReportSection{sec}}
			for _, format := range []struct {
				name   string
				render func() ([]byte, error)
				text   func([]byte) string
			}{
				{"HTML", func() ([]byte, error) { return NewHTMLRenderer().Render(context.Background(), doc) }, func(b []byte) string { return markupText(string(b)) }},
				{"DOCX", func() ([]byte, error) { return NewDOCXRenderer().Render(context.Background(), doc) }, func(b []byte) string {
					return markupText(string(unzipDOCX(t, b)["word/document.xml"]))
				}},
			} {
				first, err := format.render()
				if err != nil {
					t.Fatalf("render %s: %v", format.name, err)
				}
				again, err := format.render()
				if err != nil {
					t.Fatalf("render %s again: %v", format.name, err)
				}
				if !bytes.Equal(first, again) {
					t.Fatalf("repeat %s export changed bytes", format.name)
				}
				text := format.text(first)
				for _, want := range wants {
					if !strings.Contains(text, want) {
						t.Fatalf("%s lacks %q", format.name, want)
					}
				}
			}

			render := func() []byte {
				t.Helper()
				pdf, err := NewRenderer().Render(context.Background(), sampleEngagement(), tc.findings, ports.ReportInsight{EvidenceIntact: true}, at, "test")
				if err != nil {
					t.Fatalf("render PDF: %v", err)
				}
				return pdf
			}
			first := render()
			if !bytes.Equal(first, render()) {
				t.Fatal("repeat PDF export changed bytes")
			}
			runs := pdfPlacedRuns(t, first)
			shown := make([]string, len(runs))
			for i, r := range runs {
				shown[i] = r.text
			}
			text := squash(strings.Join(shown, " "))
			for _, want := range append([]string{"Mapping " + ref.MappingVersion, ref.Revision}, tc.want...) {
				if !strings.Contains(text, want) {
					t.Fatalf("PDF lacks %q", want)
				}
			}
			if got := pdfRunLine(runs, "OWASP-2021"); got != tc.owasp {
				t.Fatalf("PDF OWASP row reads %q, want %q", got, tc.owasp)
			}
		})
	}
}
