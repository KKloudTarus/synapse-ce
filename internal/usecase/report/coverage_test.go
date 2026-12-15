package report

import (
	"reflect"
	"strings"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/domain/compliance"
	"github.com/KKloudTarus/synapse-ce/internal/domain/finding"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

func TestStoredCoverageRendering(t *testing.T) {
	for _, tc := range []struct {
		name     string
		findings []finding.Finding
		want     string
	}{
		{"empty", nil, "No findings were supplied"},
		{"unmapped", []finding.Finding{{CWE: "999999"}}, "No supplied findings map"},
		{"duplicates", []finding.Finding{{CWE: "CWE-295"}, {CWE: "295"}}, "1 observed (A07:2021)"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			svc, renderer := newService(ports.ReportInsight{EvidenceIntact: true}, tc.findings)
			render := func() ports.ReportSection {
				t.Helper()
				_, _, _, err := svc.Render(t.Context(), "", "e1", Options{Format: FormatHTML, Sections: []string{SectionCompliance}})
				if err != nil {
					t.Fatal(err)
				}
				sec := findSection(renderer.last, "Compliance Control Mapping")
				if sec == nil {
					t.Fatal("missing coverage")
				}
				return *sec
			}
			first := render()
			if !reflect.DeepEqual(first, render()) {
				t.Fatal("repeat rendering changed the mapping")
			}
			text := strings.Join(first.Paragraphs, " ")
			for _, want := range []string{tc.want, "10 total", "10 supported", "at report generation", compliance.OWASPReference().MappingVersion, compliance.OWASPReference().Revision, "NOT a certification"} {
				if !strings.Contains(text, want) {
					t.Fatalf("missing %q in %q", want, text)
				}
			}
		})
	}
}
