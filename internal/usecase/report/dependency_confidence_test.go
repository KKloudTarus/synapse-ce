package report

import (
	"context"
	"strings"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/domain/scanrun"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

// dependencyInsight is a scan insight with fixed engine outcomes: one required engine
// completed, so engine coverage is complete regardless of the dependency-confidence flag.
func dependencyInsight(confident bool) ports.ReportInsight {
	return ports.ReportInsight{
		HasScan:        true,
		ScanTarget:     "/srv/app",
		Actionable:     1,
		RawFindings:    2,
		Confident:      confident,
		EvidenceIntact: true,
		EngineOutcomes: []scanrun.EngineOutcome{
			{Engine: "sast", Execution: scanrun.EngineCompleted, Coverage: scanrun.CoverageComplete, Required: true},
		},
	}
}

// sectionParagraph returns the paragraph starting with prefix in the section with
// the given heading.
func sectionParagraph(t *testing.T, doc ports.ReportDocument, heading, prefix string) string {
	t.Helper()
	for _, s := range doc.Sections {
		if s.Heading != heading {
			continue
		}
		for _, p := range s.Paragraphs {
			if strings.HasPrefix(p, prefix) {
				return p
			}
		}
	}
	t.Fatalf("no %s paragraph starting %q in %d sections", heading, prefix, len(doc.Sections))
	return ""
}

// TestExecutiveSummaryNamesDependencyConfidence covers both values of the dependency
// confidence flag with fixed engine outcomes: the label names the dependency inventory,
// and flipping the flag alone leaves the coverage and required-engine-coverage
// paragraphs and the posture unchanged.
func TestExecutiveSummaryNamesDependencyConfidence(t *testing.T) {
	docs := map[bool]ports.ReportDocument{}
	for _, confident := range []bool{true, false} {
		svc, cap := newService(dependencyInsight(confident), sampleFindings())
		if _, _, _, err := svc.Render(context.Background(), "", "e1", Options{Format: FormatHTML}); err != nil {
			t.Fatalf("render (confident=%v): %v", confident, err)
		}
		docs[confident] = cap.last
		want := "(dependency confidence: preliminary)"
		if confident {
			want = "(dependency confidence: confident)"
		}
		if !sectionMentions(cap.last, "Executive Summary", want) {
			t.Fatalf("confident=%v: executive summary lacks %q", confident, want)
		}
		if !sectionMentions(cap.last, "Executive Summary", "Actionable third-party findings: 1 of 2 raw (dependency confidence: ") {
			t.Fatalf("confident=%v: executive summary lost the actionable counts", confident)
		}
		if sectionMentions(cap.last, "Executive Summary", "analysis confidence") {
			t.Fatalf("confident=%v: executive summary still says \"analysis confidence\"", confident)
		}
	}
	for _, p := range []struct{ heading, prefix string }{
		{"Executive Summary", "Overall posture:"},
		{"Executive Summary", "Coverage – version:"},
		{"Scan & SBOM Insight", "Required-engine coverage:"},
	} {
		a := sectionParagraph(t, docs[true], p.heading, p.prefix)
		b := sectionParagraph(t, docs[false], p.heading, p.prefix)
		if a != b {
			t.Fatalf("%s paragraph %q changed with the confidence flag alone:\n%q\nvs\n%q", p.heading, p.prefix, a, b)
		}
	}
}
