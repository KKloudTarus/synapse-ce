package report

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/domain/finding"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

type relabelProofs struct{ err error }

func (r relabelProofs) PresentFindings(_ context.Context, _ shared.ID, in []finding.Finding) ([]finding.Finding, error) {
	if r.err != nil {
		return nil, r.err
	}
	out := make([]finding.Finding, len(in))
	for i, f := range in {
		out[i] = f.WithUnsupportedProof("The stored proof cannot be read.")
	}
	return out, nil
}

func TestReportsShowReviewedDASTFindings(t *testing.T) {
	stored := []finding.Finding{{ID: "f1", Kind: finding.KindDAST, Status: finding.StatusOpen, Severity: shared.SeverityHigh, CWE: "CWE-79", Title: "Runtime-confirmed: xss (CWE-79) at https://app.test/"}}
	svc, doc := newService(ports.ReportInsight{EvidenceIntact: true}, stored)
	pdf := &capturePDF{}
	svc.renderer = pdf
	svc.SetDASTProofs(relabelProofs{})
	if _, _, _, err := svc.Render(t.Context(), "t1", "e1", Options{Format: FormatHTML}); err != nil {
		t.Fatal(err)
	}
	var text strings.Builder
	for _, section := range doc.last.Sections {
		text.WriteString(strings.Join(section.Paragraphs, "\n"))
		if section.Table != nil {
			for _, row := range section.Table.Rows {
				text.WriteString(strings.Join(row, "\n"))
			}
		}
	}
	if got := text.String(); strings.Contains(got, "Runtime-confirmed") || !strings.Contains(got, "Proof not valid: xss") || !strings.Contains(got, "The stored proof cannot be read.") {
		t.Errorf("document = %s", got)
	}
	if _, _, err := svc.Generate(t.Context(), "t1", "e1"); err != nil {
		t.Fatal(err)
	}
	if len(pdf.findings) != 1 || !strings.HasPrefix(pdf.findings[0].Title, "Proof not valid: ") {
		t.Errorf("PDF findings = %+v", pdf.findings)
	}

	down := errors.New("store down")
	svc.SetDASTProofs(relabelProofs{err: down})
	if _, _, _, err := svc.Render(t.Context(), "t1", "e1", Options{Format: FormatHTML}); !errors.Is(err, down) {
		t.Errorf("Render error = %v", err)
	}
	if _, _, err := svc.Generate(t.Context(), "t1", "e1"); !errors.Is(err, down) {
		t.Errorf("Generate error = %v", err)
	}
}
