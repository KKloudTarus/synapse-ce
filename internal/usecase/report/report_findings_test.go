package report

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/engagement"
	"github.com/KKloudTarus/synapse-ce/internal/domain/finding"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

// spyFindingRepo offers BOTH the full publishable read and the narrower report read,
// counting calls and recording arguments, so a test can pin which one Service.load uses.
type spyFindingRepo struct {
	ports.FindingRepository
	fullFindings []finding.Finding
	narrowFind   []finding.Finding
	fullErr      error
	narrowErr    error

	fullCalls   int
	narrowCalls int
	fullIDs     []shared.ID
	narrowIDs   []shared.ID
	narrowCtxs  []context.Context
}

func (s *spyFindingRepo) ListPublishableByEngagement(ctx context.Context, id shared.ID) ([]finding.Finding, error) {
	s.fullCalls++
	s.fullIDs = append(s.fullIDs, id)
	if s.fullErr != nil {
		return nil, s.fullErr
	}
	return s.fullFindings, nil
}

func (s *spyFindingRepo) ListPublishableForReport(ctx context.Context, id shared.ID) ([]finding.Finding, error) {
	s.narrowCalls++
	s.narrowIDs = append(s.narrowIDs, id)
	s.narrowCtxs = append(s.narrowCtxs, ctx)
	if s.narrowErr != nil {
		return nil, s.narrowErr
	}
	return s.narrowFind, nil
}

// fullOnlySpy satisfies only ports.FindingRepository (a repository that predates the
// narrower report read), forcing the fallback path.
type fullOnlySpy struct {
	ports.FindingRepository
	findings []finding.Finding
	err      error
	calls    int
	ids      []shared.ID
}

func (s *fullOnlySpy) ListPublishableByEngagement(ctx context.Context, id shared.ID) ([]finding.Finding, error) {
	s.calls++
	s.ids = append(s.ids, id)
	if s.err != nil {
		return nil, s.err
	}
	return s.findings, nil
}

func reportFindingsHarness(t *testing.T, repo ports.FindingRepository) *Service {
	t.Helper()
	eng := &engagement.Engagement{ID: "e1", TenantID: "default", Name: "acme-q3", Client: "Acme",
		Audit: shared.Audit{UpdatedAt: time.Date(2026, 11, 2, 9, 0, 0, 0, time.UTC)}}
	svc := NewService(fakeEngRepo{eng: eng}, repo, nil, nil, &countingPDF{}, fakeInsight{ins: ports.ReportInsight{EvidenceIntact: true}}, fakeClock{}, "v1.2.3")
	svc.RegisterFormat(FormatHTML, &countingDoc{})
	return svc
}

var reportSpyFindings = []finding.Finding{
	{ID: "manual:1", Title: "Stored XSS", Severity: shared.SeverityHigh, Status: finding.StatusConfirmed, Priority: 4},
	{ID: "sca:1", Title: "Old lib", Severity: shared.SeverityMedium, Status: finding.StatusOpen, Priority: 2},
}

// TestReportFindingRead pins that every report format reads findings once per generation
// through the narrower report read when the repository offers it, falls back to the shared
// full read only when it does not, propagates a read error without retrying, and passes the
// same engagement ID and caller context on both paths.
func TestReportFindingRead(t *testing.T) {
	narrow := reportSpyFindings[:1]

	t.Run("one narrow call per Generate", func(t *testing.T) {
		repo := &spyFindingRepo{fullFindings: reportSpyFindings, narrowFind: narrow}
		if _, _, err := reportFindingsHarness(t, repo).Generate(context.Background(), "default", "e1"); err != nil {
			t.Fatal(err)
		}
		if repo.narrowCalls != 1 || repo.fullCalls != 0 {
			t.Fatalf("Generate: narrow=%d full=%d, want 1 narrow and 0 full", repo.narrowCalls, repo.fullCalls)
		}
		if repo.narrowIDs[0] != "e1" {
			t.Fatalf("narrow read engagement = %q, want e1", repo.narrowIDs[0])
		}
	})

	t.Run("one narrow call per Render", func(t *testing.T) {
		repo := &spyFindingRepo{fullFindings: reportSpyFindings, narrowFind: narrow}
		if _, _, _, err := reportFindingsHarness(t, repo).Render(context.Background(), "default", "e1", Options{Format: FormatHTML}); err != nil {
			t.Fatal(err)
		}
		if repo.narrowCalls != 1 || repo.fullCalls != 0 {
			t.Fatalf("Render: narrow=%d full=%d, want 1 narrow and 0 full", repo.narrowCalls, repo.fullCalls)
		}
		if repo.narrowIDs[0] != "e1" {
			t.Fatalf("narrow read engagement = %q, want e1", repo.narrowIDs[0])
		}
	})

	t.Run("caller context flows to the narrow read", func(t *testing.T) {
		ctx := shared.WithTenant(context.Background(), "acme")
		repo := &spyFindingRepo{fullFindings: reportSpyFindings, narrowFind: narrow}
		svc := reportFindingsHarness(t, repo)
		if _, _, err := svc.Generate(ctx, "default", "e1"); err != nil {
			t.Fatal(err)
		}
		if _, _, _, err := svc.Render(ctx, "default", "e1", Options{Format: FormatHTML}); err != nil {
			t.Fatal(err)
		}
		if repo.narrowCalls != 2 {
			t.Fatalf("narrow calls = %d, want 2 (one per entry point)", repo.narrowCalls)
		}
		if repo.narrowCtxs[0] != ctx || repo.narrowCtxs[1] != ctx {
			t.Fatal("narrow read did not receive the caller's context")
		}
	})

	t.Run("no retry on error", func(t *testing.T) {
		repo := &spyFindingRepo{narrowErr: errors.New("read failed")}
		_, _, err := reportFindingsHarness(t, repo).Generate(context.Background(), "default", "e1")
		if err == nil || !errors.Is(err, repo.narrowErr) {
			t.Fatalf("Generate error = %v, want the read error", err)
		}
		if repo.narrowCalls != 1 {
			t.Fatalf("narrow calls = %d, want exactly 1 (no retry)", repo.narrowCalls)
		}
	})

	t.Run("full-only fallback when unsupported", func(t *testing.T) {
		repo := &fullOnlySpy{findings: reportSpyFindings}
		if _, ok := ports.FindingRepository(repo).(ports.ReportFindingReader); ok {
			t.Fatal("full-only repository must not satisfy ports.ReportFindingReader")
		}
		if _, _, err := reportFindingsHarness(t, repo).Generate(context.Background(), "default", "e1"); err != nil {
			t.Fatal(err)
		}
		if repo.calls != 1 {
			t.Fatalf("full calls = %d, want exactly 1", repo.calls)
		}
		if repo.ids[0] != "e1" {
			t.Fatalf("full read engagement = %q, want e1", repo.ids[0])
		}
	})
}

// TestReportFindingReadRendersNarrowFindings pins that what the narrow read returns is what
// the renderer receives (the gate stays applied by the reader, not re-derived in the service).
func TestReportFindingReadRendersNarrowFindings(t *testing.T) {
	narrow := []finding.Finding{
		{ID: "manual:1", Title: "Stored XSS", Severity: shared.SeverityHigh, Status: finding.StatusConfirmed, Priority: 4, Description: "desc"},
	}
	repo := &spyFindingRepo{fullFindings: reportSpyFindings, narrowFind: narrow}
	eng := &engagement.Engagement{ID: "e1", TenantID: "default", Name: "acme-q3", Client: "Acme",
		Audit: shared.Audit{UpdatedAt: time.Date(2026, 11, 2, 9, 0, 0, 0, time.UTC)}}
	cap := &captureRenderer{}
	svc := NewService(fakeEngRepo{eng: eng}, repo, nil, nil, &countingPDF{}, fakeInsight{ins: ports.ReportInsight{EvidenceIntact: true}}, fakeClock{}, "v1.2.3")
	svc.RegisterFormat(FormatHTML, cap)
	if _, _, _, err := svc.Render(context.Background(), "default", "e1", Options{Format: FormatHTML, Sections: []string{SectionFindings}}); err != nil {
		t.Fatal(err)
	}
	sec := findSection(cap.last, "Findings Overview")
	if sec == nil || len(sec.Table.Rows) != 1 || sec.Table.Rows[0][0] != "manual:1" {
		t.Fatalf("renderer did not receive the narrow read result: %+v", sec)
	}
}

// TestReportFindingReadEvidenceGateStillBlocks pins the chain-of-custody gate on the narrow path:
// a failed verification returns shared.ErrValidation with no document, before any renderer runs,
// and every entry point reached that gate through the narrow read.
func TestReportFindingReadEvidenceGateStillBlocks(t *testing.T) {
	for _, tc := range []struct {
		name    string
		insight ports.ReportInsight
	}{
		{"failed verdict zero records", ports.ReportInsight{EvidenceIntact: false}},
		{"failed verdict with records", ports.ReportInsight{EvidenceIntact: false, EvidenceCount: 3}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			repo := &spyFindingRepo{narrowFind: []finding.Finding{{ID: "manual:1"}}}
			eng := &engagement.Engagement{ID: "e1", TenantID: "default", Name: "acme-q3",
				Audit: shared.Audit{UpdatedAt: time.Date(2026, 11, 2, 9, 0, 0, 0, time.UTC)}}
			pdf := &countingPDF{}
			html := &countingDoc{}
			docx := &countingDoc{}
			svc := NewService(fakeEngRepo{eng: eng}, repo, nil, nil, pdf, fakeInsight{ins: tc.insight}, fakeClock{}, "v1.2.3")
			svc.RegisterFormat(FormatHTML, html)
			svc.RegisterFormat(FormatDOCX, docx)
			seals, errs := (&gateHarness{svc: svc, pdf: pdf, docs: map[string]*countingDoc{FormatHTML: html, FormatDOCX: docx}}).exportAll(t)
			for _, format := range gateFormats {
				if !errors.Is(errs[format], shared.ErrValidation) {
					t.Errorf("%s: want ErrValidation, got %v (seal %q)", format, errs[format], seals[format])
				}
			}
			// All four entry points (Generate, BuildEngagementPublication, Render HTML,
			// Render DOCX) must have reached the evidence gate through the narrow read;
			// a format error raised before loading findings would never get here.
			if repo.narrowCalls != 4 {
				t.Fatalf("narrow calls = %d, want 4 (one per entry point)", repo.narrowCalls)
			}
			if calls := pdf.calls + html.calls + docx.calls; calls != 0 {
				t.Fatalf("a blocked report reached a renderer %d time(s)", calls)
			}
		})
	}
}
