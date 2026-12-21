package report

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/finding"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/persistence/memory"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

type reportRetestReader struct {
	fakeRetestRepo
	latest func(context.Context, shared.ID, []shared.ID) (map[shared.ID]finding.Retest, error)
}

func (r reportRetestReader) LatestReportRetests(ctx context.Context, eng shared.ID, ids []shared.ID) (map[shared.ID]finding.Retest, error) {
	return r.latest(ctx, eng, ids)
}

func (reportRetestReader) ListByEngagementFinding(context.Context, shared.ID, shared.ID) ([]finding.Retest, error) {
	return nil, errors.New("unexpected full history read")
}

func TestRetestReportBatchesOnlySelectedFindings(t *testing.T) {
	ctx := shared.WithTenant(t.Context(), "tenant")
	store := memory.NewRetestRepository()
	when := time.Date(2026, 6, 21, 0, 0, 0, 0, time.UTC)
	for _, row := range []finding.Retest{
		{ID: "z", EngagementID: "e1", FindingID: "f0", At: when, Outcome: finding.RetestRemediated},
		{ID: "a", EngagementID: "e1", FindingID: "f0", At: when, Outcome: finding.RetestStillVulnerable},
		{ID: "b", EngagementID: "e1", FindingID: "f1000", At: when, Outcome: finding.RetestNotReproducible},
		{ID: "c", EngagementID: "e2", FindingID: "f1", At: when, Outcome: finding.RetestStillVulnerable},
	} {
		if err := store.Add(ctx, row); err != nil {
			t.Fatal(err)
		}
	}
	findings := []finding.Finding{{ID: "excluded", Status: finding.StatusOpen}}
	for i := range 1001 {
		findings = append(findings, finding.Finding{ID: shared.ID(fmt.Sprintf("f%d", i)), Status: finding.StatusConfirmed})
	}
	svc, capture := newService(ports.ReportInsight{EvidenceIntact: true}, findings)
	var sizes []int
	svc.retests = reportRetestReader{latest: func(ctx context.Context, eng shared.ID, ids []shared.ID) (map[shared.ID]finding.Retest, error) {
		sizes = append(sizes, len(ids))
		return store.LatestReportRetests(ctx, eng, ids)
	}}
	opts := Options{Format: FormatHTML, Type: TypeRetest, Statuses: []string{"confirmed"}, Sections: []string{SectionRemediation}}
	if _, _, _, err := svc.Render(ctx, "tenant", "e1", opts); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(sizes, []int{1000, 1}) {
		t.Fatalf("latest verdict batch sizes = %v", sizes)
	}
	table := findTable(capture.last, "Remediation Status")
	if table == nil || len(table.Rows) != 2 || table.Rows[0][0] != "f0" || table.Rows[0][3] != "Still vulnerable" ||
		table.Rows[1][0] != "f1000" || table.Rows[1][3] != "Not reproducible" || table.Rows[1][4] != "2026-06-21" {
		t.Fatalf("unexpected verdicts or row order: %+v", table)
	}

	// Hide the batch port to compare the same stored histories, including the timestamp tie.
	batched := capture.last
	svc.retests = struct{ ports.RetestRepository }{store}
	if _, _, _, err := svc.Render(ctx, "tenant", "e1", opts); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(capture.last, batched) {
		t.Fatalf("history-only document differs from batch: %+v vs %+v", capture.last, batched)
	}
}

func TestRetestReportSkipsUnusedReads(t *testing.T) {
	svc, _ := newService(ports.ReportInsight{EvidenceIntact: true}, sampleFindings())
	svc.retests = reportRetestReader{latest: func(context.Context, shared.ID, []shared.ID) (map[shared.ID]finding.Retest, error) {
		return nil, errors.New("unexpected latest verdict read")
	}}
	for _, opts := range []Options{
		{Format: FormatHTML, Type: TypeRetest, Sections: []string{SectionFindings}},
		{Format: FormatHTML, Type: TypeRetest, Statuses: []string{"remediated"}},
		{Format: FormatHTML, Type: TypeSCA, Sections: []string{SectionRemediation}},
	} {
		if _, _, _, err := svc.Render(t.Context(), "", "e1", opts); err != nil {
			t.Errorf("render %+v: %v", opts, err)
		}
	}
}

func TestRetestReportStopsOnIncompleteReads(t *testing.T) {
	readErr := errors.New("read failed")
	for _, tc := range []struct {
		name string
		want error
	}{
		{"read error", readErr},
		{"canceled during read", context.Canceled},
		{"wrong engagement", shared.ErrValidation},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			svc, capture := newService(ports.ReportInsight{EvidenceIntact: true}, sampleFindings())
			svc.retests = reportRetestReader{latest: func(ctx context.Context, eng shared.ID, ids []shared.ID) (map[shared.ID]finding.Retest, error) {
				switch tc.want {
				case readErr:
					return nil, readErr
				case context.Canceled:
					cancel()
				case shared.ErrValidation:
					eng = "other"
				}
				return map[shared.ID]finding.Retest{ids[0]: {EngagementID: eng, FindingID: ids[0], Outcome: finding.RetestRemediated}}, nil
			}}
			data, _, digest, err := svc.Render(ctx, "", "e1", Options{Format: FormatHTML, Type: TypeRetest})
			if !errors.Is(err, tc.want) || len(data) != 0 || digest != "" || capture.last.Title != "" {
				t.Fatalf("rendered incomplete report: title = %q, err = %v", capture.last.Title, err)
			}
		})
	}
}
