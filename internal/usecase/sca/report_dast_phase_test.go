package sca

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/engagement"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/persistence/memory"
	reportinfra "github.com/KKloudTarus/synapse-ce/internal/infrastructure/report"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/dastworkflow"
	evidenceuc "github.com/KKloudTarus/synapse-ce/internal/usecase/evidence"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
	reportuc "github.com/KKloudTarus/synapse-ce/internal/usecase/report"
)

// TestStoredDASTPhasesInEveryReportFormat seals DAST phase records with the payload types the scan
// workflow writes, then reads the rendered PDF, HTML and DOCX text back against those records.
func TestStoredDASTPhasesInEveryReportFormat(t *testing.T) {
	ctx := shared.WithTenant(t.Context(), shared.DefaultTenant)
	eng := &engagement.Engagement{ID: "e-dast", Name: "Stored activity review", Status: engagement.StatusDraft}
	eng.Audit.UpdatedAt = time.Unix(100, 0).UTC()
	marshal := func(value any) []byte {
		raw, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	type record struct {
		kind    string
		content []byte
	}
	passive := record{dastworkflow.EvidenceKindScanProofs, marshal([]ports.DASTProof{{CheckID: "missing-hsts", Hash: "sha256-passive"}})}
	activeComplete := record{dastworkflow.EvidenceKindActiveSet, marshal(dastworkflow.ActiveScanResult{Requests: 41, InsertionPoints: 6, Proofs: []ports.DASTActiveProof{}})}
	activeBudget := record{dastworkflow.EvidenceKindActiveSet, marshal(dastworkflow.ActiveScanResult{Requests: 137, InsertionPoints: 9, Skipped: 4, Incomplete: true, Reason: "request_budget", Proofs: []ports.DASTActiveProof{}})}
	unrelated := record{"agent_approval_consumed", []byte(`{"incomplete":false}`)}
	corrupt := record{dastworkflow.EvidenceKindActiveSet, []byte(`{"requests":12}`)}
	for _, tc := range []struct {
		name        string
		records     []record
		want, avoid []string
	}{
		{
			name:    "complete",
			records: []record{passive, activeComplete},
			want:    []string{"Recorded DAST phases: 2, read from sealed evidence.", "scan-sequence-1", "scan-sequence-2", "passive", "active", "41"},
			avoid:   []string{"incomplete", "unreadable", "request_budget"},
		},
		{
			name:    "incomplete",
			records: []record{activeBudget},
			want:    []string{"Recorded DAST phases: 1, read from sealed evidence.", "1 recorded DAST phase(s) are incomplete or unreadable.", "scan-sequence-1", "incomplete", "request_budget", "137", "9"},
		},
		{
			name:    "absent",
			records: []record{unrelated},
			avoid:   []string{"DAST phase", "request_budget", "scan-sequence-1 "},
		},
		{
			name:    "unreadable record",
			records: []record{corrupt},
			want:    []string{"1 recorded DAST phase(s) are incomplete or unreadable.", "unreadable", "unknown"},
			avoid:   []string{" 12 "},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ids := &sequenceIDs{}
			vault, err := evidenceuc.NewService(&fakeEvidence{}, nil, &fakeAudit{}, fakeClock{t: time.Unix(90, 0).UTC()}, ids)
			if err != nil {
				t.Fatal(err)
			}
			for _, r := range tc.records {
				if _, err := vault.Seal(ctx, eng.ID, r.kind, r.content, "operator-a"); err != nil {
					t.Fatal(err)
				}
			}
			docs := reportuc.NewService(&fakeEngRepo{eng: eng}, memory.NewFindingRepository(), nil, nil, reportinfra.NewRenderer(), &Service{evidence: vault}, fakeClock{}, "test")
			docs.RegisterFormat(reportuc.FormatHTML, reportinfra.NewHTMLRenderer())
			docs.RegisterFormat(reportuc.FormatDOCX, reportinfra.NewDOCXRenderer())
			for _, format := range []string{reportuc.FormatHTML, reportuc.FormatDOCX, "pdf"} {
				t.Run(format, func(t *testing.T) {
					render := func() []byte {
						var data []byte
						var err error
						if format == "pdf" {
							data, _, err = docs.Generate(ctx, shared.DefaultTenant, eng.ID)
						} else {
							data, _, _, err = docs.Render(ctx, shared.DefaultTenant, eng.ID, reportuc.Options{Format: format})
						}
						if err != nil {
							t.Fatal(err)
						}
						return data
					}
					data := render()
					if !bytes.Equal(data, render()) {
						t.Fatal("same stored records changed on repeat render")
					}
					text := storedReportText(t, format, data)
					for _, phrase := range tc.want {
						if !strings.Contains(text, phrase) {
							t.Errorf("missing %q", phrase)
						}
					}
					for _, phrase := range tc.avoid {
						if i := strings.Index(text, phrase); i >= 0 {
							t.Errorf("unsupported %q in %q", phrase, text[max(0, i-200):min(len(text), i+200)])
						}
					}
				})
			}
		})
	}
}
