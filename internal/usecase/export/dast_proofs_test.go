package export

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/domain/finding"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/persistence/memory"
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

func TestSARIFShowsReviewedDASTFindings(t *testing.T) {
	repo := memory.NewFindingRepository()
	if err := repo.Upsert(t.Context(), []finding.Finding{{ID: "f1", EngagementID: "e1", Kind: finding.KindDAST, Severity: shared.SeverityHigh, Status: finding.StatusOpen,
		CWE: "CWE-79", Title: "Runtime-confirmed: xss (CWE-79) at https://app.test/", DedupKey: "dast:active:fp"}}); err != nil {
		t.Fatal(err)
	}
	svc := NewService(repo, fixedClock{}, "v1")
	svc.SetDASTProofs(relabelProofs{})
	log, err := svc.SARIF(t.Context(), "e1")
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(log)
	if err != nil {
		t.Fatal(err)
	}
	if got := string(raw); strings.Contains(got, "Runtime-confirmed") || !strings.Contains(got, "Proof not valid: xss") {
		t.Errorf("SARIF = %s", got)
	}
	down := errors.New("store down")
	svc.SetDASTProofs(relabelProofs{err: down})
	if _, err := svc.SARIF(t.Context(), "e1"); !errors.Is(err, down) {
		t.Errorf("SARIF error = %v", err)
	}
}
