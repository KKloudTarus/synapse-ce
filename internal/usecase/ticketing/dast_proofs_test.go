package ticketing_test

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/domain/finding"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	usecase "github.com/KKloudTarus/synapse-ce/internal/usecase/ticketing"
)

type relabelProofs struct{ err error }

func (r relabelProofs) PresentFindings(_ context.Context, _ shared.ID, in []finding.Finding) ([]finding.Finding, error) {
	if r.err != nil {
		return nil, r.err
	}
	return []finding.Finding{in[0].WithInvalidProof()}, nil
}

func TestPreviewShowsReviewedDASTFinding(t *testing.T) {
	f := newWorkflowFixture(t)
	request := usecase.PreviewRequest{TenantID: "tenant-a", MappingID: f.mapping(t, "security-1").ID, FindingID: "finding-a", EngagementID: "eng-a"}

	f.workflow.SetDASTProofs(relabelProofs{})
	preview, err := f.workflow.Preview(t.Context(), request)
	if err != nil || !strings.HasPrefix(preview.Summary, "Title: Proof not valid: ") || !strings.Contains(preview.Description, "Proof not valid") {
		t.Fatalf("preview = %q, %q, %v", preview.Summary, preview.Description, err)
	}

	down := errors.New("store down")
	f.workflow.SetDASTProofs(relabelProofs{err: down})
	if preview, err := f.workflow.Preview(t.Context(), request); !errors.Is(err, down) || preview.Digest != "" {
		t.Errorf("after a failed review: %+v, %v", preview, err)
	}
}
