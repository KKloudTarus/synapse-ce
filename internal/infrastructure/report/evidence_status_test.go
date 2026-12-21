package report

import (
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

// TestEvidenceStatusFollowsTheVerdict pins the PDF custody line to the stored verdict: a failed
// or unverified ledger reads FAILED even with zero records, never "no evidence recorded".
func TestEvidenceStatusFollowsTheVerdict(t *testing.T) {
	for _, tc := range []struct {
		name    string
		insight ports.ReportInsight
		want    string
	}{
		{"intact empty", ports.ReportInsight{EvidenceIntact: true}, "no evidence recorded"},
		{"intact populated", ports.ReportInsight{EvidenceIntact: true, EvidenceCount: 3}, "VERIFIED – evidence chain intact"},
		{"failed populated", ports.ReportInsight{EvidenceCount: 3}, "FAILED – evidence chain broken"},
		{"failed empty", ports.ReportInsight{}, "FAILED – evidence chain broken"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := evidenceStatus(tc.insight); got != tc.want {
				t.Fatalf("evidenceStatus = %q, want %q", got, tc.want)
			}
		})
	}
}
