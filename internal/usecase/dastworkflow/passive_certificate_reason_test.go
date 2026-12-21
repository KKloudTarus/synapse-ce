package dastworkflow

import (
	"testing"

	evdom "github.com/KKloudTarus/synapse-ce/internal/domain/evidence"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

// A stopped crawl keeps its certificate category through the sealed record and the report read, so
// a rejected certificate never reloads as a credential failure, and a record without a cause stays
// unknown.
func TestStoppedCrawlCertificateReasonSurvivesReload(t *testing.T) {
	for _, tc := range []struct {
		name, helperReason, reported string
	}{
		{"expired certificate", "certificate_expired", "certificate_expired"},
		{"certificate not valid yet", "certificate_not_yet_valid", "certificate_not_yet_valid"},
		{"certificate for another host", "certificate_mismatched", "certificate_mismatched"},
		{"unknown issuer", "certificate_untrusted", "certificate_untrusted"},
		{"credentials rejected (control)", "authentication_failed", "authentication_failed"},
		{"login unreachable", "login_request_failed", "login_request_failed"},
		{"no cause recorded", "", "unknown"},
		{"raw verifier text", "x509: certificate signed by unknown authority", "unrecognized"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			stored := passiveStopReason(tc.helperReason)
			content := sealedJSON(t, passiveIncompleteRecord{Incomplete: true, Reason: stored, Requests: 0, Skipped: 1})
			phases, omitted := ReportPhases([]evdom.Evidence{{ID: "ev-1", Kind: EvidenceKindStoppedCrawl, Content: content}})
			if omitted != 0 || len(phases) != 1 {
				t.Fatalf("phases=%+v omitted=%d", phases, omitted)
			}
			got := phases[0]
			if got.State != ports.ReportDASTPhaseIncomplete || got.Reason != tc.reported {
				t.Fatalf("reloaded phase state=%q reason=%q, want incomplete/%q", got.State, got.Reason, tc.reported)
			}
		})
	}
}
