package dastworkflow

import (
	"context"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

// Each active-phase certificate category survives sealing and both report read paths. A record
// without a cause reloads as unknown, raw text as unrecognized, and a complete phase keeps no
// reason.
func TestActiveCertificateReasonSurvivesReload(t *testing.T) {
	for _, tc := range []struct {
		name       string
		incomplete bool
		reason     string
		state      string
		reported   string
	}{
		{"expired certificate", true, "certificate_expired", "incomplete", "certificate_expired"},
		{"certificate not valid yet", true, "certificate_not_yet_valid", "incomplete", "certificate_not_yet_valid"},
		{"certificate for another host", true, "certificate_mismatched", "incomplete", "certificate_mismatched"},
		{"unknown issuer", true, "certificate_untrusted", "incomplete", "certificate_untrusted"},
		{"no cause recorded", true, "", "incomplete", "unknown"},
		{"raw verifier text", true, "x509: certificate signed by unknown authority", "incomplete", "unrecognized"},
		{"complete control", false, "certificate_expired", "complete", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			wf, _ := workflowForTest(t, &fakeRunner{}, &fakeApplier{})
			active, err := wf.promoteActive(ctx, "eng-1", "https://scan.example.test", "reviewer", "",
				ports.DASTActiveOutcome{Incomplete: tc.incomplete, Reason: tc.reason})
			if err != nil {
				t.Fatal(err)
			}
			items, err := wf.evidence.List(ctx, "eng-1")
			if err != nil {
				t.Fatal(err)
			}
			phases, omitted := ReportPhases(items)
			if omitted != 0 || len(phases) != 1 || phases[0].Phase != "active" || phases[0].State != tc.state || phases[0].Reason != tc.reported {
				t.Fatalf("reloaded phases=%+v omitted=%d, want active/%s with reason %q", phases, omitted, tc.state, tc.reported)
			}

			presented := ScanResult{Active: &active}.Presentation()
			wantActiveState := "complete"
			if tc.incomplete {
				wantActiveState = "incomplete"
			}
			if presented.PhaseStatus.Active.State != wantActiveState || presented.PhaseStatus.Active.Reason != tc.reported {
				t.Fatalf("presented active status=%+v, want %s with reason %q", presented.PhaseStatus.Active, wantActiveState, tc.reported)
			}
			if tc.incomplete {
				if !presented.Incomplete || presented.Reason != tc.reported || presented.Active == nil || presented.Active.Reason != tc.reported {
					t.Fatalf("presented incomplete=%v reason=%q active=%+v, want reason %q", presented.Incomplete, presented.Reason, presented.Active, tc.reported)
				}
			} else if presented.Incomplete || presented.Reason != "" || presented.Active == nil || presented.Active.Reason != "" {
				t.Fatalf("presented complete incomplete=%v reason=%q active=%+v, want no reason", presented.Incomplete, presented.Reason, presented.Active)
			}
		})
	}
}
