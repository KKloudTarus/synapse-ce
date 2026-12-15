package dastrun

import (
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
)

func TestResolveOutcome(t *testing.T) {
	at := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	run := func(status RunStatus, code, evidence string) Run {
		r := Run{ID: "r1", Status: status, ErrorCode: code, EvidenceID: shared.ID(evidence)}
		if status.Terminal() {
			r.FinishedAt = &at
		}
		return r
	}
	receipt := Custody{ReceiptID: "r1-approval-consumed"}
	sealed := Custody{ReceiptID: "r1-approval-consumed", ResultID: "r1-verifier-result"}
	unconsumed := Custody{Approval: ApprovalCustody{Read: true}}
	legacy := Custody{Approval: ApprovalCustody{Read: true, Consumed: true}}
	otherRun := Custody{Approval: ApprovalCustody{Read: true, Consumed: true, ConsumedBy: "r2"}}
	boundNoReceipt := Custody{Approval: ApprovalCustody{Read: true, Consumed: true, ConsumedBy: "r1"}}
	for _, tc := range []struct {
		name    string
		run     Run
		custody Custody
		state   OutcomeState
		reason  OutcomeReason
		result  string
	}{
		{"queued", run(RunQueued, "", ""), Custody{}, OutcomePending, ReasonQueued, ""},
		{"recorded success", run(RunSucceeded, "", "ev-1"), Custody{}, OutcomeCommitted, ReasonRecordedSuccess, "ev-1"},
		{"recorded success keeps the run-bound verdict", run(RunSucceeded, "", "ev-1"), sealed, OutcomeCommitted, ReasonRecordedSuccess, "r1-verifier-result"},
		{"recorded failure with a named cause", run(RunFailed, "forbidden", ""), receipt, OutcomeFailed, ReasonRecordedFailure, ""},
		{"egress unavailable is a named cause", run(RunFailed, "egress_unavailable", ""), Custody{}, OutcomeFailed, ReasonRecordedFailure, ""},
		{"interrupted with verdict sealed", run(RunFailed, "interrupted", ""), sealed, OutcomeCommitted, ReasonResultSealed, "r1-verifier-result"},
		{"interrupted after consumption", run(RunFailed, "interrupted", ""), receipt, OutcomeUnresolved, ReasonConsumedNoResult, ""},
		{"interrupted before consumption", run(RunFailed, "interrupted", ""), unconsumed, OutcomeFailed, ReasonNotConsumed, ""},
		{"interrupted with the approval consumed by another run", run(RunFailed, "interrupted", ""), otherRun, OutcomeFailed, ReasonNotConsumed, ""},
		{"interrupted with legacy unbound consumption", run(RunFailed, "interrupted", ""), legacy, OutcomeUnresolved, ReasonLegacyCustody, ""},
		{"interrupted with bound consumption but no receipt", run(RunFailed, "interrupted", ""), boundNoReceipt, OutcomeUnresolved, ReasonInconsistent, ""},
		{"interrupted with the approval state unread", run(RunFailed, "interrupted", ""), Custody{}, OutcomeUnresolved, ReasonApprovalUnread, ""},
		{"dead-lettered after consumption", run(RunFailed, "dead_lettered", ""), receipt, OutcomeUnresolved, ReasonConsumedNoResult, ""},
		{"dead-lettered before consumption", run(RunFailed, "dead_lettered", ""), unconsumed, OutcomeFailed, ReasonNotConsumed, ""},
		{"dead-lettered with legacy unbound consumption", run(RunFailed, "dead_lettered", ""), legacy, OutcomeUnresolved, ReasonLegacyCustody, ""},
		{"running with verdict sealed", run(RunRunning, "", ""), sealed, OutcomeCommitted, ReasonResultSealed, "r1-verifier-result"},
		{"running after consumption", run(RunRunning, "", ""), receipt, OutcomeUnresolved, ReasonConsumedNoResult, ""},
		{"running before consumption stays unresolved", run(RunRunning, "", ""), Custody{}, OutcomeUnresolved, ReasonAwaitingConsume, ""},
		{"verdict without receipt", run(RunFailed, "interrupted", ""), Custody{ResultID: "r1-verifier-result"}, OutcomeUnresolved, ReasonInconsistent, "r1-verifier-result"},
		{"foreign link under a reserved id", run(RunFailed, "interrupted", ""), Custody{Inconsistent: true}, OutcomeUnresolved, ReasonInconsistent, ""},
		{"foreign link overrides a recorded success", run(RunSucceeded, "", "ev-1"), Custody{Inconsistent: true}, OutcomeUnresolved, ReasonInconsistent, ""},
		{"unread custody never reads as failed", run(RunFailed, "interrupted", ""), Custody{Unread: true}, OutcomeUnresolved, ReasonCustodyUnread, ""},
		{"unread custody keeps a recorded failure", run(RunFailed, "forbidden", ""), Custody{Unread: true}, OutcomeFailed, ReasonRecordedFailure, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := ResolveOutcome(tc.run, tc.custody)
			if got.State != tc.state || got.Reason != tc.reason {
				t.Fatalf("outcome = %s/%s, want %s/%s", got.State, got.Reason, tc.state, tc.reason)
			}
			if got.ResultID.String() != tc.result {
				t.Fatalf("result id = %q, want %q", got.ResultID, tc.result)
			}
			if got.ReceiptID != tc.custody.ReceiptID {
				t.Fatalf("receipt id = %q, want %q", got.ReceiptID, tc.custody.ReceiptID)
			}
		})
	}
}
