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
		{"running before consumption stays unresolved", run(RunRunning, "", ""), unconsumed, OutcomeUnresolved, ReasonAwaitingConsume, ""},
		{"running with the approval consumed by another run", run(RunRunning, "", ""), otherRun, OutcomeUnresolved, ReasonAwaitingConsume, ""},
		{"running with legacy unbound consumption", run(RunRunning, "", ""), legacy, OutcomeUnresolved, ReasonLegacyCustody, ""},
		{"running with bound consumption but no receipt", run(RunRunning, "", ""), boundNoReceipt, OutcomeUnresolved, ReasonInconsistent, ""},
		{"running with the approval state unread", run(RunRunning, "", ""), Custody{}, OutcomeUnresolved, ReasonApprovalUnread, ""},
		{"verdict without receipt", run(RunFailed, "interrupted", ""), Custody{ResultID: "r1-verifier-result"}, OutcomeUnresolved, ReasonInconsistent, "r1-verifier-result"},
		{"foreign link under a reserved id", run(RunFailed, "interrupted", ""), Custody{Inconsistent: true}, OutcomeUnresolved, ReasonInconsistent, ""},
		{"foreign link overrides a recorded success", run(RunSucceeded, "", "ev-1"), Custody{Inconsistent: true}, OutcomeUnresolved, ReasonInconsistent, ""},
		{"unread custody never reads as failed", run(RunFailed, "interrupted", ""), Custody{Unread: true}, OutcomeUnresolved, ReasonCustodyUnread, ""},
		{"unread custody keeps a recorded failure", run(RunFailed, "forbidden", ""), Custody{Unread: true}, OutcomeFailed, ReasonRecordedFailure, ""},
		{"blank code with only a receipt stays unresolved", run(RunFailed, "", ""), receipt, OutcomeUnresolved, ReasonConsumedNoResult, ""},
		{"whitespace code with only a receipt stays unresolved", run(RunFailed, " \t", ""), receipt, OutcomeUnresolved, ReasonConsumedNoResult, ""},
		{"blank code with verdict sealed", run(RunFailed, "", ""), sealed, OutcomeCommitted, ReasonResultSealed, "r1-verifier-result"},
		{"blank code before consumption", run(RunFailed, "", ""), unconsumed, OutcomeFailed, ReasonNotConsumed, ""},
		{"blank code with legacy unbound consumption", run(RunFailed, "", ""), legacy, OutcomeUnresolved, ReasonLegacyCustody, ""},
		{"blank code with the approval state unread", run(RunFailed, "", ""), Custody{}, OutcomeUnresolved, ReasonApprovalUnread, ""},
		{"blank code with unread custody", run(RunFailed, "", ""), Custody{Unread: true}, OutcomeUnresolved, ReasonCustodyUnread, ""},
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

// ApprovalDecides is true exactly when the approval's stored state can change the outcome: whenever
// it is false, every approval state resolves to the same outcome.
func TestApprovalDecidesMatchesResolveOutcome(t *testing.T) {
	at := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	runs := []Run{
		{ID: "r1", Status: RunQueued},
		{ID: "r1", Status: RunRunning},
		{ID: "r1", Status: RunSucceeded, EvidenceID: "ev-1", FinishedAt: &at},
		{ID: "r1", Status: RunFailed, ErrorCode: "egress_unavailable", FinishedAt: &at},
		{ID: "r1", Status: RunFailed, ErrorCode: "interrupted", FinishedAt: &at},
		{ID: "r1", Status: RunFailed, ErrorCode: "dead_lettered", FinishedAt: &at},
		{ID: "r1", Status: RunFailed, FinishedAt: &at},
	}
	ledgers := []Custody{
		{},
		{Unread: true},
		{Inconsistent: true},
		{ReceiptID: "r1-approval-consumed"},
		{ReceiptID: "r1-approval-consumed", ResultID: "r1-verifier-result"},
		{ResultID: "r1-verifier-result"},
	}
	approvals := []ApprovalCustody{
		{},
		{Read: true},
		{Read: true, Consumed: true},
		{Read: true, Consumed: true, ConsumedBy: "r1"},
		{Read: true, Consumed: true, ConsumedBy: "r2"},
	}
	decidingRecords := 0
	for _, r := range runs {
		for _, ledger := range ledgers {
			outcomes := map[Outcome]bool{}
			for _, approval := range approvals {
				c := ledger
				c.Approval = approval
				outcomes[ResolveOutcome(r, c)] = true
			}
			decides := ApprovalDecides(r, ledger)
			if !decides && len(outcomes) != 1 {
				t.Fatalf("run %s/%s with ledger %+v: approval changes the outcome %v, but ApprovalDecides is false", r.Status, r.ErrorCode, ledger, outcomes)
			}
			if decides {
				decidingRecords++
				if len(outcomes) == 1 {
					t.Fatalf("run %s/%s with ledger %+v: ApprovalDecides is true, but every approval gives %v", r.Status, r.ErrorCode, ledger, outcomes)
				}
			}
		}
	}
	if decidingRecords != 4 {
		t.Fatalf("approval decides %d record and ledger pairs; want 4 (running, interrupted, dead-lettered and blank-code records with an empty ledger)", decidingRecords)
	}
}
