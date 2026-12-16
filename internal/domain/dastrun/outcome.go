package dastrun

import (
	"strings"

	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
)

// OutcomeState is what a caller can rely on about a run after losing the reply that reported it. It is
// derived from the run record and the run's custody evidence, never stored, so reading it changes nothing.
type OutcomeState string

const (
	// OutcomePending: the run is queued and nothing has been consumed or executed.
	OutcomePending OutcomeState = "pending"
	// OutcomeCommitted: the run has a recorded success, or its verdict is sealed in custody.
	OutcomeCommitted OutcomeState = "committed"
	// OutcomeFailed: the run failed, and when the record does not say why, no approval was consumed for it.
	OutcomeFailed OutcomeState = "failed"
	// OutcomeUnresolved: the evidence does not settle the outcome. The approval may have been consumed and
	// the target may have been probed, so the run must not be treated as safe to repeat.
	OutcomeUnresolved OutcomeState = "unresolved"
)

// OutcomeReason is the bounded machine reason for an OutcomeState.
type OutcomeReason string

const (
	ReasonQueued           OutcomeReason = "queued"
	ReasonRecordedSuccess  OutcomeReason = "recorded_success"
	ReasonRecordedFailure  OutcomeReason = "recorded_failure"
	ReasonResultSealed     OutcomeReason = "result_sealed"
	ReasonNotConsumed      OutcomeReason = "approval_not_consumed"
	ReasonConsumedNoResult OutcomeReason = "consumed_without_result"
	ReasonAwaitingConsume  OutcomeReason = "running_before_consumption"
	ReasonInconsistent     OutcomeReason = "inconsistent_custody"
	ReasonCustodyUnread    OutcomeReason = "custody_unavailable"
	// ReasonApprovalUnread: the approval's stored consumption state was not read, so a missing receipt
	// proves nothing.
	ReasonApprovalUnread OutcomeReason = "approval_unavailable"
	// ReasonLegacyCustody: the approval was consumed without being bound to a run. Releases before the
	// run-bound receipt sealed the receipt under a generated id, so a missing run-bound receipt does not
	// show that this run left the approval unconsumed.
	ReasonLegacyCustody OutcomeReason = "legacy_custody"
	// ReasonRecordChanging: the run record kept changing while its custody was read, so no consistent
	// pairing of record and custody was observed.
	ReasonRecordChanging OutcomeReason = "record_changing"
)

// Custody is the run's custody evidence as found in the ledger. A zero id means the link is absent. The
// caller has already checked that each present link is the expected kind and binds this run.
type Custody struct {
	// ReceiptID is the approval consumption receipt sealed in the same transaction that consumed the
	// approval for this run.
	ReceiptID shared.ID
	// ResultID is the verdict the probe sealed for this run.
	ResultID shared.ID
	// Inconsistent marks a link that exists under the run's reserved id but does not bind this run.
	Inconsistent bool
	// Unread means the ledger was not consulted (no custody reader is wired). An absent id then proves
	// nothing, so a run whose record does not name its end resolves as unresolved, never as failed.
	Unread bool
	// Approval is the stored consumption state of the approval the run binds to. It decides whether a
	// missing receipt means the approval was never consumed for this run.
	Approval ApprovalCustody
}

// ApprovalCustody is the stored consumption state of a run's approval.
type ApprovalCustody struct {
	// Read is false when the approval state was not consulted.
	Read bool
	// Consumed reports that the approval is no longer available for use.
	Consumed bool
	// ConsumedBy is the durable run the consumption is bound to. The run-bound consumption and its
	// run-bound receipt commit in one transaction. A consumption with no bound run predates that
	// contract, or came from the synchronous path.
	ConsumedBy shared.ID
}

// Outcome is the readable state of a run: the state, its reason, and the custody ids it rests on.
type Outcome struct {
	State     OutcomeState  `json:"state"`
	Reason    OutcomeReason `json:"reason"`
	ReceiptID shared.ID     `json:"receipt_id,omitempty"`
	ResultID  shared.ID     `json:"result_evidence_id,omitempty"`
}

// recordedCauseUnknown reports whether a failed record leaves its cause unnamed. That covers the codes
// written when the worker could not observe how the run ended (a redelivery found it running, or the
// job was dead-lettered) and an absent or blank code, which the validator and schema accept on older
// rows. For these records the custody evidence decides the outcome; every other code is a named cause.
func recordedCauseUnknown(code string) bool {
	switch strings.TrimSpace(code) {
	case "", "interrupted", "dead_lettered":
		return true
	default:
		return false
	}
}

// ApprovalDecides reports whether the approval's stored state can change the outcome ResolveOutcome
// returns for this record and ledger custody. The record and the ledger decide every other case: a
// queued run, a recorded success, a failure that names its cause, an unread ledger, a run still
// running, and any run with a receipt, a verdict or an inconsistent link. Callers read the approval
// only when this returns true, so a run whose approval row is gone still reads from its record.
func ApprovalDecides(r Run, c Custody) bool {
	switch {
	case c.Inconsistent, c.Unread:
		return false
	case r.Status == RunQueued, r.Status == RunSucceeded, r.Status == RunRunning:
		return false
	case r.Status == RunFailed && !recordedCauseUnknown(r.ErrorCode):
		return false
	case !c.ResultID.IsZero(), !c.ReceiptID.IsZero():
		return false
	default:
		return true
	}
}

// ResolveOutcome derives the readable outcome of a run from its record and its custody evidence.
//
// The record decides when it observed the end of the run: queued, succeeded, or failed with a code that
// names the cause. When it did not (the run is still running, failed as interrupted or dead-lettered, or
// failed with an absent or blank code), the custody evidence decides. A sealed verdict means the probe
// finished and its result is durable. A receipt without a verdict means the approval was consumed but
// the probe's end is unknown, so the state is unresolved. No receipt on an interrupted run means the approval was never consumed for it only when
// the stored approval says so: still unconsumed, or consumed by another run. A consumption bound to no run
// is legacy custody whose receipt carries a generated id, so the outcome stays unresolved.
func ResolveOutcome(r Run, c Custody) Outcome {
	out := Outcome{ReceiptID: c.ReceiptID, ResultID: c.ResultID}
	switch {
	case c.Inconsistent:
		out.State, out.Reason = OutcomeUnresolved, ReasonInconsistent
	case r.Status == RunQueued:
		out.State, out.Reason = OutcomePending, ReasonQueued
	case r.Status == RunSucceeded:
		out.State, out.Reason = OutcomeCommitted, ReasonRecordedSuccess
		if out.ResultID.IsZero() {
			out.ResultID = r.EvidenceID
		}
	case r.Status == RunFailed && !recordedCauseUnknown(r.ErrorCode):
		out.State, out.Reason = OutcomeFailed, ReasonRecordedFailure
	case c.Unread:
		out.State, out.Reason = OutcomeUnresolved, ReasonCustodyUnread
	case !c.ResultID.IsZero() && c.ReceiptID.IsZero():
		// A verdict is sealed only after the consumption receipt commits; a verdict without one is not a
		// state this product writes.
		out.State, out.Reason = OutcomeUnresolved, ReasonInconsistent
	case !c.ResultID.IsZero():
		out.State, out.Reason = OutcomeCommitted, ReasonResultSealed
	case !c.ReceiptID.IsZero():
		out.State, out.Reason = OutcomeUnresolved, ReasonConsumedNoResult
	case r.Status == RunRunning:
		out.State, out.Reason = OutcomeUnresolved, ReasonAwaitingConsume
	case !c.Approval.Read:
		out.State, out.Reason = OutcomeUnresolved, ReasonApprovalUnread
	case c.Approval.Consumed && c.Approval.ConsumedBy == r.ID:
		// The run-bound consumption commits with its run-bound receipt; one without the other is not a
		// state this product writes.
		out.State, out.Reason = OutcomeUnresolved, ReasonInconsistent
	case c.Approval.Consumed && c.Approval.ConsumedBy.IsZero():
		out.State, out.Reason = OutcomeUnresolved, ReasonLegacyCustody
	default:
		out.State, out.Reason = OutcomeFailed, ReasonNotConsumed
	}
	return out
}
