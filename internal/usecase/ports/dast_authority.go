package ports

import (
	"context"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/agent"
	"github.com/KKloudTarus/synapse-ce/internal/domain/dastprobe"
	"github.com/KKloudTarus/synapse-ce/internal/domain/dastrun"
	"github.com/KKloudTarus/synapse-ce/internal/domain/evidence"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
)

// DASTRunJob is the original, atomically queued verifier configuration.
type DASTRunJob struct {
	TenantID shared.ID       `json:"tenant_id"`
	RunID    shared.ID       `json:"run_id"`
	Probe    dastprobe.Probe `json:"probe"`
}

// DASTApprovalConsumer binds a consumed approval to exactly one durable run.
// Durable callers must use this capability inside the custody transaction;
// absence must never fall back to the synchronous Consume operation.
type DASTApprovalConsumer interface {
	ConsumeForDASTRun(ctx context.Context, actionID, runID shared.ID) error
}

// DASTApprovalOwnership is the stored consumption state of the approval a durable run binds to.
type DASTApprovalOwnership struct {
	// Consumed reports that the approval is no longer available for use.
	Consumed bool
	// ConsumedBy is the durable run the consumption is bound to; zero when the consumption is unbound.
	ConsumedBy shared.ID
}

// DASTApprovalOwnershipReader reads an approval's stored consumption state, so a status read can tell
// a run that never consumed its approval from legacy custody whose receipt has no run-bound id.
type DASTApprovalOwnershipReader interface {
	DASTApprovalOwnership(ctx context.Context, actionID shared.ID) (DASTApprovalOwnership, error)
}

// DASTProbeApprovalReader reads who proposed the verifier probe that confirmed a judgment.
type DASTProbeApprovalReader interface {
	// DASTProbeSelfApproved reports whether the stored approvals and the audit log show that verifier also
	// proposed the probe of run. A verdict sealed without a durable run is matched to every probe of the
	// judgment that verifier approved before approvals named their proposer. Missing records report false.
	DASTProbeSelfApproved(ctx context.Context, engagementID, judgmentID, runID shared.ID, verifier string) (bool, error)
}

// DASTRunAuthorization contains persisted authority, never requester metadata.
// The evidence records are targeted indexed reads, not an engagement-wide scan.
type DASTRunAuthorization struct {
	Run         dastrun.Run
	Job         DASTRunJob
	Action      agent.ProposedAction
	Decision    agent.ApprovalDecision
	ConsumedBy  shared.ID
	Admission   evidence.Evidence
	Consumption evidence.Evidence
	GrantIssued bool
}

// DASTRunAuthority is the durable, single-use verifier grant boundary.
type DASTRunAuthority interface {
	GetDASTRunAuthorization(ctx context.Context, tenantID, runID shared.ID) (DASTRunAuthorization, error)
	// ClaimDASTRunGrant commits independently, rechecking the complete expected
	// authority and running owner under locks. Only one caller may succeed.
	// Success means committed; uncertain commit, lost response and restart must
	// never reset issuance. No signed token may escape before this returns nil.
	ClaimDASTRunGrant(ctx context.Context, expected DASTRunAuthorization, at time.Time) error
}

// DASTConsumptionEvidenceID gives each run one immutable indexed custody record.
func DASTConsumptionEvidenceID(runID shared.ID) shared.ID {
	return shared.ID(runID.String() + "-approval-consumed")
}

// DASTConsumptionEvidenceKind is the evidence kind of a DAST approval consumption receipt.
const DASTConsumptionEvidenceKind = "agent_approval_consumed"

// DASTResultEvidenceID is the stable identity of the verdict a durable run seals. Binding the verdict to
// the run lets a status read find it after a lost reply or a restart without scanning the ledger.
func DASTResultEvidenceID(runID shared.ID) shared.ID {
	return shared.ID(runID.String() + "-verifier-result")
}

// DASTResultEvidenceKind is the evidence kind of a sealed DAST verifier verdict.
const DASTResultEvidenceKind = "dast_verifier_result"

type DASTApprovalConsumption struct {
	TenantID     shared.ID `json:"tenant_id"`
	EngagementID shared.ID `json:"engagement_id"`
	RunID        shared.ID `json:"run_id"`
	ActionID     shared.ID `json:"action_id"`
	Actor        string    `json:"actor"`
	AdmissionID  shared.ID `json:"admission_id"`
}
