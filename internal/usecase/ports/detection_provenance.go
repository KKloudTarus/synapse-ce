package ports

import (
	"context"

	"github.com/KKloudTarus/synapse-ce/internal/domain/detectionprovenance"
	"github.com/KKloudTarus/synapse-ce/internal/domain/fleetagent"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
)

// DetectionProvenanceStore retains an updatable current projection plus an append-only history.
// The caller supplies complete domain transitions; implementations enforce tenant isolation and
// idempotency on the transition sequence.
type DetectionProvenanceStore interface {
	FleetAuditIntentStore
	// QueueReconciliationAudit retains the first failure observation for the given key, including its
	// timestamp. Repeated observations must match all other fields, even after delivery.
	QueueReconciliationAudit(ctx context.Context, intent FleetAuditIntent) error
	AdmitPending(ctx context.Context, current detectionprovenance.Current, received detectionprovenance.Transition) error
	AppendTransition(ctx context.Context, transition detectionprovenance.Transition) error
	Current(ctx context.Context, engagementID, detectionID shared.ID) (detectionprovenance.Current, bool, error)
	ListCurrent(ctx context.Context, engagementID shared.ID) ([]detectionprovenance.Current, error)
	// ListPending returns at most limit pending detections of the tenant bound to ctx, ordered by engagement
	// and detection id, that sort after the cursor. The zero cursor starts at the first. A page shorter than
	// limit is the last. A detection that stops being pending between pages does not move the cursor, so a
	// pass that completes detections as it reads still visits every one it started with exactly once.
	ListPending(ctx context.Context, after PendingCursor, limit int) ([]detectionprovenance.Current, error)
	// ListEngagementPending returns at most limit pending detections of one engagement of the tenant bound
	// to ctx, ordered by detection id, that sort after afterDetectionID. The zero id starts at the first. A
	// page shorter than limit is the last, and the cursor behaves as in ListPending. A page reads pending
	// rows only, so its cost follows the engagement's pending backlog, not the size of its history.
	ListEngagementPending(ctx context.Context, engagementID, afterDetectionID shared.ID, limit int) ([]detectionprovenance.Current, error)
	ListTransitions(ctx context.Context, engagementID, detectionID shared.ID) ([]detectionprovenance.Transition, error)
	ListReceivedTransitions(ctx context.Context, engagementID shared.ID) ([]detectionprovenance.Transition, error)
}

// PendingCursor is the position after which a ListPending page starts: the engagement and detection id of
// the last row of the previous page.
type PendingCursor struct {
	EngagementID shared.ID
	DetectionID  shared.ID
}

// MaxPendingPage caps the limit of a ListPending page. Each row carries its durable pending input.
const MaxPendingPage = 1000

// PendingDetectionReconciler repairs attributed detections after their referenced telemetry becomes durable.
type PendingDetectionReconciler interface {
	// ResumePendingDetections starts strictly after the cursor for the tenant in ctx. An incomplete
	// row interrupted after earlier attempts is retried first on the next visit. An interrupted first
	// row yields until wrap. Page read failures preserve the starting cursor for that page.
	// A zero cursor starts a new scan at the beginning of the backlog.
	ResumePendingDetections(ctx context.Context, after PendingCursor) (completed int, next PendingCursor, err error)
}

// DetectionReconciliationTenantStore enumerates tenant scopes for startup and background repair.
type DetectionReconciliationTenantStore interface {
	ListTenantIDs(ctx context.Context) ([]shared.ID, error)
}

// TelemetryReferenceResolver confirms whether causal event references are durable in the existing
// telemetry transport store. A resolver must return false rather than infer durability from a host or time.
type TelemetryReferenceStatus string

const (
	TelemetryReferencesMissing       TelemetryReferenceStatus = "missing"
	TelemetryReferencesDurable       TelemetryReferenceStatus = "durable"
	TelemetryReferencesContradictory TelemetryReferenceStatus = "contradictory"
)

type TelemetryReferenceResolver interface {
	ResolveTelemetryReferences(ctx context.Context, agentID, assetID shared.ID, redactionPolicyDigest string, refs []fleetagent.TelemetryReference) (TelemetryReferenceStatus, error)
}
