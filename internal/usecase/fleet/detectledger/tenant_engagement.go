package detectledger

import (
	"context"
	"errors"
	"fmt"
	"log/slog"

	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

// rejectedEngagementReason is the audit reason of a batch whose engagement is not in the agent's tenant.
const rejectedEngagementReason = "engagement_not_in_tenant"

// errEngagementGateMissing reports a ledger composed without its engagement check. It is a server fault,
// so it maps to a 5xx and the agent keeps its batch.
var errEngagementGateMissing = errors.New("detection ingest has no engagement ownership check")

// SetEngagementOwnership wires the check every batch passes before it writes anything (#1825): the
// engagement the batch names must be a visible engagement of the authenticated agent's tenant. Ingest and
// IngestV2 refuse every batch until it is set.
func (s *Service) SetEngagementOwnership(engagements ports.EngagementTenantChecker) {
	s.engagements = engagements
}

// requireTenantEngagement refuses a batch whose engagement is not a visible engagement of tenantID, the
// tenant of the authenticated credential. The engagement id comes from the request body.
//
// The provenance and projection tables reference engagements(id), and PostgreSQL checks a foreign key as
// the table owner, outside RLS. Without this check an agent could write rows that name another tenant's
// engagement: that tenant could then not delete it, and the answer (admitted, or a foreign-key failure)
// told the agent whether the id existed anywhere. The check runs under the caller's tenant, so another
// tenant's engagement and an id that exists nowhere get the same 403, written to the audit log first. A
// failed check is the server's fault: it reaches the agent as a retryable 500, never as a 4xx the shipper
// would treat as final.
func (s *Service) requireTenantEngagement(ctx context.Context, rejectAction string, tenantID, agentID, engagementID shared.ID, sequence uint64, keyID string) error {
	if s.engagements == nil {
		return errEngagementGateMissing
	}
	visible, err := s.engagements.EngagementInTenant(ctx, tenantID, engagementID)
	if err != nil {
		return internalError{op: "check detection batch engagement", cause: err}
	}
	if visible {
		return nil
	}
	if auditErr := s.recordAudit(ctx, rejectAction, agentID.String(), map[string]string{
		"engagement": engagementID.String(), "sequence": fmt.Sprint(sequence),
		"key_id": keyID, "reason": rejectedEngagementReason,
	}); auditErr != nil {
		return fmt.Errorf("%w: audit rejected detection batch: %v", shared.ErrSaturated, auditErr)
	}
	return fmt.Errorf("%w: engagement %s is not an engagement of the agent's tenant", shared.ErrForbidden, engagementID)
}

// internalError carries a server-side failure back to the agent without its classification. InternalOnly
// makes the HTTP layer emit a safe diagnostic and answer a generic, retryable 500. Unwrap keeps the cause for
// callers in process.
//
// IngestV2 uses it for reconciliation failures after admission. A store sentinel must not turn a
// retryable server fault into a 4xx that makes the shipper discard the signed batch.
type internalError struct {
	op    string
	cause error
}

func (e internalError) Error() string { return e.op + ": " + e.cause.Error() }

func (e internalError) Unwrap() error { return e.cause }

func (e internalError) LogValue() slog.Value {
	var failures *reconcileFailures
	if errors.As(e.cause, &failures) {
		return slog.GroupValue(slog.String("operation", e.op), slog.Int("failed_detections", failures.count))
	}
	return slog.GroupValue(slog.String("operation", e.op))
}

// InternalOnly marks the error for the HTTP error mapper: log it, answer 500.
func (internalError) InternalOnly() {}
