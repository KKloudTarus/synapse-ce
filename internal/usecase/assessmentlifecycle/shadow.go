package assessmentlifecycle

import (
	"context"
	"errors"
	"fmt"

	cmpdom "github.com/KKloudTarus/synapse-ce/internal/domain/assessmentcomparison"
	"github.com/KKloudTarus/synapse-ce/internal/domain/assessmentsnapshot"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	comparisonuc "github.com/KKloudTarus/synapse-ce/internal/usecase/assessmentcomparison"
	snapshotuc "github.com/KKloudTarus/synapse-ce/internal/usecase/assessmentsnapshot"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

// ShadowCoordinator turns a sealed native scan run into a Snapshot and queues
// the directed lifecycle comparison, without exposing lifecycle reads. Tenant
// rollout is checked on every callback so wiring it does not broaden rollout.
type ShadowCoordinator struct {
	cycles      ports.AssessmentCycleRepository
	snapshots   ports.AssessmentSnapshotRepository
	finalizer   *snapshotuc.Service
	comparisons *comparisonuc.Service
	enabled     func(string) bool
}

func NewShadowCoordinator(cycles ports.AssessmentCycleRepository, snapshots ports.AssessmentSnapshotRepository, finalizer *snapshotuc.Service, comparisons *comparisonuc.Service, enabled func(string) bool) (*ShadowCoordinator, error) {
	if cycles == nil || snapshots == nil || finalizer == nil || comparisons == nil || enabled == nil {
		return nil, fmt.Errorf("%w: assessment lifecycle shadow dependencies are required", shared.ErrValidation)
	}
	return &ShadowCoordinator{cycles: cycles, snapshots: snapshots, finalizer: finalizer, comparisons: comparisons, enabled: enabled}, nil
}

func (coordinator *ShadowCoordinator) AssessmentScanRunSealed(ctx context.Context, tenantID, assessmentID, runID shared.ID) error {
	tenantID = shared.TenantOrDefault(tenantID)
	if !coordinator.enabled(tenantID.String()) {
		return nil
	}
	cycle, err := coordinator.cycles.GetCycleByAssessment(ctx, tenantID, assessmentID)
	if errors.Is(err, shared.ErrNotFound) {
		return nil
	}
	if err != nil {
		return ports.AssessmentLifecycleReadError(err)
	}
	requestKey := "shadow:scan:" + runID.String()
	var current, replay *assessmentsnapshot.Snapshot
	var baselineID shared.ID
	var expectedVersion int64
	var created bool
	var finalizeErr error
	for attempt := 0; attempt < 3; attempt++ {
		replay, err = coordinator.snapshots.GetByRequestKey(ctx, tenantID, assessmentID, requestKey)
		switch {
		case err == nil:
			// Finalize returns the latest pointer version on replay. Keep the
			// original precondition for both idempotency and predecessor lookup.
			expectedVersion = replay.DefaultVersion - 1
		case errors.Is(err, shared.ErrNotFound):
			_, pointer, err := coordinator.snapshots.GetDefault(ctx, tenantID, assessmentID)
			if err != nil && !errors.Is(err, shared.ErrNotFound) {
				return ports.AssessmentLifecycleReadError(err)
			}
			expectedVersion, baselineID = pointer.Version, pointer.SnapshotID
		default:
			return ports.AssessmentLifecycleReadError(err)
		}
		current, created, finalizeErr = coordinator.finalizer.Finalize(ctx, snapshotuc.FinalizeInput{
			TenantID: tenantID, CycleID: cycle.ID, AssessmentID: assessmentID,
			SelectedRunIDs: []string{runID.String()}, RequestKey: requestKey,
			ExpectedDefaultVersion: expectedVersion, Actor: "system:assessment-lifecycle-shadow",
		})
		if !errors.Is(finalizeErr, shared.ErrConflict) {
			break
		}
	}
	// Exhausted conflict retries surface to the caller instead of reading as a
	// successful callback with no snapshot and no comparison.
	if finalizeErr != nil {
		return fmt.Errorf("finalize lifecycle snapshot for scan run %s: %w", runID, finalizeErr)
	}
	if current == nil {
		return nil
	}
	if !created && replay == nil {
		// A concurrent callback won the same request during finalization.
		// Its stored precondition can differ from the pointer we read.
		stored, err := coordinator.snapshots.Get(ctx, tenantID, current.ID)
		if err != nil {
			return ports.AssessmentLifecycleReadError(err)
		}
		expectedVersion = stored.DefaultVersion - 1
	}
	if expectedVersion == 0 {
		member, memberErr := coordinator.cycles.GetMember(ctx, tenantID, cycle.ID, assessmentID)
		if memberErr != nil {
			return ports.AssessmentLifecycleReadError(memberErr)
		}
		if member.PredecessorAssessmentID.IsZero() {
			return nil
		}
		// Only the default in effect when the retest was finalized can be its baseline.
		baselineID, err = coordinator.snapshots.GetDefaultBeforeSnapshot(ctx, tenantID, member.PredecessorAssessmentID, current.ID)
		if err != nil || baselineID.IsZero() {
			return ports.AssessmentLifecycleReadError(err)
		}
	} else if !created {
		// Legacy backfills consume snapshot numbers without changing the default.
		baselineID, err = coordinator.snapshots.GetPredecessorSnapshotID(ctx, tenantID, assessmentID, current.SnapshotNumber, expectedVersion)
		if err != nil {
			return ports.AssessmentLifecycleReadError(err)
		}
	}
	input := comparisonuc.QueueInput{
		TenantID: tenantID, BaselineSnapshotID: baselineID, CurrentSnapshotID: current.ID,
		Mode: cmpdom.ModeLifecycle, FingerprintVersion: 1, RiskModelVersion: comparisonuc.RiskModelVersionV1,
		Actor: "system:assessment-lifecycle-shadow",
	}
	return coordinator.comparisons.QueueLifecycleOnce(ctx, cycle.ID, input)
}
