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
		return err
	}
	baseline, pointer, err := coordinator.snapshots.GetDefault(ctx, tenantID, assessmentID)
	if errors.Is(err, shared.ErrNotFound) {
		baseline, pointer, err = nil, ports.AssessmentSnapshotDefault{}, nil
	}
	if err != nil {
		return err
	}
	requestKey := "shadow:scan:" + runID.String()
	expectedVersion := pointer.Version
	// A callback replayed after its snapshot committed (for example a crash before
	// the comparison was queued) must present the pointer version that admitted
	// the snapshot. The current version has already moved past it, and the
	// finalizer keeps the original precondition in the replay identity.
	if replay, replayErr := coordinator.snapshots.GetByRequestKey(ctx, tenantID, assessmentID, requestKey); replayErr == nil {
		expectedVersion = replay.DefaultVersion - 1
	} else if !errors.Is(replayErr, shared.ErrNotFound) {
		return replayErr
	}
	var current *assessmentsnapshot.Snapshot
	created := false
	var finalizeErr error
	for attempt := 0; attempt < 3; attempt++ {
		current, created, finalizeErr = coordinator.finalizer.Finalize(ctx, snapshotuc.FinalizeInput{
			TenantID: tenantID, CycleID: cycle.ID, AssessmentID: assessmentID,
			SelectedRunIDs: []string{runID.String()}, RequestKey: requestKey,
			ExpectedDefaultVersion: expectedVersion, Actor: "system:assessment-lifecycle-shadow",
		})
		if finalizeErr == nil || !errors.Is(finalizeErr, shared.ErrConflict) {
			break
		}
		var refreshErr error
		baseline, pointer, refreshErr = coordinator.snapshots.GetDefault(ctx, tenantID, assessmentID)
		if refreshErr != nil {
			return refreshErr
		}
		expectedVersion = pointer.Version
	}
	// Exhausted conflict retries surface to the caller instead of reading as a
	// successful callback with no snapshot and no comparison.
	if finalizeErr != nil {
		return fmt.Errorf("finalize lifecycle snapshot for scan run %s: %w", runID, finalizeErr)
	}
	if current == nil {
		return nil
	}
	if !created {
		// A replay compares against the snapshot that preceded it, never against a
		// default that moved on after the snapshot committed.
		baseline = nil
		items, listErr := snapshotuc.ReadComparisonHistory(ctx, coordinator.snapshots, tenantID, assessmentID)
		if listErr != nil {
			return listErr
		}
		for index := range items {
			candidate := &items[index]
			if candidate.SnapshotNumber < current.SnapshotNumber && (baseline == nil || candidate.SnapshotNumber > baseline.SnapshotNumber) {
				baseline = candidate
			}
		}
	}
	if baseline == nil {
		member, memberErr := coordinator.cycles.GetMember(ctx, tenantID, cycle.ID, assessmentID)
		if memberErr != nil {
			return memberErr
		}
		if member.PredecessorAssessmentID.IsZero() {
			return nil
		}
		baseline, _, err = coordinator.snapshots.GetDefault(ctx, tenantID, member.PredecessorAssessmentID)
		if errors.Is(err, shared.ErrNotFound) {
			return nil
		}
		if err != nil {
			return err
		}
	}
	_, _, _, err = coordinator.comparisons.Queue(ctx, comparisonuc.QueueInput{
		TenantID: tenantID, BaselineSnapshotID: baseline.ID, CurrentSnapshotID: current.ID,
		Mode: cmpdom.ModeLifecycle, FingerprintVersion: 1, RiskModelVersion: comparisonuc.RiskModelVersionV1,
		Actor: "system:assessment-lifecycle-shadow",
	})
	return err
}
