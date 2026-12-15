package assessmentlifecycle

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/assessmentcycle"
	"github.com/KKloudTarus/synapse-ce/internal/domain/assessmentsnapshot"
	"github.com/KKloudTarus/synapse-ce/internal/domain/engagement"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/persistence/memory"
	comparisonuc "github.com/KKloudTarus/synapse-ce/internal/usecase/assessmentcomparison"
	snapshotuc "github.com/KKloudTarus/synapse-ce/internal/usecase/assessmentsnapshot"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

type shadowHarness struct {
	ctx          context.Context
	tenantID     shared.ID
	cycleID      shared.ID
	assessmentID shared.ID
	snapshots    *memory.AssessmentSnapshotRepository
	comparisons  *memory.AssessmentComparisonRepository
	finalizer    *snapshotuc.Service
	cycles       *memory.AssessmentCycleRepository
	comparison   *comparisonuc.Service
}

func newShadowHarness(t *testing.T, runIDs ...string) shadowHarness {
	t.Helper()
	ctx := context.Background()
	h := shadowHarness{ctx: ctx, tenantID: "tenant", cycleID: "cycle", assessmentID: "assessment"}
	now := time.Date(2026, 9, 4, 12, 0, 0, 0, time.UTC)
	clock, ids := &shadowClock{now: now}, &shadowIDs{}

	engagements := memory.NewEngagementRepository()
	assessment, err := engagement.New(h.assessmentID, h.tenantID, "Assessment", "", now)
	if err != nil {
		t.Fatal(err)
	}
	if err := assessment.Transition(engagement.StatusActive, now); err != nil {
		t.Fatal(err)
	}
	if err := engagements.Create(ctx, assessment); err != nil {
		t.Fatal(err)
	}
	h.cycles = memory.NewAssessmentCycleRepository()
	cycle, err := assessmentcycle.NewAssessmentCycle(h.cycleID, h.tenantID, "Cycle", assessmentcycle.BoundaryStandalone, "", "", h.assessmentID, "operator", now)
	if err != nil {
		t.Fatal(err)
	}
	member, err := assessmentcycle.NewInitialMember(h.tenantID, h.cycleID, h.assessmentID, "operator", now)
	if err != nil {
		t.Fatal(err)
	}
	if err := h.cycles.CreateCycle(ctx, cycle); err != nil {
		t.Fatal(err)
	}
	if err := h.cycles.CreateMember(ctx, member); err != nil {
		t.Fatal(err)
	}
	runs := memory.NewScanRunStore()
	revisions := []string{
		"0123456789abcdef0123456789abcdef01234567",
		"1123456789abcdef0123456789abcdef01234567",
		"2123456789abcdef0123456789abcdef01234567",
	}
	for index, runID := range runIDs {
		saveShadowRun(t, runs, shadowRun(t, h.tenantID, h.assessmentID, runID, revisions[index]))
	}
	h.snapshots = memory.NewAssessmentSnapshotRepository()
	transactions := memory.NewTenantTransactionRunner()
	h.finalizer, err = snapshotuc.NewService(h.snapshots, h.cycles, engagements, runs, transactions, ids, clock, shadowAudit{})
	if err != nil {
		t.Fatal(err)
	}
	h.comparisons = memory.NewAssessmentComparisonRepository()
	h.comparison, err = comparisonuc.NewService(h.comparisons, h.snapshots, h.cycles, memory.NewFindingLineageRepository(), transactions, shadowAudit{}, clock, ids, shadowVerificationReader{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func (h shadowHarness) coordinator(t *testing.T, snapshots ports.AssessmentSnapshotRepository) *ShadowCoordinator {
	t.Helper()
	coordinator, err := NewShadowCoordinator(h.cycles, snapshots, h.finalizer, h.comparison, func(string) bool { return true })
	if err != nil {
		t.Fatal(err)
	}
	return coordinator
}

// A crash after the second snapshot commits and before its comparison is queued
// must not lose the comparison when the callback is replayed.
func TestShadowCoordinatorReplayAfterSnapshotCommitQueuesComparison(t *testing.T) {
	h := newShadowHarness(t, "run-1", "run-2")
	coordinator := h.coordinator(t, h.snapshots)
	if err := coordinator.AssessmentScanRunSealed(h.ctx, h.tenantID, h.assessmentID, "run-1"); err != nil {
		t.Fatal(err)
	}
	_, pointer, err := h.snapshots.GetDefault(h.ctx, h.tenantID, h.assessmentID)
	if err != nil {
		t.Fatal(err)
	}
	// The first delivery commits snapshot 2 under the coordinator's request key and
	// stops before the comparison enqueue.
	if _, created, err := h.finalizer.Finalize(h.ctx, snapshotuc.FinalizeInput{
		TenantID: h.tenantID, CycleID: h.cycleID, AssessmentID: h.assessmentID,
		SelectedRunIDs: []string{"run-2"}, RequestKey: "shadow:scan:run-2",
		ExpectedDefaultVersion: pointer.Version, Actor: "system:assessment-lifecycle-shadow",
	}); err != nil || !created {
		t.Fatalf("commit snapshot 2: created=%v err=%v", created, err)
	}
	if queued, err := h.comparisons.ListMetadataByCycle(h.ctx, h.tenantID, h.cycleID); err != nil || len(queued) != 0 {
		t.Fatalf("comparisons before replay=%d err=%v", len(queued), err)
	}

	if err := coordinator.AssessmentScanRunSealed(h.ctx, h.tenantID, h.assessmentID, "run-2"); err != nil {
		t.Fatalf("replay after snapshot commit: %v", err)
	}
	items, err := h.snapshots.ListByAssessment(h.ctx, h.tenantID, h.assessmentID)
	if err != nil || len(items) != 2 {
		t.Fatalf("snapshots=%d err=%v", len(items), err)
	}
	queued, err := h.comparisons.ListMetadataByCycle(h.ctx, h.tenantID, h.cycleID)
	if err != nil || len(queued) != 1 {
		t.Fatalf("comparisons after replay=%d err=%v", len(queued), err)
	}
	if queued[0].BaselineSnapshotID != items[0].ID || queued[0].CurrentSnapshotID != items[1].ID {
		t.Fatalf("replayed comparison = %s -> %s, want %s -> %s", queued[0].BaselineSnapshotID, queued[0].CurrentSnapshotID, items[0].ID, items[1].ID)
	}
}

// A replay compares against the snapshot that preceded it even after a later
// snapshot moved the default pointer.
func TestShadowCoordinatorReplayKeepsOriginalPredecessor(t *testing.T) {
	h := newShadowHarness(t, "run-1", "run-2", "run-3")
	coordinator := h.coordinator(t, h.snapshots)
	if err := coordinator.AssessmentScanRunSealed(h.ctx, h.tenantID, h.assessmentID, "run-1"); err != nil {
		t.Fatal(err)
	}
	_, pointer, err := h.snapshots.GetDefault(h.ctx, h.tenantID, h.assessmentID)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := h.finalizer.Finalize(h.ctx, snapshotuc.FinalizeInput{
		TenantID: h.tenantID, CycleID: h.cycleID, AssessmentID: h.assessmentID,
		SelectedRunIDs: []string{"run-2"}, RequestKey: "shadow:scan:run-2",
		ExpectedDefaultVersion: pointer.Version, Actor: "system:assessment-lifecycle-shadow",
	}); err != nil {
		t.Fatal(err)
	}
	if err := coordinator.AssessmentScanRunSealed(h.ctx, h.tenantID, h.assessmentID, "run-3"); err != nil {
		t.Fatal(err)
	}
	if err := coordinator.AssessmentScanRunSealed(h.ctx, h.tenantID, h.assessmentID, "run-2"); err != nil {
		t.Fatalf("replay run-2: %v", err)
	}
	items, err := h.snapshots.ListByAssessment(h.ctx, h.tenantID, h.assessmentID)
	if err != nil || len(items) != 3 {
		t.Fatalf("snapshots=%d err=%v", len(items), err)
	}
	byNumber := map[int]*assessmentsnapshot.Snapshot{}
	for index := range items {
		byNumber[items[index].SnapshotNumber] = &items[index]
	}
	queued, err := h.comparisons.ListMetadataByCycle(h.ctx, h.tenantID, h.cycleID)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, item := range queued {
		if item.CurrentSnapshotID != byNumber[2].ID {
			continue
		}
		found = true
		if item.BaselineSnapshotID != byNumber[1].ID {
			t.Fatalf("replayed snapshot 2 compared against %s, want snapshot 1 %s", item.BaselineSnapshotID, byNumber[1].ID)
		}
	}
	if !found {
		t.Fatalf("no comparison queued for replayed snapshot 2: %+v", queued)
	}
}

// staleDefaults reports a pointer version one behind the stored one, so every
// finalize attempt loses its compare-and-set.
type staleDefaults struct {
	*memory.AssessmentSnapshotRepository
}

func (s staleDefaults) GetDefault(ctx context.Context, tenantID, assessmentID shared.ID) (*assessmentsnapshot.Snapshot, ports.AssessmentSnapshotDefault, error) {
	snapshot, pointer, err := s.AssessmentSnapshotRepository.GetDefault(ctx, tenantID, assessmentID)
	if err == nil && pointer.Version > 0 {
		pointer.Version--
	}
	return snapshot, pointer, err
}

func TestShadowCoordinatorSurfacesExhaustedConflictRetries(t *testing.T) {
	h := newShadowHarness(t, "run-1", "run-2")
	if err := h.coordinator(t, h.snapshots).AssessmentScanRunSealed(h.ctx, h.tenantID, h.assessmentID, "run-1"); err != nil {
		t.Fatal(err)
	}
	err := h.coordinator(t, staleDefaults{h.snapshots}).AssessmentScanRunSealed(h.ctx, h.tenantID, h.assessmentID, "run-2")
	if !errors.Is(err, shared.ErrConflict) {
		t.Fatalf("exhausted retries returned %v, want a conflict", err)
	}
	if items, _ := h.snapshots.ListByAssessment(h.ctx, h.tenantID, h.assessmentID); len(items) != 1 {
		t.Fatalf("snapshots=%d, want 1", len(items))
	}
}
