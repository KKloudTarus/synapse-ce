package assessmentlifecycle

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/assessmentcomparison"
	"github.com/KKloudTarus/synapse-ce/internal/domain/assessmentcycle"
	"github.com/KKloudTarus/synapse-ce/internal/domain/assessmentsnapshot"
	"github.com/KKloudTarus/synapse-ce/internal/domain/engagement"
	"github.com/KKloudTarus/synapse-ce/internal/domain/scanrun"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/persistence/memory"
	comparisonuc "github.com/KKloudTarus/synapse-ce/internal/usecase/assessmentcomparison"
	cycleuc "github.com/KKloudTarus/synapse-ce/internal/usecase/assessmentcycle"
	snapshotuc "github.com/KKloudTarus/synapse-ce/internal/usecase/assessmentsnapshot"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

type shadowComparisonAudit struct{ rejected int }

func (a *shadowComparisonAudit) Record(_ context.Context, entry ports.AuditEntry) error {
	if entry.Action == "assessment_comparison.rejected" {
		a.rejected++
	}
	return nil
}

type shadowHarness struct {
	audit        *shadowComparisonAudit
	clock        *shadowClock
	ctx          context.Context
	tenantID     shared.ID
	cycleID      shared.ID
	assessmentID shared.ID
	engagements  *memory.EngagementRepository
	runs         *memory.ScanRunStore
	snapshots    ports.AssessmentSnapshotRepository
	comparisons  *memory.AssessmentComparisonRepository
	finalizer    *snapshotuc.Service
	cycles       *memory.AssessmentCycleRepository
	comparison   *comparisonuc.Service
}

func newShadowHarness(t *testing.T, runIDs ...string) shadowHarness {
	t.Helper()
	return newShadowHarnessWithStore(t, memory.NewAssessmentSnapshotRepository(), runIDs...)
}

func newShadowHarnessWithStore(t *testing.T, snapshots ports.AssessmentSnapshotRepository, runIDs ...string) shadowHarness {
	t.Helper()
	ctx := context.Background()
	h := shadowHarness{ctx: ctx, tenantID: "tenant", cycleID: "cycle", assessmentID: "assessment"}
	now := time.Date(2026, 9, 4, 12, 0, 0, 0, time.UTC)
	clock, ids := &shadowClock{now: now}, &shadowIDs{}
	h.clock = clock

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
	h.engagements, h.runs, h.snapshots = engagements, runs, snapshots
	transactions := memory.NewTenantTransactionRunner()
	h.finalizer, err = snapshotuc.NewService(h.snapshots, h.cycles, engagements, runs, transactions, ids, clock, shadowAudit{})
	if err != nil {
		t.Fatal(err)
	}
	h.comparisons = memory.NewAssessmentComparisonRepository()
	h.audit = &shadowComparisonAudit{}
	h.comparison, err = comparisonuc.NewService(h.comparisons, h.snapshots, h.cycles, memory.NewFindingLineageRepository(), transactions, h.audit, clock, ids, shadowVerificationReader{}, nil)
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
	items, err := snapshotuc.ReadComparisonHistory(h.ctx, h.snapshots, h.tenantID, h.assessmentID)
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

	// An already queued pair remains replayable when history exceeds the comparison limit.
	for i := range 101 {
		h.backfill(t, fmt.Sprintf("legacy-%d", i))
	}
	if err := coordinator.AssessmentScanRunSealed(h.ctx, h.tenantID, h.assessmentID, "run-2"); err != nil {
		t.Fatalf("replay after backfill: %v", err)
	}
	if after, err := h.comparisons.ListMetadataByCycle(h.ctx, h.tenantID, h.cycleID); err != nil || len(after) != 1 || after[0].ID != queued[0].ID {
		t.Fatalf("comparison after backfill changed: count=%d err=%v", len(after), err)
	}
}

func (h shadowHarness) backfill(t *testing.T, id string) {
	t.Helper()
	legacy, err := assessmentsnapshot.NewFinalized(h.tenantID, shared.ID(id), h.cycleID, h.assessmentID,
		assessmentsnapshot.Boundary{Kind: assessmentcycle.BoundaryStandalone}, id, "operator",
		time.Date(2026, 9, 4, 12, 0, 1, 0, time.UTC), []assessmentsnapshot.SelectedRun{{
			ID: id, ManifestHash: strings.Repeat("b", 64), Provenance: scanrun.ProvenanceLegacy, TerminalStatus: scanrun.StatusUnknown,
		}})
	if err != nil {
		t.Fatal(err)
	}
	if stored, created, err := h.snapshots.CreateLegacyProjection(h.ctx, legacy); err != nil || !created || stored.DefaultVersion != 0 {
		t.Fatalf("backfill %s: stored=%+v created=%v err=%v", id, stored, created, err)
	}
}

func TestShadowCoordinatorReplayKeepsOriginalPredecessor(t *testing.T) {
	h := newShadowHarness(t, "run-1", "run-2", "run-3")
	coordinator := h.coordinator(t, h.snapshots)
	if err := coordinator.AssessmentScanRunSealed(h.ctx, h.tenantID, h.assessmentID, "run-1"); err != nil {
		t.Fatal(err)
	}
	first, pointer, err := h.snapshots.GetDefault(h.ctx, h.tenantID, h.assessmentID)
	if err != nil {
		t.Fatal(err)
	}
	// Backfill consumes a snapshot number without advancing the default.
	h.backfill(t, "legacy")
	second, _, err := h.finalizer.Finalize(h.ctx, snapshotuc.FinalizeInput{
		TenantID: h.tenantID, CycleID: h.cycleID, AssessmentID: h.assessmentID,
		SelectedRunIDs: []string{"run-2"}, RequestKey: "shadow:scan:run-2",
		ExpectedDefaultVersion: pointer.Version, Actor: "system:assessment-lifecycle-shadow",
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := coordinator.AssessmentScanRunSealed(h.ctx, h.tenantID, h.assessmentID, "run-3"); err != nil {
		t.Fatal(err)
	}
	if err := coordinator.AssessmentScanRunSealed(h.ctx, h.tenantID, h.assessmentID, "run-2"); err != nil {
		t.Fatalf("replay run-2: %v", err)
	}
	queued, err := h.comparisons.ListMetadataByCycle(h.ctx, h.tenantID, h.cycleID)
	if err != nil {
		t.Fatal(err)
	}
	for _, item := range queued {
		if item.CurrentSnapshotID == second.ID {
			if item.BaselineSnapshotID != first.ID {
				t.Fatalf("replayed %s compared against %s, want %s", second.ID, item.BaselineSnapshotID, first.ID)
			}
			return
		}
	}
	t.Fatalf("no comparison queued for replayed snapshot %s: %+v", second.ID, queued)
}

func TestShadowCoordinatorReplayFirstDefaultAfterBackfills(t *testing.T) {
	h := newShadowHarness(t, "run-1")
	for i := range 100 {
		h.backfill(t, fmt.Sprintf("legacy-%d", i))
	}
	coordinator := h.coordinator(t, h.snapshots)
	for range 2 {
		if err := coordinator.AssessmentScanRunSealed(h.ctx, h.tenantID, h.assessmentID, "run-1"); err != nil {
			t.Fatal(err)
		}
	}
	if queued, err := h.comparisons.ListMetadataByCycle(h.ctx, h.tenantID, h.cycleID); err != nil || len(queued) != 0 {
		t.Fatalf("first default has no predecessor: comparisons=%d err=%v", len(queued), err)
	}
}

func TestShadowCoordinatorRollbackDiscardsFinalizationOrder(t *testing.T) {
	h := newShadowHarness(t, "run-1")
	coordinator := h.coordinator(t, h.snapshots)
	var rolledBack shared.ID
	abort := errors.New("abort transaction")
	err := memory.NewTenantTransactionRunner().Run(h.ctx, h.tenantID, func(ctx context.Context) error {
		if err := coordinator.AssessmentScanRunSealed(ctx, h.tenantID, h.assessmentID, "run-1"); err != nil {
			return err
		}
		_, pointer, err := h.snapshots.GetDefault(ctx, h.tenantID, h.assessmentID)
		if err != nil {
			return err
		}
		rolledBack = pointer.SnapshotID
		return abort
	})
	if !errors.Is(err, abort) {
		t.Fatal(err)
	}
	if _, err := h.snapshots.GetDefaultBeforeSnapshot(h.ctx, h.tenantID, h.assessmentID, rolledBack); !errors.Is(err, shared.ErrNotFound) {
		t.Fatalf("rolled back snapshot still ordered: %v", err)
	}
	if err := coordinator.AssessmentScanRunSealed(h.ctx, h.tenantID, h.assessmentID, "run-1"); err != nil {
		t.Fatal(err)
	}
}

func TestShadowCoordinatorReplayRetainsCrossAssessmentPredecessor(t *testing.T) {
	for _, tc := range []struct {
		version       int64
		alreadyQueued bool
		clockShift    time.Duration
	}{
		{1, false, time.Second}, {1, true, time.Second},
		{1, false, 0}, {1, true, 0},
		{1, false, -time.Second}, {1, true, -time.Second},
		{2, false, 0}, {2, true, 0},
		{0, false, 0}, {0, true, -time.Second},
	} {
		t.Run(fmt.Sprintf("version=%d/alreadyQueued=%t/shift=%s", tc.version, tc.alreadyQueued, tc.clockShift), func(t *testing.T) {
			h := newShadowHarness(t, "run-1", "run-2")
			coordinator := h.coordinator(t, h.snapshots)
			var baseline *assessmentsnapshot.Snapshot
			if tc.version != 0 {
				if err := coordinator.AssessmentScanRunSealed(h.ctx, h.tenantID, h.assessmentID, "run-1"); err != nil {
					t.Fatal(err)
				}
				first, _, err := h.snapshots.GetDefault(h.ctx, h.tenantID, h.assessmentID)
				if err != nil {
					t.Fatal(err)
				}
				baseline = first
			}
			retest, err := engagement.New("retest", h.tenantID, "Retest", "", h.clock.now)
			if err != nil {
				t.Fatal(err)
			}
			if err := h.engagements.Create(h.ctx, retest); err != nil {
				t.Fatal(err)
			}
			cycles, err := cycleuc.NewService(h.cycles, h.engagements, nil, nil, memory.NewTenantTransactionRunner(), &shadowIDs{}, &shadowClock{now: h.clock.now}, shadowAudit{})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := cycles.CreateRetest(h.ctx, cycleuc.CreateRetestInput{
				TenantID: h.tenantID, CycleID: h.cycleID, PredecessorAssessmentID: h.assessmentID, NewAssessmentID: retest.ID, Actor: "operator",
			}); err != nil {
				t.Fatal(err)
			}
			if tc.version == 2 {
				saveShadowRun(t, h.runs, shadowRun(t, h.tenantID, retest.ID, "run-initial", "2123456789abcdef0123456789abcdef01234567"))
				if err := coordinator.AssessmentScanRunSealed(h.ctx, h.tenantID, retest.ID, "run-initial"); err != nil {
					t.Fatal(err)
				}
				baseline, _, err = h.snapshots.GetDefault(h.ctx, h.tenantID, retest.ID)
				if err != nil {
					t.Fatal(err)
				}
			}
			saveShadowRun(t, h.runs, shadowRun(t, h.tenantID, retest.ID, "run-retest", "3123456789abcdef0123456789abcdef01234567"))
			if tc.alreadyQueued {
				if err := coordinator.AssessmentScanRunSealed(h.ctx, h.tenantID, retest.ID, "run-retest"); err != nil {
					t.Fatal(err)
				}
			} else if _, _, err := h.finalizer.Finalize(h.ctx, snapshotuc.FinalizeInput{
				TenantID: h.tenantID, CycleID: h.cycleID, AssessmentID: retest.ID,
				SelectedRunIDs: []string{"run-retest"}, RequestKey: "shadow:scan:run-retest",
				ExpectedDefaultVersion: max(tc.version-1, 0), Actor: "system:assessment-lifecycle-shadow",
			}); err != nil {
				t.Fatal(err)
			}
			current, _, err := h.snapshots.GetDefault(h.ctx, h.tenantID, retest.ID)
			if err != nil {
				t.Fatal(err)
			}
			// The next commit can have a tied or earlier wall clock reading.
			h.clock.now = current.FinalizedAt.Add(tc.clockShift - time.Second)
			if err := coordinator.AssessmentScanRunSealed(h.ctx, h.tenantID, h.assessmentID, "run-2"); err != nil {
				t.Fatal(err)
			}
			if err := coordinator.AssessmentScanRunSealed(h.ctx, h.tenantID, retest.ID, "run-retest"); err != nil {
				t.Fatal(err)
			}
			queued, err := h.comparisons.ListMetadataByCycle(h.ctx, h.tenantID, h.cycleID)
			if err != nil {
				t.Fatal(err)
			}
			var baselines []shared.ID
			for _, comparison := range queued {
				if comparison.CurrentSnapshotID == current.ID {
					baselines = append(baselines, comparison.BaselineSnapshotID)
				}
			}
			if baseline == nil {
				if len(baselines) != 0 {
					t.Fatalf("retest had no original predecessor default, got %v", baselines)
				}
				return
			}
			if len(baselines) != 1 || baselines[0] != baseline.ID {
				t.Fatalf("retest baselines=%v, want only %s", baselines, baseline.ID)
			}
			if tc.alreadyQueued {
				// An explicit recalculation may still include the new ancestor history.
				if _, created, _, err := h.comparison.Queue(h.ctx, comparisonuc.QueueInput{
					TenantID: h.tenantID, BaselineSnapshotID: baseline.ID, CurrentSnapshotID: current.ID,
					Mode: assessmentcomparison.ModeLifecycle, FingerprintVersion: 1, RiskModelVersion: 1, Actor: "operator",
				}); err != nil || !created {
					t.Fatalf("explicit recalculation created=%v err=%v", created, err)
				}
			}
		})
	}
}

type unavailableRetestBaseline struct {
	ports.AssessmentSnapshotRepository
	err error
}

func (r unavailableRetestBaseline) GetDefaultBeforeSnapshot(context.Context, shared.ID, shared.ID, shared.ID) (shared.ID, error) {
	return "", r.err
}

func (h shadowHarness) addRetest(t *testing.T, cycles *cycleuc.Service, id, parent shared.ID) {
	t.Helper()
	assessment, err := engagement.New(id, h.tenantID, id.String(), "", h.clock.now)
	if err != nil {
		t.Fatal(err)
	}
	if err := h.engagements.Create(h.ctx, assessment); err != nil {
		t.Fatal(err)
	}
	if _, err := cycles.CreateRetest(h.ctx, cycleuc.CreateRetestInput{
		TenantID: h.tenantID, CycleID: h.cycleID, PredecessorAssessmentID: parent, NewAssessmentID: id, Actor: "operator",
	}); err != nil {
		t.Fatal(err)
	}
	saveShadowRun(t, h.runs, shadowRun(t, h.tenantID, id, id.String(), strings.Repeat("a", 40)))
}

func TestShadowCoordinatorReplayRetainsParentAfterReparent(t *testing.T) {
	for _, tc := range []struct{ hasDefault, queued, siblings bool }{
		{true, false, false}, {true, true, false}, {false, true, false},
		{true, false, true}, {true, true, true},
	} {
		t.Run(fmt.Sprintf("default=%t/queued=%t/siblings=%t", tc.hasDefault, tc.queued, tc.siblings), func(t *testing.T) {
			h := newShadowHarness(t, "original")
			coordinator := h.coordinator(t, h.snapshots)
			cycles, err := cycleuc.NewService(h.cycles, h.engagements, nil, nil, memory.NewTenantTransactionRunner(), &shadowIDs{}, h.clock, shadowAudit{})
			if err != nil {
				t.Fatal(err)
			}
			seal := func(id, run shared.ID) {
				t.Helper()
				if err := coordinator.AssessmentScanRunSealed(h.ctx, h.tenantID, id, run); err != nil {
					t.Fatal(err)
				}
			}
			if tc.hasDefault {
				seal(h.assessmentID, "original")
			}
			originalParent, newParent := h.assessmentID, shared.ID("sibling")
			if tc.siblings {
				originalParent, newParent = newParent, originalParent
			}
			h.addRetest(t, cycles, "sibling", h.assessmentID)
			h.addRetest(t, cycles, "retest", originalParent)
			seal("sibling", "sibling")
			var baseline shared.ID
			if tc.hasDefault {
				_, pointer, err := h.snapshots.GetDefault(h.ctx, h.tenantID, originalParent)
				if err != nil {
					t.Fatal(err)
				}
				baseline = pointer.SnapshotID
			}
			if tc.queued {
				seal("retest", "retest")
			} else if _, _, err := h.finalizer.Finalize(h.ctx, snapshotuc.FinalizeInput{
				TenantID: h.tenantID, CycleID: h.cycleID, AssessmentID: "retest", SelectedRunIDs: []string{"retest"},
				RequestKey: "shadow:scan:retest", Actor: "system:assessment-lifecycle-shadow",
			}); err != nil {
				t.Fatal(err)
			}
			if err := cycles.ReparentWithinCycle(h.ctx, cycleuc.ReparentInput{
				TenantID: h.tenantID, CycleID: h.cycleID, AssessmentID: "retest", NewPredecessorAssessmentID: newParent, Actor: "operator",
			}); err != nil {
				t.Fatal(err)
			}
			unavailable := errors.New("baseline lookup unavailable")
			retry := h.coordinator(t, unavailableRetestBaseline{h.snapshots, unavailable})
			if err := retry.AssessmentScanRunSealed(h.ctx, h.tenantID, "retest", "retest"); !errors.Is(err, ports.ErrAssessmentLifecycleRead) || !errors.Is(err, unavailable) {
				t.Fatalf("expected marked baseline read error, got %v", err)
			}
			disallowed := tc.siblings && !tc.queued
			if disallowed {
				for range 2 {
					err := coordinator.AssessmentScanRunSealed(h.ctx, h.tenantID, "retest", "retest")
					if !errors.Is(err, shared.ErrConflict) || errors.Is(err, ports.ErrAssessmentLifecycleRead) || !strings.Contains(err.Error(), assessmentcomparison.ReasonLifecycleSibling) {
						t.Fatalf("missed historical comparison must report a terminal sibling conflict, got %v", err)
					}
				}
				if h.audit.rejected != 0 {
					t.Fatalf("replay wrote %d rejection audits", h.audit.rejected)
				}
			} else {
				seal("retest", "retest")
			}
			current, _, err := h.snapshots.GetDefault(h.ctx, h.tenantID, "retest")
			if err != nil {
				t.Fatal(err)
			}
			queued, err := h.comparisons.ListMetadataByCycle(h.ctx, h.tenantID, h.cycleID)
			if err != nil {
				t.Fatal(err)
			}
			var baselines []shared.ID
			for _, item := range queued {
				if item.CurrentSnapshotID == current.ID {
					baselines = append(baselines, item.BaselineSnapshotID)
				}
			}
			wantPair := tc.hasDefault && !disallowed
			if wantPair && (len(baselines) != 1 || baselines[0] != baseline) || !wantPair && len(baselines) != 0 {
				t.Fatalf("reparented retest baselines=%v, original default=%q", baselines, baseline)
			}
		})
	}
}

type pausedRetestLookup struct {
	ports.AssessmentSnapshotRepository
	started, resume chan struct{}
}

func (r pausedRetestLookup) GetDefaultBeforeSnapshot(ctx context.Context, tenant, assessment, current shared.ID) (shared.ID, error) {
	close(r.started)
	select {
	case <-ctx.Done():
		return "", ctx.Err()
	case <-r.resume:
		return r.AssessmentSnapshotRepository.GetDefaultBeforeSnapshot(ctx, tenant, assessment, current)
	}
}

func TestShadowCoordinatorConcurrentCreatorDoesNotRequeueAfterHistoryChange(t *testing.T) {
	h := newShadowHarness(t, "original", "later")
	cycles, err := cycleuc.NewService(h.cycles, h.engagements, nil, nil, memory.NewTenantTransactionRunner(), &shadowIDs{}, h.clock, shadowAudit{})
	if err != nil {
		t.Fatal(err)
	}
	h.addRetest(t, cycles, "retest", h.assessmentID)
	coordinator := h.coordinator(t, h.snapshots)
	ctx, cancel := context.WithTimeout(h.ctx, 10*time.Second)
	defer cancel()
	if err := coordinator.AssessmentScanRunSealed(ctx, h.tenantID, h.assessmentID, "original"); err != nil {
		t.Fatal(err)
	}
	// Stop the creator after its snapshot commit. A replay publishes the pair,
	// then a newer ancestor changes the generation hash before the creator resumes.
	pause := pausedRetestLookup{h.snapshots, make(chan struct{}), make(chan struct{})}
	creator := h.coordinator(t, pause)
	done := make(chan error, 1)
	go func() {
		done <- creator.AssessmentScanRunSealed(ctx, h.tenantID, "retest", "retest")
	}()
	select {
	case <-pause.started:
	case err := <-done:
		t.Fatalf("creator returned before baseline lookup: %v", err)
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	if err := coordinator.AssessmentScanRunSealed(ctx, h.tenantID, "retest", "retest"); err != nil {
		t.Fatal(err)
	}
	if err := coordinator.AssessmentScanRunSealed(ctx, h.tenantID, h.assessmentID, "later"); err != nil {
		t.Fatal(err)
	}
	close(pause.resume)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	queued, err := h.comparisons.ListMetadataByCycle(ctx, h.tenantID, h.cycleID)
	if err != nil || len(queued) != 2 {
		t.Fatalf("got %d comparisons, want one retest and one ancestor replacement: %v", len(queued), err)
	}
}

type pausedSnapshotAudit struct {
	written, abort chan struct{}
	failure        error
}

func (a pausedSnapshotAudit) Record(ctx context.Context, _ ports.AuditEntry) error {
	close(a.written)
	select {
	case <-a.abort:
		return a.failure
	case <-ctx.Done():
		return ctx.Err()
	}
}

type replayLookupHook struct {
	ports.AssessmentSnapshotRepository
	afterRequest func()
	afterDefault func(ports.AssessmentSnapshotDefault)
}

func (r replayLookupHook) GetByRequestKey(ctx context.Context, tenant, assessment shared.ID, key string) (*assessmentsnapshot.Snapshot, error) {
	snapshot, err := r.AssessmentSnapshotRepository.GetByRequestKey(ctx, tenant, assessment, key)
	r.afterRequest()
	return snapshot, err
}

func (r replayLookupHook) GetDefault(ctx context.Context, tenant, assessment shared.ID) (*assessmentsnapshot.Snapshot, ports.AssessmentSnapshotDefault, error) {
	snapshot, pointer, err := r.AssessmentSnapshotRepository.GetDefault(ctx, tenant, assessment)
	r.afterDefault(pointer)
	return snapshot, pointer, err
}

func TestShadowCoordinatorUsesCommittedDefaultAfterRollback(t *testing.T) {
	for _, phase := range []string{"request lookup", "conflict retry", "same version replacement"} {
		t.Run(phase, func(t *testing.T) {
			h := newShadowHarness(t, "original", "replacement", "temporary")
			ctx, cancel := context.WithTimeout(h.ctx, 10*time.Second)
			defer cancel()
			writer := h.coordinator(t, h.snapshots)
			if err := writer.AssessmentScanRunSealed(ctx, h.tenantID, h.assessmentID, "original"); err != nil {
				t.Fatal(err)
			}
			_, original, err := h.snapshots.GetDefault(ctx, h.tenantID, h.assessmentID)
			if err != nil {
				t.Fatal(err)
			}
			audit := pausedSnapshotAudit{make(chan struct{}), make(chan struct{}), errors.New("audit unavailable")}
			writer.finalizer, err = snapshotuc.NewService(h.snapshots, h.cycles, h.engagements, h.runs, memory.NewTenantTransactionRunner(), &shadowIDs{next: 100}, h.clock, audit)
			if err != nil {
				t.Fatal(err)
			}
			done := make(chan error, 1)
			started, finished := false, false
			startWriter := func() {
				t.Helper()
				started = true
				run := shared.ID("replacement")
				if phase == "same version replacement" {
					run = "temporary"
				}
				go func() {
					done <- writer.AssessmentScanRunSealed(ctx, h.tenantID, h.assessmentID, run)
				}()
				select {
				case <-audit.written:
				case err := <-done:
					t.Fatalf("writer stopped before audit: %v", err)
				case <-ctx.Done():
					t.Fatal(ctx.Err())
				}
			}
			abortWriter := func() {
				t.Helper()
				finished = true
				close(audit.abort)
				if err := <-done; !errors.Is(err, audit.failure) {
					t.Fatalf("writer rollback: %v", err)
				}
			}
			if phase == "request lookup" {
				startWriter()
			}
			lookup := replayLookupHook{AssessmentSnapshotRepository: h.snapshots}
			lookup.afterRequest = func() {
				if !started {
					startWriter()
				} else if !finished {
					abortWriter()
				}
			}
			lookup.afterDefault = func(pointer ports.AssessmentSnapshotDefault) {
				if finished {
					return
				}
				if phase == "same version replacement" {
					abortWriter()
					// Another transaction commits a different ID at the rolled-back version.
					next, _, err := h.finalizer.Finalize(ctx, snapshotuc.FinalizeInput{
						TenantID: h.tenantID, CycleID: h.cycleID, AssessmentID: h.assessmentID, SelectedRunIDs: []string{"temporary"},
						RequestKey: "committed", Actor: "operator", ExpectedDefaultVersion: original.Version,
					})
					if err != nil {
						t.Fatal(err)
					}
					original.SnapshotID, original.Version = next.ID, next.DefaultVersion
				} else if pointer.SnapshotID == original.SnapshotID {
					// A committed read can proceed immediately. A dirty read instead
					// conflicts with the in-flight request and retries the lookup.
					abortWriter()
				}
			}
			if err := h.coordinator(t, lookup).AssessmentScanRunSealed(ctx, h.tenantID, h.assessmentID, "replacement"); err != nil {
				t.Fatal(err)
			}
			_, current, err := h.snapshots.GetDefault(ctx, h.tenantID, h.assessmentID)
			if err != nil || current.Version != original.Version+1 {
				t.Fatalf("replacement default=%+v err=%v", current, err)
			}
			queued, err := h.comparisons.ListMetadataByCycle(ctx, h.tenantID, h.cycleID)
			if err != nil || len(queued) != 1 || queued[0].BaselineSnapshotID != original.SnapshotID || queued[0].CurrentSnapshotID != current.SnapshotID {
				t.Fatalf("want only committed pair %s -> %s, got %+v err=%v", original.SnapshotID, current.SnapshotID, queued, err)
			}
		})
	}
}

// The preliminary reads see an empty assessment. The CAS sees both commits.
type concurrentDefaults struct {
	*memory.AssessmentSnapshotRepository
}

func (concurrentDefaults) GetByRequestKey(context.Context, shared.ID, shared.ID, string) (*assessmentsnapshot.Snapshot, error) {
	return nil, shared.ErrNotFound
}

func (concurrentDefaults) GetDefault(context.Context, shared.ID, shared.ID) (*assessmentsnapshot.Snapshot, ports.AssessmentSnapshotDefault, error) {
	return nil, ports.AssessmentSnapshotDefault{}, shared.ErrNotFound
}

func TestShadowCoordinatorRecoversPredecessorWhenConcurrentCallbackWinsCAS(t *testing.T) {
	snapshots := concurrentDefaults{memory.NewAssessmentSnapshotRepository()}
	h := newShadowHarnessWithStore(t, snapshots, "run-1", "run-2")
	var committed []shared.ID
	for version, runID := range []string{"run-1", "run-2"} {
		snapshot, created, err := h.finalizer.Finalize(h.ctx, snapshotuc.FinalizeInput{
			TenantID: h.tenantID, CycleID: h.cycleID, AssessmentID: h.assessmentID,
			SelectedRunIDs: []string{runID}, RequestKey: "shadow:scan:" + runID,
			ExpectedDefaultVersion: int64(version), Actor: "system:assessment-lifecycle-shadow",
		})
		if err != nil || !created {
			t.Fatalf("commit %s: created=%v err=%v", runID, created, err)
		}
		committed = append(committed, snapshot.ID)
	}
	if err := h.coordinator(t, snapshots).AssessmentScanRunSealed(h.ctx, h.tenantID, h.assessmentID, "run-2"); err != nil {
		t.Fatal(err)
	}
	queued, err := h.comparisons.ListMetadataByCycle(h.ctx, h.tenantID, h.cycleID)
	if err != nil || len(queued) != 1 || queued[0].BaselineSnapshotID != committed[0] || queued[0].CurrentSnapshotID != committed[1] {
		t.Fatalf("comparison after concurrent commit=%+v err=%v", queued, err)
	}
}

// staleDefaults reports a pointer version one behind the stored one, so every
// finalize attempt loses its compare-and-set.
type staleDefaults struct {
	ports.AssessmentSnapshotRepository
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
	if !errors.Is(err, shared.ErrConflict) || errors.Is(err, ports.ErrAssessmentLifecycleRead) {
		t.Fatalf("exhausted retries returned %v, want a write conflict", err)
	}
	if items, _ := snapshotuc.ReadComparisonHistory(h.ctx, h.snapshots, h.tenantID, h.assessmentID); len(items) != 1 {
		t.Fatalf("snapshots=%d, want 1", len(items))
	}
}
