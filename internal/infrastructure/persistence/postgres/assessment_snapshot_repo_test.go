package postgres

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/KKloudTarus/synapse-ce/internal/domain/assessmentcycle"
	"github.com/KKloudTarus/synapse-ce/internal/domain/assessmentsnapshot"
	"github.com/KKloudTarus/synapse-ce/internal/domain/scanrun"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	comparisonuc "github.com/KKloudTarus/synapse-ce/internal/usecase/assessmentcomparison"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/assessmentlifecycle"
	snapshotuc "github.com/KKloudTarus/synapse-ce/internal/usecase/assessmentsnapshot"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

func TestPostgresAssessmentSnapshotRepositoryRLSCASReplayAndImmutability(t *testing.T) {
	ctx, pool := setupTestDB(t)
	suffix := time.Now().UnixNano()
	tenantA := shared.ID(fmt.Sprintf("snapshot-tenant-a-%d", suffix))
	tenantB := shared.ID(fmt.Sprintf("snapshot-tenant-b-%d", suffix))
	assessmentID := shared.ID(fmt.Sprintf("snapshot-assessment-%d", suffix))
	cycleID := shared.ID(fmt.Sprintf("snapshot-cycle-%d", suffix))
	ensureTestTenantAndEngagement(t, ctx, pool, tenantA, assessmentID, "", "")
	ensureTestTenantAndEngagement(t, ctx, pool, tenantB, shared.ID(fmt.Sprintf("snapshot-other-%d", suffix)), "", "")

	cycleRepository := NewAssessmentCycleRepository(pool)
	cycle, err := assessmentcycle.NewAssessmentCycle(cycleID, tenantA, "Snapshot cycle", assessmentcycle.BoundaryStandalone, "", "", assessmentID, "operator", time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	member, err := assessmentcycle.NewInitialMember(tenantA, cycleID, assessmentID, "operator", time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	if err := cycleRepository.CreateCycle(ctx, cycle); err != nil {
		t.Fatal(err)
	}
	if err := cycleRepository.CreateMember(ctx, member); err != nil {
		t.Fatal(err)
	}

	runRepository := NewScanRunStore(pool)
	runOne := postgresNativeRun(t, tenantA, assessmentID, shared.ID(fmt.Sprintf("snapshot-run-1-%d", suffix)), "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
	sealPostgresNativeRun(t, ctx, runRepository, &runOne, time.Now().UTC())

	repository := NewAssessmentSnapshotRepository(pool)
	first := postgresAssessmentSnapshot(t, tenantA, cycleID, assessmentID, "snapshot-first", "request-first", runOne)
	stored, created, err := repository.CreateFinalizedCAS(ctx, first, 0)
	if err != nil || !created || stored.SnapshotNumber != 1 {
		t.Fatalf("create first snapshot=%+v created=%v err=%v", stored, created, err)
	}
	replayed, created, err := repository.CreateFinalizedCAS(ctx, postgresAssessmentSnapshot(t, tenantA, cycleID, assessmentID, "snapshot-replay", "request-first", runOne), 0)
	if err != nil || created || replayed.ID != stored.ID {
		t.Fatalf("replay snapshot=%+v created=%v err=%v", replayed, created, err)
	}
	if _, err := repository.Get(ctx, tenantB, stored.ID); !errors.Is(err, shared.ErrNotFound) {
		t.Fatalf("cross-tenant get=%v", err)
	}

	legacyRun := runOne
	legacyRun.Provenance = scanrun.ProvenanceLegacy
	legacy := postgresAssessmentSnapshot(t, tenantA, cycleID, assessmentID, "snapshot-legacy", "request-legacy", legacyRun)
	if projection, created, err := repository.CreateLegacyProjection(ctx, legacy); err != nil || !created || projection.SnapshotNumber != 2 || projection.DefaultVersion != 0 {
		t.Fatalf("legacy projection=%+v created=%v err=%v", projection, created, err)
	}

	runTwo := postgresNativeRun(t, tenantA, assessmentID, shared.ID(fmt.Sprintf("snapshot-run-2-%d", suffix)), "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb")
	sealPostgresNativeRun(t, ctx, runRepository, &runTwo, time.Now().UTC())
	second := postgresAssessmentSnapshot(t, tenantA, cycleID, assessmentID, "snapshot-second", "request-second", runTwo)
	storedSecond, created, err := repository.CreateFinalizedCAS(ctx, second, 1)
	if err != nil || !created || storedSecond.SnapshotNumber != 3 || storedSecond.DefaultVersion != 2 {
		t.Fatalf("create second snapshot=%+v created=%v err=%v", storedSecond, created, err)
	}
	if _, err := repository.GetDefaultBeforeSnapshot(ctx, tenantA, assessmentID, storedSecond.ID); !errors.Is(err, shared.ErrConflict) {
		t.Fatalf("missing finalization audit must not select a baseline: %v", err)
	}
	if _, err := repository.GetDefaultBeforeSnapshot(ctx, tenantB, assessmentID, storedSecond.ID); !errors.Is(err, shared.ErrNotFound) {
		t.Fatalf("cross-tenant historical default=%v", err)
	}
	// These direct CAS writes have no audit records. Even a known current
	// event cannot disambiguate an unaudited predecessor from a later default.
	audit := NewAuditLog(pool)
	recordFinalization := func(snapshot *assessmentsnapshot.Snapshot) {
		t.Helper()
		if err := audit.Record(shared.WithTenant(ctx, tenantA), ports.AuditEntry{
			Action: "assessment_snapshot.finalized", Target: snapshot.ID.String(), Actor: snapshot.FinalizedBy, At: *snapshot.FinalizedAt,
			Metadata: map[string]string{"tenant_id": tenantA.String(), "cycle_id": cycleID.String(), "assessment_id": assessmentID.String(), "content_hash": snapshot.ContentHash},
		}); err != nil {
			t.Fatal(err)
		}
	}
	recordFinalization(storedSecond)
	if _, err := repository.GetDefaultBeforeSnapshot(ctx, tenantA, assessmentID, storedSecond.ID); !errors.Is(err, shared.ErrConflict) {
		t.Fatalf("missing predecessor audit selected a baseline: %v", err)
	}
	recordFinalization(stored)
	recordFinalization(stored)
	if _, err := repository.GetDefaultBeforeSnapshot(ctx, tenantA, assessmentID, storedSecond.ID); !errors.Is(err, shared.ErrConflict) {
		t.Fatalf("ambiguous predecessor audit selected a baseline: %v", err)
	}
	if id, err := repository.GetPredecessorSnapshotID(ctx, tenantA, assessmentID, storedSecond.SnapshotNumber, storedSecond.DefaultVersion-1); err != nil || id != stored.ID {
		t.Fatalf("predecessor across backfill=%s err=%v, want %s", id, err, stored.ID)
	}
	if _, err := repository.GetPredecessorSnapshotID(ctx, tenantB, assessmentID, storedSecond.SnapshotNumber, stored.DefaultVersion); !errors.Is(err, shared.ErrNotFound) {
		t.Fatalf("cross-tenant predecessor=%v", err)
	}
	if _, err := repository.GetPredecessorSnapshotID(ctx, tenantA, assessmentID, storedSecond.SnapshotNumber, 0); !errors.Is(err, shared.ErrNotFound) {
		t.Fatalf("legacy projection selected as predecessor: %v", err)
	}
	old, err := repository.Get(ctx, tenantA, stored.ID)
	if err != nil || old.Lifecycle != assessmentsnapshot.LifecycleSuperseded {
		t.Fatalf("superseded snapshot=%+v err=%v", old, err)
	}
	if _, _, err := repository.CreateFinalizedCAS(ctx, postgresAssessmentSnapshot(t, tenantA, cycleID, assessmentID, "snapshot-stale", "request-stale", runOne), 1); !errors.Is(err, shared.ErrConflict) {
		t.Fatalf("stale default CAS=%v", err)
	}

	if err := WithTenant(ctx, pool, tenantA.String(), func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE assessment_snapshots SET content_hash=$1 WHERE tenant_id=$2 AND id=$3`,
			"cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc", tenantA.String(), storedSecond.ID.String())
		return err
	}); err == nil {
		t.Fatal("finalized snapshot accepted content mutation")
	}

	for _, table := range []string{"assessment_snapshots", "assessment_snapshot_run_refs", "assessment_snapshot_lane_refs", "assessment_snapshot_dimensions", "assessment_snapshot_counters", "assessment_snapshot_defaults"} {
		var forced bool
		if err := pool.QueryRow(ctx, `SELECT relforcerowsecurity FROM pg_class WHERE oid=$1::regclass`, table).Scan(&forced); err != nil || !forced {
			t.Fatalf("FORCE RLS %s=%v err=%v", table, forced, err)
		}
	}
}

// Reproduce records written before finalization captured the retest parent.
type legacySnapshotAudit struct{ ports.AuditLogger }

func (a legacySnapshotAudit) Record(ctx context.Context, entry ports.AuditEntry) error {
	if entry.Action == "assessment_snapshot.finalized" {
		delete(entry.Metadata, "predecessor_assessment_id")
	}
	return a.AuditLogger.Record(ctx, entry)
}

func TestPostgresAssessmentSnapshotRetestReplay(t *testing.T) {
	ctx, pool := setupTestDB(t)
	for _, tc := range []struct {
		hasDefault, alreadyQueued bool
		shift                     time.Duration
		reparent, legacy          bool
	}{
		{true, false, 0, false, false}, {true, true, 0, false, false},
		{true, false, -time.Second, false, false}, {true, true, -time.Second, false, false},
		{false, false, 0, false, false}, {false, true, -time.Second, false, false},
		{true, false, 0, true, false}, {true, true, 0, true, false}, {false, true, 0, true, false},
		{true, false, 0, false, true}, {true, false, 0, true, true},
	} {
		t.Run(fmt.Sprintf("default=%t/queued=%t/shift=%s/reparent=%t/legacy=%t", tc.hasDefault, tc.alreadyQueued, tc.shift, tc.reparent, tc.legacy), func(t *testing.T) {
			suffix := fmt.Sprintf("retest-%d", time.Now().UnixNano())
			tenant, root, cycle, run := createPostgresSnapshotFixture(t, ctx, pool, suffix)
			retest := shared.ID(suffix)
			ensureTestTenantAndEngagement(t, ctx, pool, tenant, retest, "", "")
			clock := &snapshotPostgresClock{now: time.Now().UTC().Truncate(time.Microsecond)}
			cycles := NewAssessmentCycleRepository(pool)
			member, err := assessmentcycle.NewRetestMember(tenant, cycle, retest, root, 1, "operator", clock.now)
			if err != nil {
				t.Fatal(err)
			}
			if err := cycles.CreateMember(ctx, member); err != nil {
				t.Fatal(err)
			}
			runs := NewScanRunStore(pool)
			retestRun := postgresNativeRun(t, tenant, retest, "run-"+retest, strings.Repeat("a", 64))
			sealPostgresNativeRun(t, ctx, runs, &retestRun, clock.now)
			next := postgresNativeRun(t, tenant, root, "next-"+retest, strings.Repeat("b", 64))
			sealPostgresNativeRun(t, ctx, runs, &next, clock.now)
			ids, tx := &snapshotPostgresIDs{prefix: suffix}, NewTenantTransactionRunner(pool)
			var audit ports.AuditLogger = NewAuditLog(pool)
			if tc.legacy {
				audit = legacySnapshotAudit{audit}
			}
			snapshots, comparisons := NewAssessmentSnapshotRepository(pool), NewAssessmentComparisonRepository(pool)
			finalizer, err := snapshotuc.NewService(snapshots, cycles, NewEngagementRepository(pool), runs, tx, ids, clock, audit)
			if err != nil {
				t.Fatal(err)
			}
			lineage := NewFindingLineageRepository(pool)
			verification, err := comparisonuc.NewRetestVerificationReader(lineage, snapshots, NewRetestRepository(pool))
			if err != nil {
				t.Fatal(err)
			}
			service, err := comparisonuc.NewService(comparisons, snapshots, cycles, lineage, tx, audit, clock, ids, verification, nil)
			if err != nil {
				t.Fatal(err)
			}
			coordinator, err := assessmentlifecycle.NewShadowCoordinator(cycles, snapshots, finalizer, service, func(string) bool { return true })
			if err != nil {
				t.Fatal(err)
			}
			seal := func(run scanrun.ScanRun) {
				t.Helper()
				if err := coordinator.AssessmentScanRunSealed(ctx, tenant, run.EngagementID, shared.ID(run.ID)); err != nil {
					t.Fatal(err)
				}
			}
			var baseline shared.ID
			if tc.hasDefault {
				seal(run)
				first, _, err := snapshots.GetDefault(ctx, tenant, root)
				if err != nil {
					t.Fatal(err)
				}
				baseline = first.ID
			}
			sibling := "sibling-" + retest
			if tc.reparent {
				ensureTestTenantAndEngagement(t, ctx, pool, tenant, sibling, "", "")
				parent, err := assessmentcycle.NewRetestMember(tenant, cycle, sibling, root, 2, "operator", clock.now)
				if err != nil {
					t.Fatal(err)
				}
				if err := cycles.CreateMember(ctx, parent); err != nil {
					t.Fatal(err)
				}
				siblingRun := postgresNativeRun(t, tenant, sibling, "run-"+sibling, strings.Repeat("c", 64))
				sealPostgresNativeRun(t, ctx, runs, &siblingRun, clock.now)
				seal(siblingRun)
			}
			clock.now = clock.now.Add(time.Second)
			if tc.alreadyQueued {
				seal(retestRun)
			} else if _, _, err := finalizer.Finalize(ctx, snapshotuc.FinalizeInput{
				TenantID: tenant, CycleID: cycle, AssessmentID: retest, SelectedRunIDs: []string{retestRun.ID},
				RequestKey: "shadow:scan:" + retestRun.ID, Actor: "system:assessment-lifecycle-shadow",
			}); err != nil {
				t.Fatal(err)
			}
			current, _, err := snapshots.GetDefault(ctx, tenant, retest)
			if err != nil {
				t.Fatal(err)
			}
			clock.now = clock.now.Add(tc.shift)
			seal(next)
			if tc.reparent {
				if err := member.Reparent(sibling, 1); err != nil {
					t.Fatal(err)
				}
				if err := cycles.UpdateMemberCAS(ctx, member, 1); err != nil {
					t.Fatal(err)
				}
			}
			if tc.legacy && tc.reparent {
				err := coordinator.AssessmentScanRunSealed(ctx, tenant, retest, shared.ID(retestRun.ID))
				if !errors.Is(err, shared.ErrConflict) {
					t.Fatalf("ambiguous legacy parent should fail closed: %v", err)
				}
			} else {
				seal(retestRun)
			}
			queued, err := comparisons.ListMetadataByCycle(ctx, tenant, cycle)
			if err != nil {
				t.Fatal(err)
			}
			var baselines []shared.ID
			for _, item := range queued {
				if item.CurrentSnapshotID == current.ID {
					baselines = append(baselines, item.BaselineSnapshotID)
				}
			}
			wantPair := tc.hasDefault && !(tc.legacy && tc.reparent)
			if wantPair && (len(baselines) != 1 || baselines[0] != baseline) || !wantPair && len(baselines) != 0 {
				t.Fatalf("retest baselines=%v, original default=%q", baselines, baseline)
			}
		})
	}
}

func TestPostgresAssessmentSnapshotRepositoryConcurrentInitialCASHasNoNumberGap(t *testing.T) {
	ctx, pool := setupTestDB(t)
	suffix := time.Now().UnixNano()
	tenantID := shared.ID(fmt.Sprintf("snapshot-concurrent-tenant-%d", suffix))
	assessmentID := shared.ID(fmt.Sprintf("snapshot-concurrent-assessment-%d", suffix))
	cycleID := shared.ID(fmt.Sprintf("snapshot-concurrent-cycle-%d", suffix))
	ensureTestTenantAndEngagement(t, ctx, pool, tenantID, assessmentID, "", "")

	cycleRepository := NewAssessmentCycleRepository(pool)
	cycle, err := assessmentcycle.NewAssessmentCycle(cycleID, tenantID, "Concurrent snapshot cycle", assessmentcycle.BoundaryStandalone, "", "", assessmentID, "operator", time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	member, err := assessmentcycle.NewInitialMember(tenantID, cycleID, assessmentID, "operator", time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	if err := cycleRepository.CreateCycle(ctx, cycle); err != nil {
		t.Fatal(err)
	}
	if err := cycleRepository.CreateMember(ctx, member); err != nil {
		t.Fatal(err)
	}

	runRepository := NewScanRunStore(pool)
	run := postgresNativeRun(t, tenantID, assessmentID, shared.ID(fmt.Sprintf("snapshot-concurrent-run-%d", suffix)), "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd")
	sealPostgresNativeRun(t, ctx, runRepository, &run, time.Now().UTC())

	repository := NewAssessmentSnapshotRepository(pool)
	candidates := []*assessmentsnapshot.Snapshot{
		postgresAssessmentSnapshot(t, tenantID, cycleID, assessmentID, fmt.Sprintf("snapshot-concurrent-a-%d", suffix), "request-a", run),
		postgresAssessmentSnapshot(t, tenantID, cycleID, assessmentID, fmt.Sprintf("snapshot-concurrent-b-%d", suffix), "request-b", run),
	}
	type result struct {
		snapshot *assessmentsnapshot.Snapshot
		created  bool
		err      error
	}
	start := make(chan struct{})
	results := make(chan result, len(candidates))
	var wait sync.WaitGroup
	for _, candidate := range candidates {
		wait.Add(1)
		go func(candidate *assessmentsnapshot.Snapshot) {
			defer wait.Done()
			<-start
			stored, created, err := repository.CreateFinalizedCAS(ctx, candidate, 0)
			results <- result{snapshot: stored, created: created, err: err}
		}(candidate)
	}
	close(start)
	wait.Wait()
	close(results)

	var winner *assessmentsnapshot.Snapshot
	var successes, conflicts int
	for result := range results {
		switch {
		case result.err == nil && result.created:
			successes++
			winner = result.snapshot
		case errors.Is(result.err, shared.ErrConflict):
			conflicts++
		default:
			t.Fatalf("concurrent initial CAS result=%+v", result)
		}
	}
	if successes != 1 || conflicts != 1 || winner == nil || winner.SnapshotNumber != 1 {
		t.Fatalf("concurrent initial CAS successes=%d conflicts=%d winner=%+v", successes, conflicts, winner)
	}
	defaultSnapshot, pointer, err := repository.GetDefault(ctx, tenantID, assessmentID)
	if err != nil || pointer.Version != 1 || defaultSnapshot.ID != winner.ID {
		t.Fatalf("default snapshot=%+v pointer=%+v err=%v", defaultSnapshot, pointer, err)
	}
	snapshots, err := repository.ListByAssessment(ctx, tenantID, assessmentID)
	if err != nil || len(snapshots) != 1 || snapshots[0].SnapshotNumber != 1 {
		t.Fatalf("snapshots=%+v err=%v", snapshots, err)
	}
}

func TestPostgresAssessmentSnapshotConcurrentReplayAndAuditRollback(t *testing.T) {
	ctx, pool := setupTestDB(t)
	suffix := time.Now().UnixNano()
	tenantID, assessmentID, cycleID, run := createPostgresSnapshotFixture(t, ctx, pool, fmt.Sprintf("replay-%d", suffix))
	repository := NewAssessmentSnapshotRepository(pool)
	candidate := postgresAssessmentSnapshot(t, tenantID, cycleID, assessmentID, fmt.Sprintf("snapshot-replay-%d", suffix), "request-replay", run)

	type result struct {
		snapshot *assessmentsnapshot.Snapshot
		created  bool
		err      error
	}
	start := make(chan struct{})
	results := make(chan result, 2)
	var wait sync.WaitGroup
	for index := 0; index < 2; index++ {
		wait.Add(1)
		go func() {
			defer wait.Done()
			<-start
			stored, created, err := repository.CreateFinalizedCAS(context.Background(), candidate, 0)
			results <- result{snapshot: stored, created: created, err: err}
		}()
	}
	close(start)
	wait.Wait()
	close(results)
	var createdCount, replayCount int
	for result := range results {
		if result.err != nil || result.snapshot == nil || result.snapshot.ID != candidate.ID {
			t.Fatalf("concurrent replay result=%+v", result)
		}
		if result.created {
			createdCount++
		} else {
			replayCount++
		}
	}
	if createdCount != 1 || replayCount != 1 {
		t.Fatalf("concurrent replay created=%d replayed=%d", createdCount, replayCount)
	}

	failureTenant, failureAssessment, _, failureRun := createPostgresSnapshotFixture(t, ctx, pool, fmt.Sprintf("rollback-%d", suffix))
	failureRepository := NewAssessmentSnapshotRepository(pool)
	service, err := snapshotuc.NewService(
		failureRepository, NewAssessmentCycleRepository(pool), NewEngagementRepository(pool), NewScanRunStore(pool), NewTenantTransactionRunner(pool),
		&snapshotPostgresIDs{prefix: fmt.Sprintf("snapshot-rollback-%d", suffix)},
		snapshotPostgresClock{now: time.Date(2026, time.September, 1, 15, 0, 0, 0, time.UTC)}, snapshotFailureAudit{},
	)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := service.Finalize(ctx, snapshotuc.FinalizeInput{
		TenantID: failureTenant, AssessmentID: failureAssessment, SelectedRunIDs: []string{failureRun.ID},
		RequestKey: "request-audit-failure", ExpectedDefaultVersion: 0, Actor: "operator",
	}); err == nil || !strings.Contains(err.Error(), "forced snapshot audit failure") {
		t.Fatalf("audit failure=%v", err)
	}
	if _, err := failureRepository.GetByRequestKey(ctx, failureTenant, failureAssessment, "request-audit-failure"); !errors.Is(err, shared.ErrNotFound) {
		t.Fatalf("audit failure retained snapshot=%v", err)
	}
	if snapshots, err := failureRepository.ListByAssessment(ctx, failureTenant, failureAssessment); err != nil || len(snapshots) != 0 {
		t.Fatalf("audit rollback snapshots=%+v err=%v", snapshots, err)
	}
}

func createPostgresSnapshotFixture(t *testing.T, ctx context.Context, pool *pgxpool.Pool, suffix string) (shared.ID, shared.ID, shared.ID, scanrun.ScanRun) {
	t.Helper()
	tenantID := shared.ID("snapshot-service-tenant-" + suffix)
	assessmentID := shared.ID("snapshot-service-assessment-" + suffix)
	cycleID := shared.ID("snapshot-service-cycle-" + suffix)
	ensureTestTenantAndEngagement(t, ctx, pool, tenantID, assessmentID, "", "")
	cycle, err := assessmentcycle.NewAssessmentCycle(cycleID, tenantID, "Snapshot service cycle", assessmentcycle.BoundaryStandalone, "", "", assessmentID, "operator", time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	member, err := assessmentcycle.NewInitialMember(tenantID, cycleID, assessmentID, "operator", time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	cycles := NewAssessmentCycleRepository(pool)
	if err := cycles.CreateCycle(ctx, cycle); err != nil {
		t.Fatal(err)
	}
	if err := cycles.CreateMember(ctx, member); err != nil {
		t.Fatal(err)
	}
	run := postgresNativeRun(t, tenantID, assessmentID, shared.ID("snapshot-service-run-"+suffix), strings.Repeat("e", 64))
	runs := NewScanRunStore(pool)
	sealPostgresNativeRun(t, ctx, runs, &run, time.Now().UTC())
	return tenantID, assessmentID, cycleID, run
}

type snapshotFailureAudit struct{}

func (snapshotFailureAudit) Record(context.Context, ports.AuditEntry) error {
	return errors.New("forced snapshot audit failure")
}

type snapshotPostgresClock struct{ now time.Time }

func (clock snapshotPostgresClock) Now() time.Time { return clock.now }

type snapshotPostgresIDs struct {
	prefix string
	next   int
}

func (ids *snapshotPostgresIDs) NewID() shared.ID {
	ids.next++
	return shared.ID(fmt.Sprintf("%s-%d", ids.prefix, ids.next))
}

func postgresAssessmentSnapshot(t *testing.T, tenantID, cycleID, assessmentID shared.ID, snapshotID, requestKey string, run scanrun.ScanRun) *assessmentsnapshot.Snapshot {
	t.Helper()
	if !run.IsSealed() {
		t.Fatal("expected sealed scan run")
	}
	snapshot, err := assessmentsnapshot.NewFinalized(tenantID, shared.ID(snapshotID), cycleID, assessmentID,
		assessmentsnapshot.Boundary{Kind: assessmentcycle.BoundaryStandalone}, requestKey, "operator", time.Now().UTC(),
		[]assessmentsnapshot.SelectedRun{{
			ID: run.ID, ManifestHash: run.ManifestHash, Provenance: run.Provenance,
			TerminalStatus: run.TerminalStatus, Trusted: true, Lanes: run.Lanes,
		}})
	if err != nil {
		t.Fatal(err)
	}
	return snapshot
}

func postgresNativeRun(t *testing.T, tenantID, assessmentID shared.ID, runID shared.ID, revision string) scanrun.ScanRun {
	t.Helper()
	started := time.Now().UTC().Add(-2 * time.Minute)
	finished := started.Add(time.Minute)
	target, err := scanrun.CanonicalizeRepositoryTarget("https://example.com/synapse/repo.git", revision)
	if err != nil {
		t.Fatal(err)
	}
	return scanrun.ScanRun{
		TenantID: tenantID, EngagementID: assessmentID, ID: runID.String(), Provenance: scanrun.ProvenanceNative,
		TerminalStatus: scanrun.StatusBuilding, ManifestSchemaVersion: scanrun.CurrentManifestSchemaVersion, CreatedAt: started, UpdatedAt: started,
		Lanes: []scanrun.Lane{{
			TenantID: tenantID, EngagementID: assessmentID, ScanRunID: runID.String(), LaneKey: "sca", Producer: "sca",
			TerminalStatus: scanrun.StatusSucceeded, Target: target, AuthoritativeFindingKinds: []string{"vulnerability"},
			IncludedScope: []string{"src/**"}, ExcludedScope: []string{"vendor/**"}, StartedAt: started, FinishedAt: &finished,
			ResultSHA256: strings.Repeat("a", 64), ManifestSchemaVersion: scanrun.CurrentManifestSchemaVersion,
			Versions: []scanrun.LaneVersion{{VersionKind: scanrun.VersionScanner, Name: "sca", Version: "1"}},
			Stages:   []scanrun.LaneStage{{StageKey: "scan", Status: scanrun.StageSucceeded, StartedAt: started, FinishedAt: &finished}},
		}},
	}
}

func sealPostgresNativeRun(t *testing.T, ctx context.Context, repository *ScanRunStore, run *scanrun.ScanRun, sealedAt time.Time) {
	t.Helper()
	building := *run
	building.Lanes = nil
	if err := repository.SaveScanRun(ctx, building); err != nil {
		t.Fatal(err)
	}
	lanes := append([]scanrun.Lane(nil), run.Lanes...)
	for index := range lanes {
		lanes[index].SealedAt = &sealedAt
		hash, err := scanrun.ComputeManifestHash(lanes[index])
		if err != nil {
			t.Fatal(err)
		}
		lanes[index].ManifestHash = hash
	}
	manifestHash, err := scanrun.ComputeRunManifestHash(lanes)
	if err != nil {
		t.Fatal(err)
	}
	if err := repository.SealScanRun(ctx, ports.SealScanRunCommand{
		TenantID: run.TenantID, RunID: run.ID, TerminalStatus: scanrun.StatusSucceeded, Lanes: lanes,
		ManifestSchemaVersion: scanrun.CurrentManifestSchemaVersion, ManifestHash: manifestHash, SealedAt: sealedAt,
	}); err != nil {
		t.Fatal(err)
	}
	stored, err := repository.GetScanRun(ctx, run.TenantID, run.ID)
	if err != nil {
		t.Fatal(err)
	}
	*run = stored
}
