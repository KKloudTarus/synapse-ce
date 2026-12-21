package sca

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/domain/assessmentcomparison"
	"github.com/KKloudTarus/synapse-ce/internal/domain/assessmentcycle"
	"github.com/KKloudTarus/synapse-ce/internal/domain/assessmentsnapshot"
	"github.com/KKloudTarus/synapse-ce/internal/domain/finding"
	"github.com/KKloudTarus/synapse-ce/internal/domain/scanrun"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/persistence/memory"
	comparisonuc "github.com/KKloudTarus/synapse-ce/internal/usecase/assessmentcomparison"
	cycleuc "github.com/KKloudTarus/synapse-ce/internal/usecase/assessmentcycle"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/assessmentlifecycle"
	snapshotuc "github.com/KKloudTarus/synapse-ce/internal/usecase/assessmentsnapshot"
	lineageuc "github.com/KKloudTarus/synapse-ce/internal/usecase/findinglineage"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

// The coordinator uses the underlying stores so its initial lookups succeed.
type licenseLifecycleInputs struct {
	ports.AssessmentSnapshotRepository
	ports.AssessmentCycleRepository
	ports.AssessmentSnapshotRunReader
	ports.FindingRepository
	fail string
}

func (r *licenseLifecycleInputs) ListByEngagement(ctx context.Context, eng shared.ID) ([]finding.Finding, error) {
	if r.fail == "stored findings" {
		return nil, errors.New("stored findings unavailable")
	}
	return r.FindingRepository.ListByEngagement(ctx, eng)
}

func (r *licenseLifecycleInputs) GetByRequestKey(ctx context.Context, tenant, assessment shared.ID, key string) (*assessmentsnapshot.Snapshot, error) {
	if r.fail == "request key" {
		return nil, errors.New("request key unavailable")
	}
	return r.AssessmentSnapshotRepository.GetByRequestKey(ctx, tenant, assessment, key)
}

func (r *licenseLifecycleInputs) GetDefault(ctx context.Context, tenant, assessment shared.ID) (*assessmentsnapshot.Snapshot, ports.AssessmentSnapshotDefault, error) {
	if r.fail == "default" {
		return nil, ports.AssessmentSnapshotDefault{}, errors.New("default unavailable")
	}
	return r.AssessmentSnapshotRepository.GetDefault(ctx, tenant, assessment)
}

func (r *licenseLifecycleInputs) GetScanRun(ctx context.Context, tenant shared.ID, run string) (scanrun.ScanRun, error) {
	if r.fail == "run" {
		return scanrun.ScanRun{}, errors.New("run unavailable")
	}
	return r.AssessmentSnapshotRunReader.GetScanRun(ctx, tenant, run)
}

func (r *licenseLifecycleInputs) GetMember(ctx context.Context, tenant, cycle, assessment shared.ID) (*assessmentcycle.Member, error) {
	if r.fail == "member" {
		return nil, errors.New("member unavailable")
	}
	return r.AssessmentCycleRepository.GetMember(ctx, tenant, cycle, assessment)
}

func (r *licenseLifecycleInputs) Get(ctx context.Context, tenant, id shared.ID) (*assessmentsnapshot.Snapshot, error) {
	if r.fail == "comparison snapshot" {
		return nil, errors.New("comparison snapshot unavailable")
	}
	return r.AssessmentSnapshotRepository.Get(ctx, tenant, id)
}

func (r *licenseLifecycleInputs) ListMembers(ctx context.Context, tenant, cycle shared.ID) ([]assessmentcycle.Member, error) {
	if r.fail == "comparison members" {
		return nil, errors.New("comparison members unavailable")
	}
	return r.AssessmentCycleRepository.ListMembers(ctx, tenant, cycle)
}

type licenseReplaySnapshots struct {
	*memory.AssessmentSnapshotRepository
	readErr  error
	writeErr error
}

func (r *licenseReplaySnapshots) CreateMemberSnapshotCAS(ctx context.Context, snapshot *assessmentsnapshot.Snapshot, version int64, predecessor shared.ID) (*assessmentsnapshot.Snapshot, bool, error) {
	stored, created, err := r.AssessmentSnapshotRepository.CreateMemberSnapshotCAS(ctx, snapshot, version, predecessor)
	if err == nil && created {
		err = r.writeErr
	}
	return stored, created, err
}

func (r *licenseReplaySnapshots) GetPredecessorSnapshotID(ctx context.Context, tenant, assessment shared.ID, number int, version int64) (shared.ID, error) {
	if err := r.readErr; err != nil {
		r.readErr = nil
		return "", err
	}
	return r.AssessmentSnapshotRepository.GetPredecessorSnapshotID(ctx, tenant, assessment, number, version)
}

type licenseReplayComparisons struct {
	*memory.AssessmentComparisonRepository
	readErr  error
	writeErr error
}

func (r *licenseReplayComparisons) HasLifecycleComparison(ctx context.Context, tenant, cycle, baseline, current shared.ID, fingerprint, risk int) (bool, error) {
	if err := r.readErr; err != nil {
		r.readErr = nil
		return false, err
	}
	return r.AssessmentComparisonRepository.HasLifecycleComparison(ctx, tenant, cycle, baseline, current, fingerprint, risk)
}

func (r *licenseReplayComparisons) CreateQueued(ctx context.Context, pair assessmentcomparison.Comparison) (assessmentcomparison.Comparison, bool, error) {
	stored, created, err := r.AssessmentComparisonRepository.CreateQueued(ctx, pair)
	if err == nil && created {
		err = r.writeErr
	}
	return stored, created, err
}

type lifecycleTransactions struct {
	ports.TenantTransactionRunner
	beginErr, commitErr error
}

func (tx *lifecycleTransactions) Run(ctx context.Context, tenant shared.ID, fn func(context.Context) error) error {
	if tx.beginErr != nil {
		return tx.beginErr
	}
	if err := tx.TenantTransactionRunner.Run(ctx, tenant, fn); err != nil {
		return err
	}
	return tx.commitErr
}

type licenseLifecycleFixture struct {
	importedLicenseFixture
	inputs      *licenseLifecycleInputs
	snapshots   *licenseReplaySnapshots
	comparisons *licenseReplayComparisons
	cycleID     shared.ID
	snapshotTx  *lifecycleTransactions
	pairTx      *lifecycleTransactions
	projector   *lineageuc.ShadowProjector
	lineage     *memory.FindingLineageRepository
	audit       *nativeEvidenceAudit
}

func newLicenseLifecycleFixture(t *testing.T) licenseLifecycleFixture {
	t.Helper()
	f := newImportedLicenseFixture(t)
	f.maxAttempts = 1
	cycles := memory.NewAssessmentCycleRepository()
	snapshots := &licenseReplaySnapshots{AssessmentSnapshotRepository: memory.NewAssessmentSnapshotRepository()}
	comparisons := &licenseReplayComparisons{AssessmentComparisonRepository: memory.NewAssessmentComparisonRepository()}
	lineage := memory.NewFindingLineageRepository()
	ids, clock, audit := f.svc.ids, f.svc.clock, f.svc.audit
	cycleService, err := cycleuc.NewService(cycles, f.engagements, nil, nil, f.tx, ids, clock, audit)
	if err != nil {
		t.Fatal(err)
	}
	cycle, _, err := cycleService.CreateInitialCycle(f.ctx, cycleuc.CreateInitialCycleInput{
		TenantID: f.eng.TenantID, RootAssessmentID: f.eng.ID, Name: f.eng.Name, BoundaryKind: assessmentcycle.BoundaryStandalone, Actor: "operator",
	})
	if err != nil {
		t.Fatal(err)
	}
	f.svc.findings = memory.NewFindingRepository()
	inputs := &licenseLifecycleInputs{AssessmentSnapshotRepository: snapshots, AssessmentCycleRepository: cycles, AssessmentSnapshotRunReader: f.runs, FindingRepository: f.svc.findings}
	snapshotTx := &lifecycleTransactions{TenantTransactionRunner: f.tx}
	pairTx := &lifecycleTransactions{TenantTransactionRunner: f.tx}
	finalizer, err := snapshotuc.NewService(inputs, inputs, f.engagements, inputs, snapshotTx, ids, clock, audit)
	if err != nil {
		t.Fatal(err)
	}
	projectionAudit := &nativeEvidenceAudit{}
	correlation, err := lineageuc.NewService(lineage, f.tx, projectionAudit, clock, ids, nil)
	if err != nil {
		t.Fatal(err)
	}
	projector, err := lineageuc.NewShadowProjector(correlation, cycles, snapshots, inputs, func(string) bool { return true })
	if err != nil {
		t.Fatal(err)
	}
	projector.SetNativeEvidence(f.runs, f.runs)
	finalizer.SetFinalizationObserver(projector)
	verification, err := comparisonuc.NewRetestVerificationReader(lineage, snapshots, memory.NewRetestRepository())
	if err != nil {
		t.Fatal(err)
	}
	comparison, err := comparisonuc.NewService(comparisons, inputs, inputs, lineage, pairTx, audit, clock, ids, verification, nil)
	if err != nil {
		t.Fatal(err)
	}
	coordinator, err := assessmentlifecycle.NewShadowCoordinator(cycles, snapshots, finalizer, comparison, func(string) bool { return true })
	if err != nil {
		t.Fatal(err)
	}
	f.svc.SetScanRunObserver(coordinator)
	if first := f.deliver(t, f.start(t).ID, delivery{}); first.Status != ports.ScanSucceeded {
		t.Fatalf("baseline job = %s (%q)", first.Status, first.Error)
	}
	return licenseLifecycleFixture{
		importedLicenseFixture: f, inputs: inputs, snapshots: snapshots, comparisons: comparisons, cycleID: cycle.ID,
		snapshotTx: snapshotTx, pairTx: pairTx, projector: projector, lineage: lineage, audit: projectionAudit,
	}
}

func (f licenseLifecycleFixture) publication(t *testing.T, jobID string) shared.ID {
	t.Helper()
	items, err := f.snapshots.ListByAssessment(f.ctx, f.eng.TenantID, f.eng.ID)
	if err != nil || len(items) != 2 || items[1].RequestKey != "shadow:scan:"+jobID {
		t.Fatalf("want a baseline and one snapshot for this job, got %d, err=%v", len(items), err)
	}
	pairs, err := f.comparisons.ListMetadataByCycle(f.ctx, f.eng.TenantID, f.cycleID)
	if err != nil || len(pairs) != 1 || pairs[0].BaselineSnapshotID != items[0].ID || pairs[0].CurrentSnapshotID != items[1].ID {
		t.Fatalf("want one comparison of the original snapshots, got %d, err=%v", len(pairs), err)
	}
	return pairs[0].ID
}

func TestImportedLicenseLifecycleWriteFailure(t *testing.T) {
	for _, store := range []string{"snapshot", "comparison", "snapshot commit", "comparison commit"} {
		t.Run(store, func(t *testing.T) {
			f := newLicenseLifecycleFixture(t)
			failure := errors.New(store + " write outcome unknown")
			switch store {
			case "snapshot":
				f.snapshots.writeErr = failure
			case "comparison":
				f.comparisons.writeErr = failure
			case "snapshot commit":
				f.snapshotTx.commitErr = failure
			case "comparison commit":
				f.pairTx.commitErr = failure
			}
			got := f.deliver(t, f.start(t).ID, delivery{})
			stats, err := f.queue.Stats(f.ctx, ScanJobKind)
			if err != nil || got.Status != ports.ScanFailed || !strings.Contains(got.Error, failure.Error()) || stats.Done != 2 || stats.Queued != 0 {
				t.Fatalf("ambiguous write: job=%s (%q) queue=%+v err=%v", got.Status, got.Error, stats, err)
			}
		})
	}
}

func TestImportedLicenseLifecycleReadAfterTerminalRollback(t *testing.T) {
	temporary := errors.New("lifecycle lookup unavailable")
	for _, tc := range []struct {
		name        string
		predecessor error
		comparison  error
		pairCommit  error
		innerRead   string
		expired     bool
	}{
		{name: "predecessor", predecessor: temporary},
		{name: "comparison", comparison: temporary},
		{name: "existing pair commit", pairCommit: temporary},
		{name: "existing pair conflict", pairCommit: shared.ErrConflict},
		{name: "finalizer request key", innerRead: "request key"},
		{name: "finalizer default", innerRead: "default"},
		{name: "finalizer run", innerRead: "run"},
		{name: "invalid comparison", comparison: shared.ErrValidation},
		{name: "deadline", predecessor: temporary, expired: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newLicenseLifecycleFixture(t)

			job := f.start(t)
			f.svc.jobs = &failingTerminalSave{ScanJobStore: f.jobs, saves: 1, afterWrite: true}
			if got := f.deliver(t, job.ID, delivery{}); got.Status != ports.ScanRunning {
				t.Fatalf("terminal rollback = %s (%q)", got.Status, got.Error)
			}
			links := f.scanEvidenceLinks()
			pair := f.publication(t, job.ID)
			f.pairTx.commitErr = tc.pairCommit
			f.snapshots.readErr, f.comparisons.readErr, f.inputs.fail = tc.predecessor, tc.comparison, tc.innerRead
			if tc.expired {
				f.svc.clock = fakeClock{t: f.svc.licenseRecoveryDeadline(job.StartedAt)}
			}
			got := f.deliver(t, job.ID, delivery{})
			stats, err := f.queue.Stats(f.ctx, ScanJobKind)
			if err != nil || f.snapshots.readErr != nil || f.comparisons.readErr != nil {
				t.Fatalf("lifecycle lookup was not exercised: %v", err)
			}
			switch {
			case tc.expired:
				if stats.Failed != 1 || stats.Queued != 0 {
					t.Fatalf("deadline should consume the last attempt: %+v", stats)
				}
			case tc.comparison == shared.ErrValidation || tc.pairCommit == shared.ErrConflict:
				if got.Status != ports.ScanFailed || stats.Queued != 0 || stats.Done != 2 {
					t.Fatalf("permanent failure: job=%s queue=%+v", got.Status, stats)
				}
			default:
				if got.Status != ports.ScanRunning || stats.Queued != 1 || stats.Failed != 0 {
					t.Fatalf("temporary read: job=%s (%q) queue=%+v", got.Status, got.Error, stats)
				}
				f.inputs.fail = ""
				f.pairTx.commitErr = nil
				if done := f.deliver(t, job.ID, delivery{}); done.Status != ports.ScanSucceeded {
					t.Fatalf("recovery: job=%s (%q)", done.Status, done.Error)
				}
			}
			if f.publication(t, job.ID) != pair || f.scanEvidenceLinks() != links {
				t.Fatal("replay changed an existing comparison or duplicated evidence")
			}
		})
	}
}

func TestImportedLicenseLifecycleReadBeforePublication(t *testing.T) {
	for _, read := range []string{"member", "comparison snapshot", "comparison members", "snapshot begin", "comparison begin"} {
		t.Run(read, func(t *testing.T) {
			f := newLicenseLifecycleFixture(t)
			job := f.start(t)
			switch read {
			case "snapshot begin":
				f.snapshotTx.beginErr = errors.New("snapshot transaction unavailable")
			case "comparison begin":
				f.pairTx.beginErr = errors.New("comparison transaction unavailable")
			default:
				f.inputs.fail = read
			}
			got := f.deliver(t, job.ID, delivery{})
			links := f.scanEvidenceLinks()
			stats, err := f.queue.Stats(f.ctx, ScanJobKind)
			if err != nil || got.Status != ports.ScanRunning || stats.Queued != 1 || stats.Failed != 0 {
				t.Fatalf("temporary read: job=%s (%q) queue=%+v err=%v", got.Status, got.Error, stats, err)
			}
			f.inputs.fail = ""
			f.snapshotTx.beginErr, f.pairTx.beginErr = nil, nil
			if done := f.deliver(t, job.ID, delivery{}); done.Status != ports.ScanSucceeded || f.scanEvidenceLinks() != links {
				t.Fatalf("recovery: job=%s (%q) evidence=%d", done.Status, done.Error, f.scanEvidenceLinks())
			}
			f.publication(t, job.ID)
		})
	}
}

func TestImportedLicenseLifecycleProjectionReplay(t *testing.T) {
	for _, tc := range []struct {
		name     string
		terminal string
	}{
		{name: "evidence"},
		{name: "run"},
		{name: "stored findings"},
		{name: "corrupt evidence", terminal: shared.ErrValidation.Error()},
		{name: "audit write", terminal: "audit outcome unknown"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newLicenseLifecycleFixture(t)
			row, err := finding.NewManual("review", f.eng.ID, finding.ManualInput{Title: "License review", Severity: shared.SeverityLow}, f.svc.clock.Now())
			if err != nil {
				t.Fatal(err)
			}
			if err := f.svc.findings.Upsert(f.ctx, []finding.Finding{row}); err != nil {
				t.Fatal(err)
			}
			job := f.start(t)
			// Commit the native run before retrying publication with the real finalization observer.
			f.snapshotTx.beginErr = errors.New("snapshot transaction unavailable")
			if got := f.deliver(t, job.ID, delivery{}); got.Status != ports.ScanRunning {
				t.Fatalf("before replay: %s (%q)", got.Status, got.Error)
			}
			f.snapshotTx.beginErr = nil
			links := f.scanEvidenceLinks()
			seal := func() (string, string) {
				t.Helper()
				run, err := f.runs.GetScanRun(f.ctx, f.eng.TenantID, job.ID)
				if err != nil || !run.IsSealed() {
					t.Fatalf("expected sealed license run: %v", err)
				}
				evidence, err := f.runs.GetScanRunEvidence(f.ctx, f.eng.TenantID, job.ID)
				if err != nil {
					t.Fatal(err)
				}
				return run.ManifestHash, evidence.ContentHash
			}
			before, evidence := seal()
			switch tc.name {
			case "evidence":
				f.projector.SetNativeEvidence(unreadableLicenseEvidence{f.runs, errors.New("evidence unavailable")}, f.runs)
			case "run":
				f.projector.SetNativeEvidence(f.runs, unreadableLicenseRun{f.runs, errors.New("run unavailable")})
			case "stored findings":
				f.inputs.fail = tc.name
			case "corrupt evidence":
				corrupt := &tamperingRuns{ScanRunStore: f.runs.ScanRunStore, evidence: func(e *ports.ScanRunEvidence) { e.ContentHash = "" }}
				f.projector.SetNativeEvidence(corrupt, f.runs)
			case "audit write":
				f.audit.err = errors.New(tc.terminal)
			}
			got := f.deliver(t, job.ID, delivery{})
			if _, err := f.snapshots.GetByRequestKey(f.ctx, f.eng.TenantID, f.eng.ID, "shadow:scan:"+job.ID); !errors.Is(err, shared.ErrNotFound) {
				t.Fatalf("failed projection retained a snapshot: %v", err)
			}
			stats, err := f.queue.Stats(f.ctx, ScanJobKind)
			if tc.terminal != "" {
				if err != nil || got.Status != ports.ScanFailed || !strings.Contains(got.Error, tc.terminal) || stats.Queued != 0 || stats.Done != 2 {
					t.Fatalf("permanent failure: %s (%q) queue=%+v err=%v", got.Status, got.Error, stats, err)
				}
				return
			}
			if err != nil || got.Status != ports.ScanRunning || stats.Queued != 1 || stats.Failed != 0 {
				t.Fatalf("transient projection read: %s (%q) queue=%+v err=%v", got.Status, got.Error, stats, err)
			}
			f.projector.SetNativeEvidence(f.runs, f.runs)
			f.inputs.fail = ""
			if done := f.deliver(t, job.ID, delivery{}); done.Status != ports.ScanSucceeded {
				t.Fatalf("recovered job = %s (%q)", done.Status, done.Error)
			}
			after, recovered := seal()
			if before != after || evidence != recovered || f.scanEvidenceLinks() != links {
				t.Fatal("replay replaced or duplicated sealed evidence")
			}
			f.publication(t, job.ID)
			current, _, err := f.snapshots.GetDefault(f.ctx, f.eng.TenantID, f.eng.ID)
			if err != nil {
				t.Fatal(err)
			}
			observations, err := f.lineage.ListObservationsBySnapshot(f.ctx, f.eng.TenantID, f.cycleID, current.ID)
			if err != nil || len(observations) != 1 || observations[0].SourceFindingID != row.ID.String() {
				t.Fatalf("want one projected review, got %d, err=%v", len(observations), err)
			}
		})
	}
}
