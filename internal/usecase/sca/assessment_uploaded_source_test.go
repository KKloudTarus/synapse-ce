package sca

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	cycledom "github.com/KKloudTarus/synapse-ce/internal/domain/assessmentcycle"
	snapshotdom "github.com/KKloudTarus/synapse-ce/internal/domain/assessmentsnapshot"
	engdom "github.com/KKloudTarus/synapse-ce/internal/domain/engagement"
	"github.com/KKloudTarus/synapse-ce/internal/domain/scanrun"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/domain/sourcepackage"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

type uploadedCycleReader struct {
	ports.AssessmentCycleRepository
	assessmentID shared.ID
	err          error
}

func (r uploadedCycleReader) GetCycleByAssessment(_ context.Context, tenantID, assessmentID shared.ID) (*cycledom.AssessmentCycle, error) {
	if tenantID != "tenant" || assessmentID != r.assessmentID {
		return nil, shared.ErrNotFound
	}
	if r.err != nil {
		return nil, r.err
	}
	return &cycledom.AssessmentCycle{ID: "cycle", TenantID: tenantID, RootAssessmentID: "root"}, nil
}

type uploadedSnapshotReader struct {
	snapshot *snapshotdom.Snapshot
	err      error
}

func (r uploadedSnapshotReader) GetDefault(_ context.Context, tenantID, assessmentID shared.ID) (*snapshotdom.Snapshot, ports.AssessmentSnapshotDefault, error) {
	if tenantID != "tenant" || assessmentID != "root" {
		return nil, ports.AssessmentSnapshotDefault{}, shared.ErrNotFound
	}
	return r.snapshot, ports.AssessmentSnapshotDefault{}, r.err
}

func TestUploadedRetestNamespaceUsesImmutableRootSnapshotNotNewRevision(t *testing.T) {
	now := time.Date(2026, 9, 8, 0, 0, 0, 0, time.UTC)
	rootTarget := sourcepackage.TargetPrefix + strings.Repeat("a", 64)
	newTarget := sourcepackage.TargetPrefix + strings.Repeat("b", 64)
	item, err := engdom.New("retest", "tenant", "Revision", "", now)
	if err != nil {
		t.Fatal(err)
	}
	item.Scope.InScope = []engdom.Target{{Kind: engdom.TargetRepo, Value: newTarget}}
	request := ports.AcquireRequest{Kind: ports.TargetUpload, Value: newTarget}
	result := &ScanResult{Target: newTarget, ReproDigest: strings.Repeat("c", 64), Completeness: ports.Completeness{Confident: true}, Manifest: ports.ScanManifest{ToolVersions: map[string]string{"scanner": "1.0"}}}
	lane, _, err := assessmentSCALane(item, "run", now, now.Add(time.Second), request, result, strings.Repeat("d", 64))
	if err != nil {
		t.Fatal(err)
	}
	original := lane
	baseline := &snapshotdom.Snapshot{CycleID: "cycle", Provenance: snapshotdom.ProvenanceNative, Dimensions: []snapshotdom.Dimension{{Target: snapshotdom.Target{Kind: scanrun.TargetRepository, SchemaVersion: 1, Canonical: "managed-repository://sha256/" + strings.Repeat("e", 64)}, IncludedScope: []string{"repo:" + rootTarget}}}}
	service := &Service{assessmentCycles: uploadedCycleReader{assessmentID: item.ID}, assessmentSnapshots: uploadedSnapshotReader{snapshot: baseline}}
	if err := service.bindUploadedAssessmentSource(context.Background(), item, request, result, &lane); err != nil {
		t.Fatal(err)
	}
	if lane.Target.TargetIdentityCanonical != baseline.Dimensions[0].Target.Canonical || lane.Target.EvaluatedRevision != original.Target.EvaluatedRevision || lane.Target.EvaluatedRevision != strings.Repeat("d", 64) || lane.IncludedScope[0] != "repo:"+rootTarget {
		t.Fatalf("revision/identity binding=%+v", lane)
	}
	// A repository that was not an uploaded source cannot gain this namespace.
	unrelated := original
	unrelated.IncludedScope = []string{"repo:" + newTarget}
	baseline.Dimensions[0].IncludedScope = []string{"repo:https://example.com/unrelated.git"}
	if err := service.bindUploadedAssessmentSource(context.Background(), item, request, result, &unrelated); err != nil || unrelated.Target.TargetIdentityCanonical != original.Target.TargetIdentityCanonical {
		t.Fatalf("unrelated target remapped: %+v err=%v", unrelated.Target, err)
	}
	unavailable := errors.New("unavailable")
	service.assessmentSnapshots = uploadedSnapshotReader{err: unavailable}
	ctx, _ := ports.WithQueueClaim(t.Context(), "queue-job", 1)
	if err := service.bindUploadedAssessmentSource(ctx, item, request, result, &lane); !errors.Is(err, unavailable) || errors.Is(err, ports.ErrRetryable) {
		t.Fatalf("ordinary upload lookup failure = %v", err)
	}
	result.licenseFactsSHA256 = strings.Repeat("f", 64)
	if err := service.bindUploadedAssessmentSource(t.Context(), item, request, result, &lane); !errors.Is(err, unavailable) || errors.Is(err, ports.ErrRetryable) {
		t.Fatalf("inline license lookup failure = %v", err)
	}
}

func TestUploadedScanUsesVerifiedContentDigestForCompleteCoverage(t *testing.T) {
	now := time.Date(2026, 9, 8, 0, 0, 0, 0, time.UTC)
	item, err := engdom.New("initial", "tenant", "Native upload", "", now)
	if err != nil {
		t.Fatal(err)
	}
	digest := strings.Repeat("a", 64)
	request := ports.AcquireRequest{Kind: ports.TargetUpload, Value: sourcepackage.TargetPrefix + digest}
	result := &ScanResult{Target: request.Value, ReproDigest: strings.Repeat("b", 64), Completeness: ports.Completeness{Confident: true}, Manifest: ports.ScanManifest{ToolVersions: map[string]string{"scanner": "1"}}}
	lane, status, err := assessmentSCALane(item, "run", now, now.Add(time.Second), request, result, "")
	if err != nil || status != scanrun.StatusSucceeded || lane.Target.EvaluatedRevision != digest {
		t.Fatalf("native upload falsely partial: %+v status=%s err=%v", lane, status, err)
	}
	request.Kind = ports.TargetLocal
	_, status, err = assessmentSCALane(item, "untrusted-local", now, now.Add(time.Second), request, result, "")
	if err != nil || status != scanrun.StatusPartial {
		t.Fatalf("unverified locator trusted: status=%s err=%v", status, err)
	}
}

func TestAssessmentCoverageVersionsExcludeRiskOnlyEnrichment(t *testing.T) {
	versions := assessmentScanVersions(ports.ScanManifest{ToolVersions: map[string]string{
		"grype": "1", "epss-date": "2026-09-08", "kev-catalog": "2026.09.08",
	}, GrypeDBVersion: "db-v1"})
	if len(versions) != 4 { // Grype, detection DB, correlation, manifest schema.
		t.Fatalf("unexpected coverage versions: %+v", versions)
	}
	for _, version := range versions {
		if version.Name == "epss-date" || version.Name == "kev-catalog" || version.Name == "vulnerability-feed" {
			t.Fatalf("risk-only/unused feed changes coverage: %+v", version)
		}
	}
}

func TestAssessmentFreshOutcomePlanMissingEngineIsRejected(t *testing.T) {
	now := time.Date(2026, 9, 8, 0, 0, 0, 0, time.UTC)
	item, err := engdom.New("initial", "tenant", "Native upload", "", now)
	if err != nil {
		t.Fatal(err)
	}
	request := ports.AcquireRequest{Kind: ports.TargetUpload, Value: sourcepackage.TargetPrefix + strings.Repeat("a", 64)}
	result := &ScanResult{Target: request.Value, ExecutionMode: ScanModeFull, ReproDigest: strings.Repeat("b", 64), Completeness: ports.Completeness{Confident: true}}
	if _, _, err := assessmentSCALane(item, "run", now, now.Add(time.Second), request, result, ""); err == nil {
		t.Fatal("fresh result without its planned engine outcomes was accepted")
	}
}

func TestAssessmentSelectedZeroFindingEngineProducesSealableLane(t *testing.T) {
	now := time.Date(2026, 9, 8, 0, 0, 0, 0, time.UTC)
	item, err := engdom.New("initial", "tenant", "Native upload", "", now)
	if err != nil {
		t.Fatal(err)
	}
	request := ports.AcquireRequest{Kind: ports.TargetUpload, Value: sourcepackage.TargetPrefix + strings.Repeat("a", 64)}
	svc := &Service{}
	svc.SetSourceEngineSelection(true, false, false)
	outcomes := svc.engineOutcomePlan(ScanOptions{Mode: ScanModeFull}, false, true)
	planned := scanrun.CloneEngineOutcomes(outcomes)
	for i := range outcomes {
		if outcomes[i].Required {
			outcomes[i].Execution, outcomes[i].Coverage, outcomes[i].Reason = scanrun.EngineCompleted, scanrun.CoverageComplete, scanrun.ReasonNone
		}
		if outcomes[i].Engine == "sast" {
			outcomes[i] = scanrun.EngineOutcome{Engine: "sast", Required: true, Execution: scanrun.EngineCompleted, Coverage: scanrun.CoverageComplete, Counts: map[scanrun.EngineMeasure]int64{scanrun.MeasureFindings: 0}}
		}
	}
	result := &ScanResult{Target: request.Value, ExecutionMode: ScanModeFull, EngineOutcomes: outcomes, plannedEngines: planned, ReproDigest: strings.Repeat("b", 64), Completeness: ports.Completeness{Confident: true}}
	base, status, err := assessmentSCALane(item, "run", now, now.Add(time.Second), request, result, "")
	if err != nil || status != scanrun.StatusSucceeded {
		t.Fatalf("base lane status=%s err=%v", status, err)
	}
	items := assessmentProducerOutcomes(base.EngineOutcomes)["sast"]
	if len(items) != 1 || items[0].Counts[scanrun.MeasureFindings] != 0 {
		t.Fatalf("zero-finding SAST outcome was not retained: %+v", items)
	}
	base.LaneKey, base.Producer = "sast", "sast"
	base.AuthoritativeFindingKinds = []string{"sast"}
	base.EngineOutcomes = items
	finished := now.Add(time.Second)
	base.SealedAt = &finished
	hash, err := scanrun.ComputeManifestHash(base)
	if err != nil || hash == "" {
		t.Fatalf("zero-finding SAST lane is not sealable: hash=%q err=%v", hash, err)
	}
}

func TestAssessmentFreshOutcomePlanRejectsForgedOptionalEngine(t *testing.T) {
	svc := &Service{}
	planned := svc.engineOutcomePlan(ScanOptions{Mode: ScanModeFull}, false, true)
	actual := scanrun.CloneEngineOutcomes(planned)
	for i := range actual {
		if actual[i].Required {
			actual[i].Execution, actual[i].Coverage, actual[i].Reason = scanrun.EngineCompleted, scanrun.CoverageComplete, scanrun.ReasonNone
		}
		if actual[i].Engine == "inventory" {
			actual[i].Required = false
		}
	}
	result := &ScanResult{ExecutionMode: ScanModeFull, EngineOutcomes: actual, plannedEngines: planned}
	if _, err := assessmentFreshEngineOutcomes(result); err == nil {
		t.Fatal("forged optional required engine was accepted")
	}
}

func TestAssessmentFreshOutcomePlanRejectsOmission(t *testing.T) {
	svc := &Service{}
	planned := svc.engineOutcomePlan(ScanOptions{Mode: ScanModeFull}, false, true)
	actual := scanrun.CloneEngineOutcomes(planned[:len(planned)-1])
	result := &ScanResult{ExecutionMode: ScanModeFull, EngineOutcomes: actual, plannedEngines: planned}
	if _, err := assessmentFreshEngineOutcomes(result); err == nil {
		t.Fatal("fresh result missing a server-planned engine was accepted")
	}
}

func TestImportedLicenseUploadedSourceReads(t *testing.T) {
	temporary := errors.New("source lookup unavailable")
	for _, tc := range []struct {
		name             string
		cycle            error
		snapshot         error
		replay           bool
		deadlineAttempts int
		want             ports.ScanStatus
	}{
		{name: "cycle before seal", cycle: temporary, want: ports.ScanRunning},
		{name: "default before seal", snapshot: temporary, want: ports.ScanRunning},
		{name: "late first claim", cycle: temporary, deadlineAttempts: 1, want: ports.ScanRunning},
		{name: "cycle on replay", cycle: temporary, replay: true, want: ports.ScanRunning},
		{name: "default on replay", snapshot: temporary, replay: true, want: ports.ScanRunning},
		{name: "missing cycle", cycle: shared.ErrNotFound, want: ports.ScanSucceeded},
		{name: "missing default", snapshot: shared.ErrNotFound, want: ports.ScanSucceeded},
		{name: "denied cycle", cycle: shared.ErrForbidden, want: ports.ScanFailed},
		{name: "invalid default", snapshot: shared.ErrValidation, replay: true, want: ports.ScanFailed},
		{name: "cycle deadline with retry left", cycle: temporary, replay: true, deadlineAttempts: 2, want: ports.ScanRunning},
		{name: "default deadline with retry left", snapshot: temporary, replay: true, deadlineAttempts: 2, want: ports.ScanRunning},
		{name: "cycle deadline at attempt limit", cycle: temporary, replay: true, deadlineAttempts: 1, want: ports.ScanRunning},
		{name: "default deadline at attempt limit", snapshot: temporary, replay: true, deadlineAttempts: 1, want: ports.ScanRunning},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newImportedLicenseFixture(t)
			target := sourcepackage.TargetPrefix + strings.Repeat("a", 64)
			data := strings.Replace(string(importedLicenseCatalog), "catalog", target, 1)
			if _, err := f.svc.ImportSBOMFile(f.ctx, "operator", f.eng.TenantID, f.eng.ID, "sample.cdx.json", []byte(data)); err != nil {
				t.Fatal(err)
			}
			baseline := f.scanEvidenceLinks()
			f.maxAttempts = 1
			job := f.start(t)
			cycle := uploadedCycleReader{assessmentID: f.eng.ID}
			missing := uploadedSnapshotReader{err: shared.ErrNotFound}
			if tc.replay {
				f.svc.SetAssessmentCycleMembership(cycle, missing)
				f.deliver(t, job.ID, delivery{interrupt: true})
				f.sealedRun(t, job.ID)
			}
			if tc.deadlineAttempts > 0 {
				f.maxAttempts = tc.deadlineAttempts
				f.svc.clock = fakeClock{t: f.svc.licenseRecoveryDeadline(job.StartedAt)}
			}
			f.svc.SetAssessmentCycleMembership(uploadedCycleReader{assessmentID: f.eng.ID, err: tc.cycle}, uploadedSnapshotReader{err: tc.snapshot})
			got := f.deliver(t, job.ID, delivery{})
			stats, err := f.queue.Stats(f.ctx, ScanJobKind)
			if err != nil || got.Status != tc.want || f.scanEvidenceLinks() != baseline+1 {
				t.Fatalf("source read: job=%s (%q), want %s, queue=%+v, evidence=%d, err=%v", got.Status, got.Error, tc.want, stats, f.scanEvidenceLinks(), err)
			}
			if tc.replay && tc.deadlineAttempts == 1 {
				if stats.Failed != 1 || stats.Queued != 0 || stats.Done != 0 {
					t.Fatalf("expired source read did not spend the last attempt: %+v", stats)
				}
				return
			}
			if tc.want != ports.ScanRunning {
				if stats.Done != 1 || stats.Queued != 0 {
					t.Fatalf("terminal delivery: queue=%+v", stats)
				}
				return
			}
			if stats.Queued != 1 || stats.Failed != 0 || stats.Done != 0 {
				t.Fatalf("temporary failure spent the last attempt: queue=%+v", stats)
			}
			f.svc.SetAssessmentCycleMembership(cycle, missing)
			if done := f.deliver(t, job.ID, delivery{}); done.Status != ports.ScanSucceeded || f.scanEvidenceLinks() != baseline+1 {
				t.Fatalf("source recovery: job=%s (%q), evidence=%d", done.Status, done.Error, f.scanEvidenceLinks())
			}
			f.sealedRun(t, job.ID)
		})
	}
}
