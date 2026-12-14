package sca

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/assessmentcycle"
	"github.com/KKloudTarus/synapse-ce/internal/domain/assessmentsnapshot"
	"github.com/KKloudTarus/synapse-ce/internal/domain/engagement"
	"github.com/KKloudTarus/synapse-ce/internal/domain/scanrun"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/persistence/memory"
	cycleuc "github.com/KKloudTarus/synapse-ce/internal/usecase/assessmentcycle"
	snapshotuc "github.com/KKloudTarus/synapse-ce/internal/usecase/assessmentsnapshot"
	evidenceuc "github.com/KKloudTarus/synapse-ce/internal/usecase/evidence"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/worker"
)

func TestImportedLicenseWorkerReleasesSnapshotWithPartialCoverage(t *testing.T) {
	ctx := shared.WithTenant(t.Context(), "tenant")
	clock, ids, audit := fakeClock{t: time.Unix(200, 0).UTC()}, &sequenceIDs{}, &fakeAudit{}
	engagements, cycles := memory.NewEngagementRepository(), memory.NewAssessmentCycleRepository()
	tx := memory.NewTenantTransactionRunner()
	eng, err := engagement.New("assessment", "tenant", "License inventory", "", clock.Now())
	if err != nil {
		t.Fatal(err)
	}
	if err := engagements.Create(ctx, eng); err != nil {
		t.Fatal(err)
	}
	cycleService, err := cycleuc.NewService(cycles, engagements, nil, nil, tx, ids, clock, audit)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := cycleService.CreateInitialCycle(ctx, cycleuc.CreateInitialCycleInput{
		TenantID: eng.TenantID, RootAssessmentID: eng.ID, Name: eng.Name, BoundaryKind: assessmentcycle.BoundaryStandalone, Actor: "operator",
	}); err != nil {
		t.Fatal(err)
	}
	runs, jobs, queue := memory.NewScanRunStore(), memory.NewScanJobStore(), memory.NewJobQueue(ids, clock.Now)
	sealer, err := evidenceuc.NewService(&fakeEvidence{}, nil, audit, clock, ids)
	if err != nil {
		t.Fatal(err)
	}
	svc := NewService(engagements, nil, nil, nil, jobs, runs, sealer, ids, ports.Provenance{}, clock, audit, shared.SeverityHigh, 0, nil, nil, nil, nil, nil, fakeLic{}, nil)
	svc.SetImportedSBOMStore(memory.NewImportedSBOMStore())
	svc.SetScanRunProvenance(runs, tx)
	svc.SetQueue(queue)
	svc.SetAtomicCompletion(tx, queue)
	snapshots := memory.NewAssessmentSnapshotRepository()
	finalizer, err := snapshotuc.NewService(snapshots, cycles, engagements, runs, tx, ids, clock, audit)
	if err != nil {
		t.Fatal(err)
	}
	finalizer.SetScanJobStore(jobs)

	data := []byte(`{"bomFormat":"CycloneDX","specVersion":"1.4","metadata":{"component":{"name":"catalog"}},"components":[{"name":"sample","licenses":[{"license":{"id":"MIT"}}]}]}`)
	if _, err := svc.ImportSBOMFile(ctx, "operator", eng.TenantID, eng.ID, "catalog.cdx.json", data); err != nil {
		t.Fatal(err)
	}
	job, err := svc.StartScanWithOptions(ctx, "operator", eng.ID, ports.AcquireRequest{}, ScanOptions{Mode: ScanModeLicenses})
	if err != nil {
		t.Fatal(err)
	}
	input := snapshotuc.FinalizeInput{TenantID: eng.TenantID, AssessmentID: eng.ID, RequestKey: "license", Actor: "operator",
		SelectedRuns: []snapshotuc.RunSelection{{RunID: job.ID, LaneKeys: []string{"license"}}}}
	if _, _, err := finalizer.Finalize(ctx, input); !errors.Is(err, shared.ErrConflict) {
		t.Fatalf("running job finalization = %v, want conflict", err)
	}

	// Stop accepting claims as soon as this one delivery returns, including on failure.
	stopCtx, stop := context.WithTimeout(ctx, 5*time.Second)
	defer stop()
	handler := worker.HandlerFunc(func(ctx context.Context, queued ports.QueuedJob) error {
		defer stop()
		return svc.RunScanJob(ctx, queued.Payload)
	})
	w := worker.New(queue, map[string]worker.Handler{ScanJobKind: handler}, worker.Config{DrainTimeout: time.Second}, nil)
	if err := w.Run(stopCtx); !errors.Is(err, context.Canceled) {
		t.Fatalf("worker exit = %v", err)
	}
	done, err := jobs.GetJob(ctx, job.ID)
	if err != nil {
		t.Fatal(err)
	}
	if done.Status != ports.ScanSucceeded || done.FinishedAt == nil || done.EngineCoverage.Status != scanrun.CoveragePartial || done.NotificationSnapshot.CoverageComplete || done.NotificationSnapshot.TargetKey != "catalog" || done.NotificationSnapshot.Kind != "imported-sbom" {
		t.Fatalf("terminal job = %s finished=%v coverage=%+v snapshot=%+v", done.Status, done.FinishedAt, done.EngineCoverage, done.NotificationSnapshot)
	}
	invalid := input
	invalid.SelectedRuns = []snapshotuc.RunSelection{{RunID: job.ID, LaneKeys: []string{"absent"}}}
	if _, _, err := finalizer.Finalize(ctx, invalid); !errors.Is(err, shared.ErrValidation) {
		t.Fatalf("missing lane finalization = %v, want validation", err)
	}
	snapshot, created, err := finalizer.Finalize(ctx, input)
	if err != nil || !created {
		t.Fatalf("completed job finalization created=%v err=%v", created, err)
	}
	if len(snapshot.Dimensions) != 1 || snapshot.Dimensions[0].RunID != job.ID || snapshot.Dimensions[0].State != assessmentsnapshot.CoveragePartial || snapshot.Dimensions[0].ReasonCode != assessmentsnapshot.ReasonRunPartial {
		t.Fatalf("license dimensions = %+v", snapshot.Dimensions)
	}
	replayed, created, err := finalizer.Finalize(ctx, input)
	if err != nil || created || replayed.ID != snapshot.ID || replayed.ContentHash != snapshot.ContentHash {
		t.Fatalf("replayed finalization created=%v err=%v snapshot=%+v", created, err, replayed)
	}
}
