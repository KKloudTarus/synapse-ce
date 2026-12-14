package sca

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/finding"
	"github.com/KKloudTarus/synapse-ce/internal/domain/importedsbom"
	"github.com/KKloudTarus/synapse-ce/internal/domain/notification"
	"github.com/KKloudTarus/synapse-ce/internal/domain/sbom"
	"github.com/KKloudTarus/synapse-ce/internal/domain/scanrun"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/persistence/memory"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

func TestNotificationScanSummaryUsesCapturedAttemptRatherThanCache(t *testing.T) {
	actual := []finding.Finding{{ID: "actual", DedupKey: "actual", Kind: finding.KindSCA, Severity: shared.SeverityHigh}}
	cached := []finding.Finding{{ID: "cached", DedupKey: "cached", Kind: finding.KindSCA, Severity: shared.SeverityCritical}}
	result := &ScanResult{Findings: cached}
	result.notificationSummary = notification.NewScanSummary("https://git.example.test/repo", "git", true, actual)
	got := result.NotificationScanSummary("https://git.example.test/repo", "git")
	if got.Total != 1 || len(got.Keys) != 1 || got.Keys[0] != "actual" {
		t.Fatalf("summary = %+v, want the pre-cache attempt", got)
	}
}

func TestNotificationScanSummaryCapturesPipelineAttemptBeforeCachedResults(t *testing.T) {
	ctx := context.Background()
	results := memory.NewScanResultStore()
	seedNotificationSummaryCachedResult(t, ctx, results)

	svc := NewService(
		&fakeEngRepo{eng: engagementWithScope(t, "repo")}, nil, nil, results, nil, nil, nil, nil,
		ports.Provenance{}, fakeClock{t: time.Unix(0, 0).UTC()}, &fakeAudit{}, shared.SeverityHigh, 0,
		&fakeAcquirer{dir: t.TempDir()}, &fakeDetector{}, staticSBOM{doc: &sbom.SBOM{Components: []sbom.Component{{Name: "pkg", Version: "1.0.0", PURL: "pkg:npm/pkg@1.0.0"}}}},
		[]ports.DetectionSource{staticVuln{{Source: "live", AdvisoryID: "CVE-live", Component: "pkg", Version: "1.0.0", Severity: shared.SeverityHigh}}}, nil, fakeLic{}, nil,
	)
	result, err := svc.ScanWithOptions(ctx, "operator", "e1", ports.AcquireRequest{Kind: ports.TargetLocal, Value: "repo"}, ScanOptions{Mode: ScanModeVulnerabilities})
	if err != nil {
		t.Fatalf("ScanWithOptions: %v", err)
	}
	if !result.IncludesPreviousResults {
		t.Fatal("pipeline did not compose the seeded cached result")
	}
	assertObservedVulnerabilitySummary(t, result.NotificationScanSummary("repo", ports.TargetLocal))
}

func TestQueuedNotificationScanSummaryCapturesAttemptBeforeCachedResults(t *testing.T) {
	ctx := shared.WithTenant(context.Background(), shared.DefaultTenant)
	results := memory.NewScanResultStore()
	seedNotificationSummaryCachedResult(t, ctx, results)
	jobs := newFakeJobStore()
	svc := notificationSummaryService(t, results, jobs)
	started := time.Unix(0, 0).UTC()
	job := ports.ScanJob{ID: "notification-summary-queued", EngagementID: "e1", Target: "repo", Kind: ports.TargetLocal, Status: ports.ScanRunning, StartedAt: started}
	if err := jobs.CreateRunning(ctx, job); err != nil {
		t.Fatal(err)
	}
	if err := svc.runScanJob(ctx, "operator", "e1", started, ports.AcquireRequest{Kind: ports.TargetLocal, Value: "repo"}, ScanOptions{Mode: ScanModeVulnerabilities}, job); err != nil {
		t.Fatalf("runScanJob: %v", err)
	}
	stored, err := jobs.GetJob(ctx, job.ID)
	if err != nil {
		t.Fatal(err)
	}
	assertObservedVulnerabilitySummary(t, stored.NotificationSnapshot)
}

func TestImportedNotificationScanSummaryCapturesAttemptBeforeCachedResults(t *testing.T) {
	ctx := context.Background()
	results := memory.NewScanResultStore()
	seedNotificationSummaryCachedResult(t, ctx, results)
	svc := notificationSummaryService(t, results, nil)
	doc := &sbom.SBOM{TargetRef: "repo", Components: []sbom.Component{{Name: "pkg", Version: "1.0.0", PURL: "pkg:npm/pkg@1.0.0"}}}
	result, err := svc.runImportedSBOMPipeline(ctx, "operator", "e1", time.Unix(0, 0).UTC(), importedsbom.Record{TargetRef: "repo"}, doc, ScanOptions{Mode: ScanModeVulnerabilities}, func(string, int, []ports.ScanDebugEvent) {}, &ports.ScanJob{Target: "admitted", Kind: "imported-sbom"})
	if err != nil {
		t.Fatalf("runImportedSBOMPipeline: %v", err)
	}
	if !result.IncludesPreviousResults {
		t.Fatal("imported pipeline did not compose the seeded cached result")
	}
	summary := result.NotificationScanSummary("admitted", "imported-sbom")
	if summary.TargetKey != "admitted" || summary.Kind != "imported-sbom" || result.Target != doc.TargetRef {
		t.Fatalf("admitted summary = %q %q, result target = %q", summary.TargetKey, summary.Kind, result.Target)
	}
	assertObservedVulnerabilitySummary(t, summary)
}

func seedNotificationSummaryCachedResult(t *testing.T, ctx context.Context, results *memory.ScanResultStore) {
	t.Helper()
	cached := finding.Finding{ID: "cached-license", DedupKey: "license:cached", Kind: finding.KindSCA, Severity: shared.SeverityLow}
	data, err := json.Marshal(ScanResult{
		Findings: []finding.Finding{cached},
		Licenses: []ports.LicenseFinding{{License: "MIT", Category: sbom.LicensePermissive, Verdict: ports.LicenseAllow, Components: []string{"cached-pkg"}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := results.SaveResult(ctx, "e1", data); err != nil {
		t.Fatal(err)
	}
}

func notificationSummaryService(t *testing.T, results *memory.ScanResultStore, jobs ports.ScanJobStore) *Service {
	t.Helper()
	return NewService(
		&fakeEngRepo{eng: engagementWithScope(t, "repo")}, nil, nil, results, jobs, nil, nil, fakeIDs{},
		ports.Provenance{}, fakeClock{t: time.Unix(0, 0).UTC()}, &fakeAudit{}, shared.SeverityHigh, 0,
		&fakeAcquirer{dir: t.TempDir()}, &fakeDetector{}, staticSBOM{doc: &sbom.SBOM{Components: []sbom.Component{{Name: "pkg", Version: "1.0.0", PURL: "pkg:npm/pkg@1.0.0"}}}},
		[]ports.DetectionSource{staticVuln{{Source: "live", AdvisoryID: "CVE-live", Component: "pkg", Version: "1.0.0", Severity: shared.SeverityHigh}}}, nil, fakeLic{}, nil,
	)
}

func assertObservedVulnerabilitySummary(t *testing.T, summary notification.ScanSummary) {
	t.Helper()
	if summary.Total != 1 || len(summary.Keys) != 1 || summary.Keys[0] != "vuln:CVE-live:pkg:1.0.0" {
		t.Fatalf("notification snapshot = %+v, want only the observed vulnerability attempt", summary)
	}
}

func TestLicenseJobNotificationUsesAdmittedIdentity(t *testing.T) {
	for _, tc := range []struct {
		name, target, kind string
		fail               bool
	}{
		{"imported partial", "catalog", "imported-sbom", false},
		{"imported failed", "catalog", "imported-sbom", true},
		{"archive", "repo", ports.TargetArchive, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := shared.WithTenant(context.Background(), "tenant-1")
			eng := engagementWithScope(t, "repo")
			eng.TenantID = "tenant-1"
			clock := fakeClock{t: time.Unix(200, 0).UTC()}
			jobs := memory.NewScanJobStore()
			queue := memory.NewJobQueue(fakeIDs{}, clock.Now)
			svc := newAsyncSvc(&fakeEngRepo{eng: eng}, clock, &fakeAcquirer{dir: t.TempDir()}, &fakeAudit{}, &fakeDetector{}, jobs, &sequenceIDs{})
			svc.SetQueue(queue)
			runs := memory.NewScanRunStore()
			svc.runs = runs
			req := ports.AcquireRequest{Kind: ports.TargetArchive, Value: "repo"}
			var digest string
			if tc.kind == "imported-sbom" {
				svc.SetImportedSBOMStore(memory.NewImportedSBOMStore())
				data := []byte(`{"bomFormat":"CycloneDX","specVersion":"1.4","metadata":{"component":{"name":"catalog"}},"components":[{"name":"pkg","licenses":[{"license":{"id":"MIT"}}]}]}`)
				if _, err := svc.ImportSBOMFile(ctx, "operator", eng.TenantID, eng.ID, "catalog.cdx.json", data); err != nil {
					t.Fatal(err)
				}
				digest = hashHex(data)
				req = ports.AcquireRequest{}
			}
			if tc.fail {
				svc.licScan = failingLicenseScanner{err: errors.New("license service unavailable")}
			}
			job, err := svc.StartScanWithOptions(ctx, "operator", eng.ID, req, ScanOptions{Mode: ScanModeLicenses})
			if err != nil {
				t.Fatal(err)
			}
			if job.Status != ports.ScanRunning || job.Target != tc.target || job.Kind != tc.kind {
				t.Fatalf("admitted %s %q %q", job.Status, job.Target, job.Kind)
			}
			queued, err := queue.Claim(ctx, time.Minute, ScanJobKind)
			if err != nil || queued == nil {
				t.Fatalf("claim = %v, err = %v", queued != nil, err)
			}
			if err := svc.RunScanJob(ctx, queued.Payload); err != nil {
				t.Fatal(err)
			}
			got, err := jobs.GetJob(ctx, job.ID)
			if err != nil {
				t.Fatal(err)
			}
			if got.FinishedAt == nil || got.Target != job.Target || got.Kind != job.Kind {
				t.Fatalf("terminal job = %s %q %q finished=%v", got.Status, got.Target, got.Kind, got.FinishedAt)
			}
			snapshot := got.NotificationSnapshot
			if tc.fail {
				if got.Status != ports.ScanFailed || got.Error == "" || snapshot.TargetKey != "" {
					t.Fatalf("failed job = %s %q snapshot=%+v", got.Status, got.Error, snapshot)
				}
				return
			}
			if got.Status != ports.ScanSucceeded || snapshot.TargetKey != tc.target || snapshot.Kind != tc.kind || snapshot.CoverageComplete != got.EngineCoverage.Complete() {
				t.Fatalf("status=%s coverage=%+v snapshot=%+v", got.Status, got.EngineCoverage, snapshot)
			}
			if tc.kind == "imported-sbom" {
				if got.EngineCoverage.Status != scanrun.CoveragePartial {
					t.Fatalf("unversioned imported component coverage = %+v, want partial", got.EngineCoverage)
				}
				run, err := runs.Get(ctx, job.ID)
				if err != nil || run.ID != job.ID || run.Manifest.SBOMSHA256 != digest {
					t.Fatalf("imported run ID=%q digest=%q err=%v", run.ID, run.Manifest.SBOMSHA256, err)
				}
			} else if !got.EngineCoverage.Complete() {
				t.Fatalf("archive coverage = %+v, want complete", got.EngineCoverage)
			}
		})
	}
}

func TestImportedJobIdentityFallsBackToFilename(t *testing.T) {
	target, kind := importedJobIdentity(importedsbom.Record{TargetRef: "  ", Filename: "catalog.cdx.json"})
	if target != "catalog.cdx.json" || kind != "imported-sbom" {
		t.Fatalf("target=%q kind=%q", target, kind)
	}
}

func TestSynchronousImportedLicenseJobUsesArtifactIdentity(t *testing.T) {
	ctx := shared.WithTenant(context.Background(), "tenant-1")
	eng := engagementWithScope(t, "repo")
	eng.TenantID = "tenant-1"
	jobs := memory.NewScanJobStore()
	svc := newAsyncSvc(&fakeEngRepo{eng: eng}, fakeClock{t: time.Unix(200, 0).UTC()}, &fakeAcquirer{}, &fakeAudit{}, &fakeDetector{}, jobs, fakeIDs{})
	svc.SetImportedSBOMStore(memory.NewImportedSBOMStore())
	data := []byte(`{"bomFormat":"CycloneDX","specVersion":"1.4","metadata":{"component":{"name":"catalog"}},"components":[{"name":"pkg","version":"1"}]}`)
	if _, err := svc.ImportSBOMFile(ctx, "operator", eng.TenantID, eng.ID, "catalog.cdx.json", data); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.ScanWithOptions(ctx, "operator", eng.ID, ports.AcquireRequest{}, ScanOptions{Mode: ScanModeLicenses}); err != nil {
		t.Fatal(err)
	}
	got, err := jobs.LatestForEngagement(ctx, eng.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Status != ports.ScanSucceeded || got.Target != "catalog" || got.Kind != "imported-sbom" || got.NotificationSnapshot.TargetKey != got.Target || got.NotificationSnapshot.Kind != got.Kind {
		t.Fatalf("job=%s %q %q snapshot=%+v", got.Status, got.Target, got.Kind, got.NotificationSnapshot)
	}
}

func TestQueuedLicenseJobKeepsAdmittedSource(t *testing.T) {
	for _, tc := range []struct {
		name     string
		imported bool
	}{
		{"late import", false},
		{"replaced import", true},
		{"removed import", true},
		{"legacy import", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := shared.WithTenant(t.Context(), "tenant-1")
			eng := engagementWithScope(t, "repo")
			eng.TenantID = "tenant-1"
			clock := fakeClock{t: time.Unix(200, 0).UTC()}
			jobs, queue := memory.NewScanJobStore(), memory.NewJobQueue(fakeIDs{}, clock.Now)
			acq := &fakeAcquirer{dir: t.TempDir()}
			svc := newAsyncSvc(&fakeEngRepo{eng: eng}, clock, acq, &fakeAudit{}, &fakeDetector{}, jobs, &sequenceIDs{})
			svc.SetQueue(queue)
			svc.SetImportedSBOMStore(memory.NewImportedSBOMStore())
			runs := memory.NewScanRunStore()
			svc.runs = runs
			upload := func(component string) {
				t.Helper()
				data := []byte(`{"bomFormat":"CycloneDX","specVersion":"1.4","metadata":{"component":{"name":"catalog"}},"components":[{"name":"` + component + `","version":"1"}]}`)
				if _, err := svc.ImportSBOMFile(ctx, "operator", eng.TenantID, eng.ID, "catalog.cdx.json", data); err != nil {
					t.Fatal(err)
				}
			}
			req := ports.AcquireRequest{Kind: ports.TargetArchive, Value: "repo"}
			if tc.imported {
				upload("original")
				req = ports.AcquireRequest{}
			}
			job, err := svc.StartScanWithOptions(ctx, "operator", eng.ID, req, ScanOptions{Mode: ScanModeLicenses})
			if err != nil {
				t.Fatal(err)
			}
			queued, err := queue.Claim(ctx, time.Minute, ScanJobKind)
			if err != nil || queued == nil {
				t.Fatalf("claim: %v", err)
			}
			switch tc.name {
			case "removed import":
				svc.SetImportedSBOMStore(memory.NewImportedSBOMStore())
			case "legacy import":
				var legacy scaJobPayload
				if err := json.Unmarshal(queued.Payload, &legacy); err != nil {
					t.Fatal(err)
				}
				legacy.Options = ScanOptions{Mode: ScanModeLicenses}
				queued.Payload, err = json.Marshal(legacy)
				if err != nil {
					t.Fatal(err)
				}
			default:
				upload("replacement")
			}
			if err := svc.RunScanJob(ctx, queued.Payload); err != nil {
				t.Fatal(err)
			}
			got, err := jobs.GetJob(ctx, job.ID)
			if err != nil || got.FinishedAt == nil || got.Kind != job.Kind || got.Target != job.Target {
				t.Fatalf("terminal state %s %q %q: %v", got.Status, got.Kind, got.Target, err)
			}
			if !tc.imported {
				if !acq.called || got.Status != ports.ScanSucceeded || got.NotificationSnapshot.TargetKey != job.Target || got.NotificationSnapshot.Kind != job.Kind {
					t.Fatalf("archive acquired=%v status=%s snapshot=%+v", acq.called, got.Status, got.NotificationSnapshot)
				}
				return
			}
			if acq.called || got.Status != ports.ScanFailed || got.Error == "" || got.NotificationSnapshot.TargetKey != "" {
				t.Fatalf("source changed: acquired=%v status=%s snapshot=%+v", acq.called, got.Status, got.NotificationSnapshot)
			}
			if _, err := runs.Get(ctx, job.ID); !errors.Is(err, shared.ErrNotFound) {
				t.Fatalf("unexpected run after source change: %v", err)
			}
		})
	}
}
