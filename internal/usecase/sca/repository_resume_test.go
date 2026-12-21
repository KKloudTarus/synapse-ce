package sca

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/engagement"
	"github.com/KKloudTarus/synapse-ce/internal/domain/finding"
	"github.com/KKloudTarus/synapse-ce/internal/domain/sbom"
	"github.com/KKloudTarus/synapse-ce/internal/domain/scanrun"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/domain/vulnerability"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/persistence/memory"
	evidenceuc "github.com/KKloudTarus/synapse-ce/internal/usecase/evidence"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

// repositoryScanFixture drives an async repository scan through the durable worker
// with the same interruption hooks as the imported license fixture.
type repositoryScanFixture struct {
	importedLicenseFixture
	acquirer *fakeAcquirer
	request  ports.AcquireRequest
	findings *memory.FindingRepository
}

var repositoryScanFinding = vulnerability.RawFinding{Source: "static", AdvisoryID: "CVE-2026-2117", Component: "fixture-package", Version: "1.0.0", Ecosystem: "npm", PackagePURL: "pkg:npm/fixture-package@1.0.0", Severity: shared.SeverityHigh}

func newRepositoryScanFixture(t *testing.T) repositoryScanFixture {
	t.Helper()
	ctx := shared.WithTenant(t.Context(), "tenant")
	clock, ids, audit := fakeClock{t: time.Unix(200, 0).UTC()}, &sequenceIDs{}, &fakeAudit{}
	request := ports.AcquireRequest{Kind: ports.TargetGit, Value: "https://example.com/fixture/repository.git"}
	engagements := memory.NewEngagementRepository()
	eng, err := engagement.New("assessment", "tenant", "Repository scan", "", clock.Now())
	if err != nil {
		t.Fatal(err)
	}
	eng.Scope.InScope = []engagement.Target{{Kind: engagement.TargetRepo, Value: request.Value}}
	if err := eng.Transition(engagement.StatusActive, clock.Now()); err != nil {
		t.Fatal(err)
	}
	if err := engagements.Create(ctx, eng); err != nil {
		t.Fatal(err)
	}
	// The queue runs on wall time so a released claim becomes visible again.
	runs, jobs, queue := &tamperingRuns{ScanRunStore: memory.NewScanRunStore()}, memory.NewScanJobStore(), memory.NewJobQueue(ids, time.Now)
	store := &fakeEvidence{}
	sealer, err := evidenceuc.NewService(store, nil, audit, clock, ids)
	if err != nil {
		t.Fatal(err)
	}
	acquirer := &fakeAcquirer{dir: t.TempDir(), commit: strings.Repeat("a", 40)}
	doc := &sbom.SBOM{Components: []sbom.Component{{Name: repositoryScanFinding.Component, Version: repositoryScanFinding.Version, PURL: repositoryScanFinding.PackagePURL}}}
	tx, results, findings := memory.NewTenantTransactionRunner(), memory.NewScanResultStore(), memory.NewFindingRepository()
	race := &racingResults{ScanResultStore: results}
	scans := &countingScans{ScanRepository: memory.NewScanRepository()}
	svc := NewService(engagements, findings, scans, race, jobs, runs, sealer, ids, ports.Provenance{}, clock, audit, shared.SeverityInfo, 0, acquirer, &fakeDetector{}, staticSBOM{doc: doc}, []ports.DetectionSource{staticVuln{repositoryScanFinding}}, nil, fakeLic{}, nil)
	svc.SetScanRunProvenance(runs, tx)
	svc.SetQueue(queue)
	svc.SetAtomicCompletion(tx, queue)
	observer := &interruptingObserver{}
	svc.SetScanRunObserver(observer)
	return repositoryScanFixture{
		importedLicenseFixture: importedLicenseFixture{ctx: ctx, svc: svc, eng: eng, engagements: engagements, runs: runs, jobs: jobs, queue: queue, results: results, race: race, evidence: store, tx: tx, observer: observer, scans: scans},
		acquirer:               acquirer, request: request, findings: findings,
	}
}

func (f repositoryScanFixture) start(t *testing.T) ports.ScanJob {
	t.Helper()
	job, err := f.svc.StartScan(f.ctx, "operator", f.eng.ID, f.request)
	if err != nil {
		t.Fatal(err)
	}
	return job
}

func TestRepositoryScanResumesAfterSealedRunInterruption(t *testing.T) {
	for _, tc := range []struct {
		name  string
		plan  []delivery
		calls int
	}{
		{name: "interrupted once", plan: []delivery{{interrupt: true}, {}}, calls: 2},
		{name: "interrupted again during recovery", plan: []delivery{{interrupt: true}, {interrupt: true}, {}}, calls: 3},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newRepositoryScanFixture(t)
			baseline := f.scanEvidenceLinks()
			job := f.start(t)
			interrupted := f.deliver(t, job.ID, tc.plan[0])
			if interrupted.Status != ports.ScanRunning {
				t.Fatalf("interrupted job = %s (%s), want running", interrupted.Status, interrupted.Error)
			}
			sealed, sealedEvidence := f.sealedRun(t, job.ID)
			links := f.scanEvidenceLinks()
			if links != baseline+1 {
				t.Fatalf("interrupted delivery sealed %d scan evidence links, want 1", links-baseline)
			}

			done := f.deliver(t, job.ID, tc.plan[1:]...)
			if done.Status != ports.ScanSucceeded || done.FinishedAt == nil || done.Error != "" {
				t.Fatalf("redelivered job = %s (%s), want succeeded", done.Status, done.Error)
			}
			resumed, resumedEvidence := f.sealedRun(t, job.ID)
			if resumed.ManifestHash != sealed.ManifestHash || resumed.TerminalStatus != sealed.TerminalStatus || resumedEvidence.ContentHash != sealedEvidence.ContentHash {
				t.Fatalf("resume changed the sealed run: manifest %s -> %s, evidence %s -> %s, status %s -> %s",
					sealed.ManifestHash, resumed.ManifestHash, sealedEvidence.ContentHash, resumedEvidence.ContentHash, sealed.TerminalStatus, resumed.TerminalStatus)
			}
			if got := f.scanEvidenceLinks(); got != links {
				t.Fatalf("scan evidence links = %d after resume, %d after the interruption; want no new link", got, links)
			}
			projected := f.observer.projected()
			if len(projected) != tc.calls {
				t.Fatalf("lifecycle projections = %v, want %d", projected, tc.calls)
			}
			for _, runID := range projected {
				if runID.String() != job.ID {
					t.Fatalf("lifecycle projection ran for %s, want %s", runID, job.ID)
				}
			}
			stored, err := f.findings.ListByEngagement(f.ctx, f.eng.ID)
			if err != nil || len(stored) != 1 {
				t.Fatalf("persisted findings = %d, err=%v; want the one vulnerability", len(stored), err)
			}
			// StartScan admitted one generation; every delivery replays its snapshot.
			admitted, snapshots := f.scans.counts()
			if admitted != 1 || len(snapshots) != 1 {
				t.Fatalf("admissions = %d, SBOM snapshots = %v; want one of each", admitted, snapshots)
			}
			for key, saves := range snapshots {
				if saves != tc.calls {
					t.Fatalf("snapshot %s saved %d times, want one replayed save per delivery (%d)", key, saves, tc.calls)
				}
			}
		})
	}
}

func TestRepositoryScanResumeRefusesPayloadWithoutAdmission(t *testing.T) {
	f := newRepositoryScanFixture(t)
	job := f.start(t)
	if got := f.deliver(t, job.ID, delivery{interrupt: true}); got.Status != ports.ScanRunning {
		t.Fatalf("interrupted job = %s, want running", got.Status)
	}
	links := f.scanEvidenceLinks()
	done := f.deliver(t, job.ID, delivery{legacy: true})
	if done.Status != ports.ScanFailed || !strings.Contains(done.Error, "no admitted inventory generation") || !strings.Contains(done.Error, "start a new scan") {
		t.Fatalf("job = %s (%q), want failed with the admission refusal", done.Status, done.Error)
	}
	admitted, snapshots := f.scans.counts()
	if admitted != 1 || len(snapshots) != 1 {
		t.Fatalf("admissions = %d, SBOM snapshots = %v; want no new admission and one snapshot", admitted, snapshots)
	}
	if got := f.scanEvidenceLinks(); got != links {
		t.Fatalf("refused resume sealed %d new scan evidence links", got-links)
	}
	if projected := f.observer.projected(); len(projected) != 1 {
		t.Fatalf("refused resume projected the run: %v", projected)
	}
}

// setPrimaryLane changes the sca lane and recomputes the lane and run hashes, so
// the change reaches the identity checks. It runs on the worker goroutine, so it
// reports with Errorf.
func setPrimaryLane(t *testing.T, run *scanrun.ScanRun, change func(*scanrun.Lane)) {
	t.Helper()
	for i := range run.Lanes {
		if run.Lanes[i].LaneKey == "sca" {
			change(&run.Lanes[i])
			rehash(t, run)
			return
		}
	}
	t.Errorf("run %s has no sca lane", run.ID)
}

func TestRepositoryScanResumeRefusesUnprovenSealedRun(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*testing.T, repositoryScanFixture)
		reason string
	}{
		{name: "foreign assessment", reason: "belongs to another assessment", change: func(_ *testing.T, f repositoryScanFixture) {
			f.runs.run = func(run *scanrun.ScanRun) { run.EngagementID = "another-assessment" }
		}},
		// Header status is outside the run manifest hash, so these keep every stored
		// hash valid and must still refuse.
		{name: "failed header", reason: "did not finish successfully", change: func(_ *testing.T, f repositoryScanFixture) {
			f.runs.run = func(run *scanrun.ScanRun) { run.TerminalStatus = scanrun.StatusFailed }
		}},
		{name: "cancelled header", reason: "did not finish successfully", change: func(_ *testing.T, f repositoryScanFixture) {
			f.runs.run = func(run *scanrun.ScanRun) { run.TerminalStatus = scanrun.StatusCancelled }
		}},
		{name: "header outcome flipped", reason: "terminal status differs", change: func(_ *testing.T, f repositoryScanFixture) {
			f.runs.run = func(run *scanrun.ScanRun) {
				if run.TerminalStatus == scanrun.StatusSucceeded {
					run.TerminalStatus = scanrun.StatusPartial
				} else {
					run.TerminalStatus = scanrun.StatusSucceeded
				}
			}
		}},
		// The primary lane is checked against the lane this delivery rebuilds. The
		// result reference sits outside the hashes; the status cases recompute
		// them and keep a partial header, the outcome a non-succeeded lane implies.
		{name: "primary lane result of another run", reason: "result reference differs", change: func(t *testing.T, f repositoryScanFixture) {
			f.runs.run = func(run *scanrun.ScanRun) {
				setPrimaryLane(t, run, func(lane *scanrun.Lane) { lane.ResultRef = "scan-result/other" })
			}
		}},
		{name: "failed primary lane under a partial header", reason: "lane terminal status differs", change: func(t *testing.T, f repositoryScanFixture) {
			f.runs.run = func(run *scanrun.ScanRun) {
				setPrimaryLane(t, run, func(lane *scanrun.Lane) { lane.TerminalStatus = scanrun.StatusFailed })
				run.TerminalStatus = scanrun.StatusPartial
			}
		}},
		{name: "cancelled primary lane under a partial header", reason: "lane terminal status differs", change: func(t *testing.T, f repositoryScanFixture) {
			f.runs.run = func(run *scanrun.ScanRun) {
				setPrimaryLane(t, run, func(lane *scanrun.Lane) { lane.TerminalStatus = scanrun.StatusCancelled })
				run.TerminalStatus = scanrun.StatusPartial
			}
		}},
		{name: "evidence of another run", reason: "stored evidence belongs to another run", change: func(_ *testing.T, f repositoryScanFixture) {
			f.runs.evidence = func(item *ports.ScanRunEvidence) { item.RunID = "another-run" }
		}},
		// Lane seal times and the header schema version are outside every stored hash
		// as well.
		{name: "unsealed lanes", reason: "a lane is not sealed", change: func(_ *testing.T, f repositoryScanFixture) {
			f.runs.run = func(run *scanrun.ScanRun) {
				for i := range run.Lanes {
					run.Lanes[i].SealedAt = nil
				}
			}
		}},
		{name: "header schema version behind its lanes", reason: "lane manifest schema version differs", change: func(_ *testing.T, f repositoryScanFixture) {
			f.runs.run = func(run *scanrun.ScanRun) { run.ManifestSchemaVersion = scanrun.CurrentManifestSchemaVersion - 1 }
		}},
		{name: "future header schema version", reason: "schema version is not supported", change: func(_ *testing.T, f repositoryScanFixture) {
			f.runs.run = func(run *scanrun.ScanRun) { run.ManifestSchemaVersion = scanrun.CurrentManifestSchemaVersion + 1 }
		}},
		{name: "run manifest hash", reason: "run manifest hash does not verify", change: func(_ *testing.T, f repositoryScanFixture) {
			f.runs.run = func(run *scanrun.ScanRun) { run.ManifestHash = strings.Repeat("0", 64) }
		}},
		{name: "evidence integrity", reason: "stored evidence hash does not verify", change: func(_ *testing.T, f repositoryScanFixture) {
			f.runs.evidence = func(item *ports.ScanRunEvidence) { item.Payload = append(item.Payload, ' ') }
		}},
		{name: "repository moved to another commit", reason: "a lane target differs from this delivery's target", change: func(_ *testing.T, f repositoryScanFixture) {
			f.acquirer.commit = strings.Repeat("b", 40)
		}},
		{name: "different result at the same commit", reason: "differs from this delivery's result", change: func(_ *testing.T, f repositoryScanFixture) {
			f.svc.sources = []ports.DetectionSource{staticVuln{}}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newRepositoryScanFixture(t)
			job := f.start(t)
			if got := f.deliver(t, job.ID, delivery{interrupt: true}); got.Status != ports.ScanRunning {
				t.Fatalf("interrupted job = %s, want running", got.Status)
			}
			links := f.scanEvidenceLinks()
			f.runs.mu.Lock()
			tc.change(t, f)
			f.runs.mu.Unlock()
			done := f.deliver(t, job.ID, delivery{})
			if done.Status != ports.ScanFailed || !strings.Contains(done.Error, tc.reason) || !strings.Contains(done.Error, "start a new scan") {
				t.Fatalf("job = %s (%q), want failed with %q", done.Status, done.Error, tc.reason)
			}
			if strings.Contains(done.Error, "already exists") {
				t.Fatalf("job failed on the raw run-ID conflict: %q", done.Error)
			}
			if projected := f.observer.projected(); len(projected) != 1 {
				t.Fatalf("refused resume projected the run: %v", projected)
			}
			if snap := done.NotificationSnapshot; snap.Kind != "" || snap.TargetKey != "" || len(snap.Keys) != 0 || snap.Total != 0 {
				t.Fatalf("refused resume kept a success notification snapshot: %+v", snap)
			}
			if got := f.scanEvidenceLinks(); got != links {
				t.Fatalf("refused resume sealed %d new scan evidence links", got-links)
			}
			if runs, err := f.runs.ListScanRuns(f.ctx, f.eng.TenantID, f.eng.ID); err != nil || len(runs) != 1 {
				t.Fatalf("native runs = %d, err=%v; want the one sealed run", len(runs), err)
			}
		})
	}
}

// interruptingAcquirer cancels a delivery during acquisition, before any evidence
// or run exists. It takes the cancel func the delivery handed to the observer.
type interruptingAcquirer struct {
	*fakeAcquirer
	observer *interruptingObserver
}

func (a *interruptingAcquirer) Acquire(ctx context.Context, request ports.AcquireRequest) (*ports.Workspace, error) {
	a.observer.mu.Lock()
	interrupt := a.observer.interrupt
	a.observer.interrupt = nil
	a.observer.mu.Unlock()
	if interrupt != nil {
		interrupt()
		<-ctx.Done()
		return nil, fmt.Errorf("acquire interrupted: %w", ctx.Err())
	}
	return a.fakeAcquirer.Acquire(ctx, request)
}

func TestRepositoryScanInterruptedBeforeRunCommitRerunsScan(t *testing.T) {
	f := newRepositoryScanFixture(t)
	f.svc.acquirer = &interruptingAcquirer{fakeAcquirer: f.acquirer, observer: f.observer}
	job := f.start(t)
	first := f.deliver(t, job.ID, delivery{interrupt: true})
	if first.Status != ports.ScanRunning {
		t.Fatalf("interrupted delivery = %s (%q), want running", first.Status, first.Error)
	}
	if runs, err := f.runs.ListScanRuns(f.ctx, f.eng.TenantID, f.eng.ID); err != nil || len(runs) != 0 {
		t.Fatalf("delivery interrupted during acquisition wrote runs: %d, err=%v", len(runs), err)
	}
	if links := f.scanEvidenceLinks(); links != 0 {
		t.Fatalf("delivery interrupted during acquisition sealed %d scan evidence links", links)
	}
	done := f.deliver(t, job.ID, delivery{})
	if done.Status != ports.ScanSucceeded || done.Error != "" {
		t.Fatalf("redelivered job = %s (%q), want succeeded", done.Status, done.Error)
	}
	f.sealedRun(t, job.ID)
	if links := f.scanEvidenceLinks(); links != 1 {
		t.Fatalf("scan evidence links = %d, want 1", links)
	}
	if projected := f.observer.projected(); len(projected) != 1 {
		t.Fatalf("lifecycle projections = %v, want 1", projected)
	}
}

func TestRepositoryScanResumeKeepsNewerCachedResult(t *testing.T) {
	f := newRepositoryScanFixture(t)
	job := f.start(t)
	f.deliver(t, job.ID, delivery{interrupt: true})
	newer := ports.ScanJob{ID: "newer-ci-import", EngagementID: f.eng.ID.String(), Kind: "ci-import", Target: "ci", Status: ports.ScanRunning, StartedAt: time.Unix(400, 0).UTC()}
	if err := f.jobs.CreateRunning(f.ctx, newer); err != nil {
		t.Fatal(err)
	}
	marker := []byte(`{"target":"newer-ci-import"}`)
	if err := f.results.SaveResult(f.ctx, f.eng.ID, marker); err != nil {
		t.Fatal(err)
	}
	if done := f.deliver(t, job.ID, delivery{}); done.Status != ports.ScanSucceeded {
		t.Fatalf("resumed job = %s (%q), want succeeded", done.Status, done.Error)
	}
	cached, err := f.results.LatestResult(f.ctx, f.eng.ID)
	if err != nil || string(cached) != string(marker) {
		t.Fatalf("resume replaced the newer cached result: %s, err=%v", cached, err)
	}
}

// The first delivery already re-applied the stored VEX decisions. A resumed delivery
// must not apply them again over an operator edit made since.
func TestRepositoryScanResumeKeepsOperatorEditAfterVEXReapply(t *testing.T) {
	f := newRepositoryScanFixture(t)
	f.svc.SetVEXReapplier(storedReviewDecision{f.findings})
	row := finding.Finding{ID: "review", EngagementID: f.eng.ID, DedupKey: "unrelated", Status: finding.StatusOpen}
	if err := f.findings.Upsert(f.ctx, []finding.Finding{row}); err != nil {
		t.Fatal(err)
	}
	job := f.start(t)
	if got := f.deliver(t, job.ID, delivery{interrupt: true}); got.Status != ports.ScanRunning {
		t.Fatalf("interrupted job = %s, want running", got.Status)
	}
	applied, err := f.findings.GetByEngagementAndDedupKey(f.ctx, f.eng.ID, row.DedupKey)
	if err != nil || applied.Status != finding.StatusTriage {
		t.Fatalf("first delivery = %s, err=%v; want the stored decision applied", applied.Status, err)
	}
	edited, err := f.findings.UpdateStatus(f.ctx, f.eng.ID, row.ID, finding.StatusConfirmed, applied.Version)
	if err != nil {
		t.Fatal(err)
	}
	if done := f.deliver(t, job.ID, delivery{}); done.Status != ports.ScanSucceeded {
		t.Fatalf("resumed job = %s (%q), want succeeded", done.Status, done.Error)
	}
	got, err := f.findings.GetByEngagementAndDedupKey(f.ctx, f.eng.ID, row.DedupKey)
	if err != nil || got.Status != edited.Status || got.Version != edited.Version {
		t.Fatalf("operator edit = %s v%d, after resume = %s v%d, err=%v", edited.Status, edited.Version, got.Status, got.Version, err)
	}
}

// A resumed delivery cannot prove that no newer scan writes the cache after its
// checks, so it writes nothing there, even while its job is still the newest.
func TestRepositoryScanResumeLeavesTheResultCache(t *testing.T) {
	f := newRepositoryScanFixture(t)
	job := f.start(t)
	f.deliver(t, job.ID, delivery{interrupt: true})
	marker := []byte(`{"target":"earlier-result"}`)
	if err := f.results.SaveResult(f.ctx, f.eng.ID, marker); err != nil {
		t.Fatal(err)
	}
	writes := f.race.writes
	if done := f.deliver(t, job.ID, delivery{}); done.Status != ports.ScanSucceeded {
		t.Fatalf("resumed job = %s (%q), want succeeded", done.Status, done.Error)
	}
	if latest, err := f.jobs.LatestForEngagement(f.ctx, f.eng.ID); err != nil || latest.ID != job.ID {
		t.Fatalf("latest job = %q, err=%v; want the resumed job", latest.ID, err)
	}
	if f.race.writes != writes {
		t.Fatalf("resumed delivery wrote the result cache %d times", f.race.writes-writes)
	}
	cached, err := f.results.LatestResult(f.ctx, f.eng.ID)
	if err != nil || string(cached) != string(marker) {
		t.Fatalf("resumed delivery replaced the cached result: %s, err=%v", cached, err)
	}
}

// The sweeper reads no run for a repository job, so a stalled run store cannot delay
// the sweep. The swept job keeps the default reason.
func TestSweptRepositoryScanStaysFailedOnRedelivery(t *testing.T) {
	f := newRepositoryScanFixture(t)
	job := f.start(t)
	f.deliver(t, job.ID, delivery{interrupt: true})
	sweeper := NewService(f.engagements, nil, nil, nil, f.jobs, f.runs, nil, &sequenceIDs{}, ports.Provenance{}, fakeClock{t: time.Unix(10000, 0).UTC()}, &fakeAudit{}, shared.SeverityHigh, 0, nil, nil, nil, nil, nil, fakeLic{}, nil)
	sweeper.SetScanRunProvenance(f.runs, f.tx)
	sweeper.SetRunLock(memory.NewRunLock())
	if n, err := sweeper.SweepStaleScans(context.Background(), 5*time.Minute); n != 1 || err != nil {
		t.Fatalf("sweep = %d, %v; want 1 reclaimed", n, err)
	}
	swept, err := f.jobs.GetJob(f.ctx, job.ID)
	if err != nil || swept.Status != ports.ScanFailed || swept.Error != strandedScanReasonDefault {
		t.Fatalf("swept job = %+v, err=%v; want the sweeper reason", swept, err)
	}

	// A newer scan becomes the engagement's latest job, then the swept job's
	// still-queued payload is delivered. The delivery must find the swept job by its
	// own id: it stays failed with its reason and projects nothing again.
	newer := ports.ScanJob{ID: "newer-ci-import", EngagementID: f.eng.ID.String(), Kind: "ci-import", Target: "ci", Status: ports.ScanRunning, StartedAt: time.Unix(400, 0).UTC()}
	if err := f.jobs.CreateRunning(f.ctx, newer); err != nil {
		t.Fatal(err)
	}
	links := f.scanEvidenceLinks()
	redelivered := f.deliver(t, job.ID, delivery{})
	if redelivered.Status != ports.ScanFailed || redelivered.Error != strandedScanReasonDefault {
		t.Fatalf("swept job after its redelivery = %s (%q), want failed with the sweeper reason", redelivered.Status, redelivered.Error)
	}
	if redelivered.FinishedAt == nil || swept.FinishedAt == nil || !redelivered.FinishedAt.Equal(*swept.FinishedAt) {
		t.Fatalf("redelivery rewrote the swept job's finish time: %v -> %v", swept.FinishedAt, redelivered.FinishedAt)
	}
	if projected := f.observer.projected(); len(projected) != 1 {
		t.Fatalf("lifecycle projections = %v, want the interrupted delivery's one", projected)
	}
	if got := f.scanEvidenceLinks(); got != links {
		t.Fatalf("scan evidence links = %d after the redelivery, %d before; want none added", got, links)
	}
	stats, err := f.queue.Stats(f.ctx, ScanJobKind)
	if err != nil {
		t.Fatal(err)
	}
	if stats.Done != 1 || stats.Queued != 0 || stats.Claimed != 0 || stats.Failed != 0 {
		t.Fatalf("queue after the redelivery = %+v, want the delivery acknowledged", stats)
	}
	if current, err := f.jobs.GetJob(f.ctx, newer.ID); err != nil || current.Status != ports.ScanRunning {
		t.Fatalf("newer job = %+v, err=%v; want it untouched and running", current, err)
	}
}

// A claimed delivery whose job read fails temporarily is released without spending
// an attempt, even at the attempt limit, and the next delivery resumes the sealed run.
// TestRepositoryScanJobReadFailureKeepsDeliveryRetryable covers both delivery types.
// An ordinary delivery first reads its job in the runScanJob guard; a deferred one
// reads it earlier, in admitQueuedScanJob. Either way one transient read error at
// the attempt limit must leave the delivery queued, and the next delivery resumes.
func TestRepositoryScanJobReadFailureKeepsDeliveryRetryable(t *testing.T) {
	for _, tc := range []struct {
		name     string
		deferred bool
	}{
		{name: "ordinary delivery"},
		{name: "deferred delivery", deferred: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newRepositoryScanFixture(t)
			job := f.start(t)
			if got := f.deliver(t, job.ID, delivery{interrupt: true, deferred: tc.deferred}); got.Status != ports.ScanRunning {
				t.Fatalf("interrupted job = %s, want running", got.Status)
			}
			f.maxAttempts = 1
			f.svc.jobs = &flakyJobs{ScanJobStore: f.jobs, fail: 1, err: errTransientJobRead}

			if got := f.deliver(t, job.ID, delivery{deferred: tc.deferred}); got.Status != ports.ScanRunning {
				t.Fatalf("job after the failed read = %s (%q), want running", got.Status, got.Error)
			}
			stats, err := f.queue.Stats(f.ctx, ScanJobKind)
			if err != nil {
				t.Fatal(err)
			}
			if stats.Failed != 0 || stats.Done != 0 || stats.Queued != 1 || stats.Claimed != 0 {
				t.Fatalf("queue after the failed read = %+v, want the delivery queued, not dead-lettered", stats)
			}
			if projected := f.observer.projected(); len(projected) != 1 {
				t.Fatalf("lifecycle projections = %v, want only the interrupted delivery's", projected)
			}

			if done := f.deliver(t, job.ID, delivery{deferred: tc.deferred}); done.Status != ports.ScanSucceeded || done.Error != "" {
				t.Fatalf("job after the store recovered = %s (%q), want succeeded", done.Status, done.Error)
			}
			stats, err = f.queue.Stats(f.ctx, ScanJobKind)
			if err != nil {
				t.Fatal(err)
			}
			if stats.Done != 1 || stats.Failed != 0 || stats.Queued != 0 || stats.Claimed != 0 {
				t.Fatalf("queue after resume = %+v, want one done delivery", stats)
			}
		})
	}
}

// A job read that cannot recover by retrying spends the attempt, and so does a
// temporary read once the recovery window has closed. At the attempt limit both
// dead-letter the delivery instead of releasing it forever.
func TestRepositoryScanJobReadFailureSpendsAttemptWhenItCannotRecover(t *testing.T) {
	for _, tc := range []struct {
		name     string
		err      error
		expired  bool
		deferred bool
	}{
		{name: "invalid record, ordinary delivery", err: fmt.Errorf("decode: %w", ports.ErrInvalidScanJobRecord)},
		{name: "invalid record, deferred delivery", err: fmt.Errorf("decode: %w", ports.ErrInvalidScanJobRecord), deferred: true},
		{name: "denied record, ordinary delivery", err: fmt.Errorf("read: %w", shared.ErrForbidden)},
		{name: "temporary read after the window, ordinary delivery", err: errTransientJobRead, expired: true},
		{name: "temporary read after the window, deferred delivery", err: errTransientJobRead, expired: true, deferred: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newRepositoryScanFixture(t)
			job := f.start(t)
			if got := f.deliver(t, job.ID, delivery{interrupt: true, deferred: tc.deferred}); got.Status != ports.ScanRunning {
				t.Fatalf("interrupted job = %s, want running", got.Status)
			}
			if tc.expired {
				f.svc.clock = fakeClock{t: f.svc.licenseRecoveryDeadline(job.StartedAt)}
			}
			f.maxAttempts = 1
			f.svc.jobs = &flakyJobs{ScanJobStore: f.jobs, fail: 1 << 20, err: tc.err}
			f.deliver(t, job.ID, delivery{deferred: tc.deferred})
			stats, err := f.queue.Stats(f.ctx, ScanJobKind)
			if err != nil {
				t.Fatal(err)
			}
			if stats.Failed != 1 || stats.Queued != 0 || stats.Claimed != 0 || stats.Done != 0 {
				t.Fatalf("queue after the failed read = %+v, want the delivery dead-lettered", stats)
			}
			if projected := f.observer.projected(); len(projected) != 1 {
				t.Fatalf("lifecycle projections = %v, want only the interrupted delivery's", projected)
			}
		})
	}
}

// TestRepositoryScanCompletionRollsBackATerminalWriteWithItsAcknowledgement runs the
// repository path on the corrected completion. The terminal Save reaches the job store
// and the transaction then fails before commit, at the attempt limit. The stored job
// and the fenced acknowledgement roll back together, so the job stays running and the
// delivery stays queued; once storage recovers, one delivery commits both.
func TestRepositoryScanCompletionRollsBackATerminalWriteWithItsAcknowledgement(t *testing.T) {
	for _, tc := range []struct {
		name      string
		deferred  bool
		readFails bool
	}{
		{name: "ordinary delivery"},
		{name: "ordinary delivery, read-back unavailable", readFails: true},
		{name: "deferred delivery", deferred: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newRepositoryScanFixture(t)
			job := f.start(t)
			if got := f.deliver(t, job.ID, delivery{interrupt: true, deferred: tc.deferred}); got.Status != ports.ScanRunning {
				t.Fatalf("interrupted job = %s, want running", got.Status)
			}
			f.maxAttempts = 1
			store := &failingTerminalSave{ScanJobStore: f.jobs, saves: 1, afterWrite: true, readFails: tc.readFails}
			f.svc.jobs = store

			kept := f.deliver(t, job.ID, delivery{deferred: tc.deferred})
			if !store.refusedAll() {
				t.Fatal("the redelivery never attempted the terminal write")
			}
			if kept.Status != ports.ScanRunning || kept.FinishedAt != nil {
				t.Fatalf("job after the rolled-back terminal write = %s (%q), want running with no terminal record", kept.Status, kept.Error)
			}
			stats, err := f.queue.Stats(f.ctx, ScanJobKind)
			if err != nil {
				t.Fatal(err)
			}
			if stats.Done != 0 || stats.Failed != 0 || stats.Queued != 1 || stats.Claimed != 0 {
				t.Fatalf("queue after the rolled-back terminal write = %+v, want the delivery queued and not acknowledged", stats)
			}

			done := f.deliver(t, job.ID, delivery{deferred: tc.deferred})
			if done.Status != ports.ScanSucceeded || done.FinishedAt == nil || done.Error != "" {
				t.Fatalf("job after storage recovered = %s (%q), want succeeded", done.Status, done.Error)
			}
			stats, err = f.queue.Stats(f.ctx, ScanJobKind)
			if err != nil {
				t.Fatal(err)
			}
			if stats.Done != 1 || stats.Failed != 0 || stats.Queued != 0 || stats.Claimed != 0 {
				t.Fatalf("queue after storage recovered = %+v, want one done delivery", stats)
			}
		})
	}
}

// TestAdmitQueuedScanJobKeepsValidationDistinctFromReadFailures: a claimed deferred
// delivery whose job read fails temporarily is retryable and keeps the cause. An
// invalid or denied record is not retried, and a changed identity or an unknown
// state stays a validation failure that is not retried.
func TestAdmitQueuedScanJobKeepsValidationDistinctFromReadFailures(t *testing.T) {
	base := ports.ScanJob{ID: "job-1", EngagementID: "assessment", Kind: ports.TargetGit, Target: "https://example.com/fixture/repository.git", Status: ports.ScanRunning, StartedAt: time.Unix(100, 0).UTC()}
	for _, tc := range []struct {
		name       string
		target     string // the delivery's target; empty keeps the stored one
		state      ports.ScanStatus
		readErr    error
		retryable  bool
		validation bool
	}{
		{name: "transient read", readErr: errTransientJobRead, retryable: true},
		{name: "invalid stored record", readErr: fmt.Errorf("decode: %w", ports.ErrInvalidScanJobRecord)},
		{name: "denied record", readErr: fmt.Errorf("read: %w", shared.ErrForbidden)},
		{name: "changed identity", target: "https://example.com/other.git", validation: true},
		{name: "unknown state", state: ports.ScanStatus("paused"), validation: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, _ := ports.WithQueueClaim(shared.WithTenant(t.Context(), "tenant"), "queue-1", 3)
			jobs := memory.NewScanJobStore()
			if err := jobs.CreateRunning(ctx, base); err != nil {
				t.Fatal(err)
			}
			if tc.state != "" {
				stored := base
				stored.Status = tc.state
				if err := jobs.Save(ctx, stored); err != nil {
					t.Fatal(err)
				}
			}
			delivered := base
			if tc.target != "" {
				delivered.Target = tc.target
			}
			payload := scaJobPayload{EngagementID: base.EngagementID, Req: ports.AcquireRequest{Kind: ports.TargetGit, Value: delivered.Target}, Job: delivered, DeferredAdmission: true}
			var store ports.ScanJobStore = jobs
			if tc.readErr != nil {
				store = &flakyJobs{ScanJobStore: jobs, fail: 1, err: tc.readErr}
			}
			terminal, err := (&Service{jobs: store}).admitQueuedScanJob(ctx, payload)
			if terminal || err == nil {
				t.Fatalf("admit = %t, %v; want an error", terminal, err)
			}
			if got := errors.Is(err, ports.ErrRetryable); got != tc.retryable {
				t.Fatalf("admit = %v; retryable %t, want %t", err, got, tc.retryable)
			}
			if got := errors.Is(err, shared.ErrValidation); got != tc.validation {
				t.Fatalf("admit = %v; validation %t, want %t", err, got, tc.validation)
			}
			if tc.readErr != nil && !errors.Is(err, tc.readErr) {
				t.Fatalf("admit = %v; want the storage error kept", err)
			}
		})
	}
}

// Exhausted retries after the native run was sealed keep the repository recovery
// action on the dead-lettered job.
func TestDeadLetteredScanNamesSealedRepositoryRunRecovery(t *testing.T) {
	f := newRepositoryScanFixture(t)
	job := f.start(t)
	if got := f.deliver(t, job.ID, delivery{interrupt: true}); got.Status != ports.ScanRunning {
		t.Fatalf("interrupted job = %s, want running", got.Status)
	}
	payload, err := json.Marshal(scaJobPayload{TenantID: strPtr(f.eng.TenantID.String()), EngagementID: f.eng.ID.String(), Job: job})
	if err != nil {
		t.Fatal(err)
	}
	if err := f.svc.FailStrandedScanJob(f.ctx, payload, errors.New("scan job dead-lettered after exhausting retries")); err != nil {
		t.Fatalf("FailStrandedScanJob: %v", err)
	}
	failed, err := f.jobs.GetJob(f.ctx, job.ID)
	if err != nil || failed.Status != ports.ScanFailed || failed.Stage != "dead-letter" || failed.Error != strandedScanReasonSealedScanRun {
		t.Fatalf("dead-lettered job = %+v, err=%v; want the sealed-run recovery reason", failed, err)
	}
}

func TestRepositoryScanResumeKeepsDeliveryWhileRunLockIsBusy(t *testing.T) {
	f := newRepositoryScanFixture(t)
	job := f.start(t)
	if got := f.deliver(t, job.ID, delivery{interrupt: true}); got.Status != ports.ScanRunning {
		t.Fatalf("interrupted job = %s, want running", got.Status)
	}
	f.sealedRun(t, job.ID)
	f.svc.SetRunLock(&busyRunLock{inner: memory.NewRunLock(), busy: 1})

	busy := f.deliver(t, job.ID, delivery{})
	if busy.Status != ports.ScanRunning {
		t.Fatalf("job after busy redelivery = %s (%s), want running", busy.Status, busy.Error)
	}
	stats, err := f.queue.Stats(f.ctx, ScanJobKind)
	if err != nil {
		t.Fatal(err)
	}
	if stats.Done != 0 || stats.Queued != 1 || stats.Claimed != 0 {
		t.Fatalf("queue after busy redelivery = %+v, want the delivery queued and not done", stats)
	}

	done := f.deliver(t, job.ID, delivery{})
	if done.Status != ports.ScanSucceeded || done.Error != "" {
		t.Fatalf("job after the lease release = %s (%s), want succeeded", done.Status, done.Error)
	}
	stats, err = f.queue.Stats(f.ctx, ScanJobKind)
	if err != nil {
		t.Fatal(err)
	}
	if stats.Done != 1 || stats.Queued != 0 || stats.Claimed != 0 {
		t.Fatalf("queue after resume = %+v, want one done delivery", stats)
	}
}
