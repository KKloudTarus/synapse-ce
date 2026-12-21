package sca

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/engagement"
	"github.com/KKloudTarus/synapse-ce/internal/domain/finding"
	"github.com/KKloudTarus/synapse-ce/internal/domain/importedsbom"
	"github.com/KKloudTarus/synapse-ce/internal/domain/sbom"
	"github.com/KKloudTarus/synapse-ce/internal/domain/scanrun"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/domain/vulnerability"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/persistence/memory"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/aftercommit"
	evidenceuc "github.com/KKloudTarus/synapse-ce/internal/usecase/evidence"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/worker"
)

// interruptingObserver cancels a delivery inside the lifecycle projection, which
// runs after persistAssessmentScanRun committed the sealed native run.
type interruptingObserver struct {
	mu        sync.Mutex
	interrupt func()
	runs      []shared.ID
}

func (o *interruptingObserver) AssessmentScanRunSealed(ctx context.Context, _, _, runID shared.ID) error {
	o.mu.Lock()
	o.runs = append(o.runs, runID)
	interrupt := o.interrupt
	o.interrupt = nil
	o.mu.Unlock()
	if interrupt != nil {
		interrupt()
		<-ctx.Done()
		return ctx.Err()
	}
	return nil
}

func (o *interruptingObserver) projected() []shared.ID {
	o.mu.Lock()
	defer o.mu.Unlock()
	return append([]shared.ID(nil), o.runs...)
}

// tamperingRuns rewrites what a redelivery reads back, as a corrupted or foreign
// row would look. Writes pass through to the memory twin.
type tamperingRuns struct {
	*memory.ScanRunStore
	mu             sync.Mutex
	run            func(*scanrun.ScanRun)
	evidence       func(*ports.ScanRunEvidence)
	evidenceAbsent bool
}

func (s *tamperingRuns) GetScanRun(ctx context.Context, tenantID shared.ID, runID string) (scanrun.ScanRun, error) {
	run, err := s.ScanRunStore.GetScanRun(ctx, tenantID, runID)
	s.mu.Lock()
	defer s.mu.Unlock()
	if err == nil && s.run != nil {
		s.run(&run)
	}
	return run, err
}

func (s *tamperingRuns) GetScanRunEvidence(ctx context.Context, tenantID shared.ID, runID string) (ports.ScanRunEvidence, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.evidenceAbsent {
		return ports.ScanRunEvidence{}, shared.ErrNotFound
	}
	item, err := s.ScanRunStore.GetScanRunEvidence(ctx, tenantID, runID)
	if err == nil && s.evidence != nil {
		s.evidence(&item)
	}
	return item, err
}

// countingScans records inventory admissions and SBOM publications, so a test can
// prove a resumed delivery replays the first snapshot instead of adding one.
type countingScans struct {
	*memory.ScanRepository
	mu           sync.Mutex
	admitted     []sbom.InventoryAdmission
	publications []sbom.InventoryPublication
}

func (s *countingScans) AdmitInventory(ctx context.Context, engagementID shared.ID, scope string, at time.Time) (sbom.InventoryAdmission, error) {
	admission, err := s.ScanRepository.AdmitInventory(ctx, engagementID, scope, at)
	if err == nil {
		s.mu.Lock()
		s.admitted = append(s.admitted, admission)
		s.mu.Unlock()
	}
	return admission, err
}

func (s *countingScans) SaveScan(ctx context.Context, engagementID shared.ID, doc *sbom.SBOM, vulns []vulnerability.Vulnerability, snap ports.ScanSnapshot) (ports.ScanSaveResult, error) {
	saved, err := s.ScanRepository.SaveScan(ctx, engagementID, doc, vulns, snap)
	if err == nil {
		s.mu.Lock()
		s.publications = append(s.publications, saved.Publication)
		s.mu.Unlock()
	}
	return saved, err
}

// counts returns the admissions so far and the distinct SBOM snapshots published.
func (s *countingScans) counts() (admitted int, snapshots map[string]int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	snapshots = map[string]int{}
	for _, item := range s.publications {
		snapshots[fmt.Sprintf("%s/%d/%s", item.Scope, item.Generation, item.SBOMID)]++
	}
	return len(s.admitted), snapshots
}

type importedLicenseFixture struct {
	ctx         context.Context
	svc         *Service
	eng         *engagement.Engagement
	engagements *memory.EngagementRepository
	runs        *tamperingRuns
	jobs        *memory.ScanJobStore
	queue       *memory.JobQueue
	results     *memory.ScanResultStore
	race        *racingResults
	evidence    *fakeEvidence
	tx          *memory.TenantTransactionRunner
	observer    *interruptingObserver
	scans       *countingScans
	maxAttempts int // worker attempt limit for deliver; zero keeps the default of 10
}

var importedLicenseCatalog = []byte(`{"bomFormat":"CycloneDX","specVersion":"1.4","metadata":{"component":{"name":"catalog"}},"components":[{"name":"sample","licenses":[{"license":{"id":"MIT"}}]}]}`)

func newImportedLicenseFixture(t *testing.T) importedLicenseFixture {
	t.Helper()
	ctx := shared.WithTenant(t.Context(), "tenant")
	clock, ids, audit := fakeClock{t: time.Unix(200, 0).UTC()}, &sequenceIDs{}, &fakeAudit{}
	engagements := memory.NewEngagementRepository()
	eng, err := engagement.New("assessment", "tenant", "License inventory", "", clock.Now())
	if err != nil {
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
	imports := memory.NewImportedSBOMStore()
	tx, results := memory.NewTenantTransactionRunner(), memory.NewScanResultStoreWithImports(imports)
	race := &racingResults{ScanResultStore: results}
	scans := &countingScans{ScanRepository: memory.NewScanRepository()}
	svc := NewService(engagements, nil, scans, race, jobs, runs, sealer, ids, ports.Provenance{}, clock, audit, shared.SeverityHigh, 0, nil, nil, nil, nil, nil, fakeLic{}, nil)
	svc.SetImportedSBOMStore(imports)
	svc.SetScanRunProvenance(runs, tx)
	svc.SetQueue(queue)
	svc.SetAtomicCompletion(tx, queue)
	observer := &interruptingObserver{}
	svc.SetScanRunObserver(observer)
	if _, err := svc.ImportSBOMFile(ctx, "operator", eng.TenantID, eng.ID, "catalog.cdx.json", importedLicenseCatalog); err != nil {
		t.Fatal(err)
	}
	return importedLicenseFixture{ctx: ctx, svc: svc, eng: eng, engagements: engagements, runs: runs, jobs: jobs, queue: queue, results: results, race: race, evidence: store, tx: tx, observer: observer, scans: scans}
}

type delivery struct {
	interrupt bool // cancel inside the lifecycle projection, after the native seal
	stale     bool // run under a superseded fence, as a worker that lost its claim
	release   bool // lose the claim while reconstructing a sealed result
	legacy    bool // drop the admitted inventory generation, as a payload from an older binary
	admission *sbom.InventoryAdmission
	deferred  bool // set DeferredAdmission, as a queued webhook scan admitted by the worker
}

// deliver runs the planned deliveries through the durable worker and stops once the
// plan is spent or the job is terminal.
func (f importedLicenseFixture) deliver(t *testing.T, jobID string, plan ...delivery) ports.ScanJob {
	t.Helper()
	stopCtx, stop := context.WithTimeout(f.ctx, 10*time.Second)
	defer stop()
	var mu sync.Mutex
	count := 0
	handler := worker.HandlerFunc(func(ctx context.Context, queued ports.QueuedJob) error {
		mu.Lock()
		current := count
		count++
		mu.Unlock()
		if current >= len(plan) {
			stop()
			return ports.ErrRetryable
		}
		step := plan[current]
		runCtx, cancel := context.WithCancel(ctx)
		defer cancel()
		if step.interrupt {
			f.observer.mu.Lock()
			f.observer.interrupt = cancel
			f.observer.mu.Unlock()
		}
		payload := queued.Payload
		if step.legacy || step.admission != nil || step.deferred {
			var fields map[string]json.RawMessage
			if err := json.Unmarshal(payload, &fields); err != nil {
				t.Errorf("decode payload: %v", err)
				return err
			}
			if step.legacy || step.admission != nil {
				delete(fields, "inventory_admission")
			}
			if step.admission != nil {
				replacement, err := json.Marshal(step.admission)
				if err != nil {
					return err
				}
				fields["inventory_admission"] = replacement
			}
			if step.deferred {
				fields["deferred_admission"] = json.RawMessage("true")
			}
			rewritten, err := json.Marshal(fields)
			if err != nil {
				t.Errorf("encode payload: %v", err)
				return err
			}
			payload = rewritten
		}
		if step.stale {
			runCtx, _ = ports.WithQueueClaim(runCtx, queued.ID, queued.Fence-1)
		}
		if step.release {
			f.race.afterRead = func() {
				if err := f.queue.Retry(f.ctx, queued.ID, queued.Fence, 0); err != nil {
					t.Error(err)
				}
			}
		}
		err := f.svc.RunScanJob(runCtx, payload)
		if job, getErr := f.jobs.GetJob(f.ctx, jobID); current+1 >= len(plan) || (getErr == nil && job.Status != ports.ScanRunning) {
			stop()
		}
		return err
	})
	maxAttempts := f.maxAttempts
	if maxAttempts == 0 {
		maxAttempts = 10
	}
	w := worker.New(f.queue, map[string]worker.Handler{ScanJobKind: handler}, worker.Config{DrainTimeout: time.Second, Backoff: time.Millisecond, Poll: time.Millisecond, MaxAttempts: maxAttempts}, nil)
	if err := w.Run(stopCtx); !errors.Is(err, context.Canceled) {
		t.Fatalf("worker exit = %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if count < len(plan) {
		t.Fatalf("worker ran %d of %d planned deliveries", count, len(plan))
	}
	job, err := f.jobs.GetJob(f.ctx, jobID)
	if err != nil {
		t.Fatal(err)
	}
	return job
}

func (f importedLicenseFixture) sealedRun(t *testing.T, jobID string) (scanrun.ScanRun, ports.ScanRunEvidence) {
	t.Helper()
	runs, err := f.runs.ListScanRuns(f.ctx, f.eng.TenantID, f.eng.ID)
	if err != nil || len(runs) != 1 || runs[0].ID != jobID || !runs[0].IsSealed() {
		t.Fatalf("native runs = %+v, err=%v; want one sealed run %s", runs, err, jobID)
	}
	item, err := f.runs.ScanRunStore.GetScanRunEvidence(f.ctx, f.eng.TenantID, jobID)
	if err != nil {
		t.Fatal(err)
	}
	return runs[0], item
}

func (f importedLicenseFixture) scanEvidenceLinks() int {
	n := 0
	for _, item := range f.evidence.items {
		if item.Kind == "scan" {
			n++
		}
	}
	return n
}

func (f importedLicenseFixture) start(t *testing.T) ports.ScanJob {
	t.Helper()
	job, err := f.svc.StartScanWithOptions(f.ctx, "operator", f.eng.ID, ports.AcquireRequest{}, ScanOptions{Mode: ScanModeLicenses})
	if err != nil {
		t.Fatal(err)
	}
	return job
}

// rehash recomputes lane and run hashes so a tampered field passes the integrity
// checks and reaches the identity checks. It runs on the worker goroutine, so it
// reports with Errorf.
func rehash(t *testing.T, run *scanrun.ScanRun) {
	t.Helper()
	for i := range run.Lanes {
		hash, err := scanrun.ComputeManifestHash(run.Lanes[i])
		if err != nil {
			t.Errorf("rehash lane: %v", err)
			return
		}
		run.Lanes[i].ManifestHash = hash
	}
	hash, err := scanrun.ComputeRunManifestHash(run.Lanes)
	if err != nil {
		t.Errorf("rehash run: %v", err)
		return
	}
	run.ManifestHash = hash
}

func TestImportedLicenseJobResumesAfterSealedRunInterruption(t *testing.T) {
	for _, tc := range []struct {
		name  string
		plan  []delivery
		calls int
	}{
		{name: "interrupted once", plan: []delivery{{interrupt: true}, {}}, calls: 2},
		{name: "interrupted again during recovery", plan: []delivery{{interrupt: true}, {interrupt: true}, {}}, calls: 3},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newImportedLicenseFixture(t)
			baseline := f.scanEvidenceLinks()
			job := f.start(t)
			interrupted := f.deliver(t, job.ID, tc.plan[0])
			if interrupted.Status != ports.ScanRunning {
				t.Fatalf("interrupted job = %s (%s), want running", interrupted.Status, interrupted.Error)
			}
			sealed, sealedEvidence := f.sealedRun(t, job.ID)
			links := f.scanEvidenceLinks()
			admitted, snapshots := f.scans.counts()
			if len(snapshots) != 1 {
				t.Fatalf("interrupted delivery published SBOM snapshots %v, want one", snapshots)
			}
			if links != baseline+1 {
				t.Fatalf("interrupted delivery sealed %d scan evidence links, want 1", links-baseline)
			}

			done := f.deliver(t, job.ID, tc.plan[1:]...)
			if done.Status != ports.ScanSucceeded || done.FinishedAt == nil || done.Error != "" {
				t.Fatalf("redelivered job = %s (%s), want succeeded", done.Status, done.Error)
			}
			if done.EngineCoverage.Status != scanrun.CoveragePartial || done.NotificationSnapshot.CoverageComplete {
				t.Fatalf("partial coverage lost: coverage=%+v snapshot=%+v", done.EngineCoverage, done.NotificationSnapshot)
			}
			resumed, resumedEvidence := f.sealedRun(t, job.ID)
			if resumed.ManifestHash != sealed.ManifestHash || resumed.TerminalStatus != scanrun.StatusPartial || resumedEvidence.ContentHash != sealedEvidence.ContentHash {
				t.Fatalf("resume changed the sealed run: manifest %s -> %s, evidence %s -> %s, status %s",
					sealed.ManifestHash, resumed.ManifestHash, sealedEvidence.ContentHash, resumedEvidence.ContentHash, resumed.TerminalStatus)
			}
			if got := f.scanEvidenceLinks(); got != links {
				t.Fatalf("scan evidence links = %d after resume, %d after the interruption; want no new link", got, links)
			}
			// Every delivery replays the generation admitted at StartScan: no new
			// admission and the same single SBOM snapshot.
			resumedAdmitted, resumedSnapshots := f.scans.counts()
			if resumedAdmitted != admitted || len(resumedSnapshots) != 1 {
				t.Fatalf("resume admitted %d -> %d generations and published snapshots %v, want no new admission and one snapshot", admitted, resumedAdmitted, resumedSnapshots)
			}
			for key, saves := range resumedSnapshots {
				if saves != len(tc.plan) {
					t.Fatalf("snapshot %s saved %d times, want one replayed save per delivery (%d)", key, saves, len(tc.plan))
				}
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
		})
	}
}

func TestImportedLicenseResumeRefusesUnprovenSealedRun(t *testing.T) {
	for _, tc := range []struct {
		name   string
		tamper func(*testing.T, *tamperingRuns)
		reason string
	}{
		{name: "foreign assessment", reason: "belongs to another assessment", tamper: func(_ *testing.T, s *tamperingRuns) {
			s.run = func(run *scanrun.ScanRun) { run.EngagementID = "another-assessment" }
		}},
		{name: "foreign lane", reason: "a lane belongs to another run", tamper: func(t *testing.T, s *tamperingRuns) {
			s.run = func(run *scanrun.ScanRun) { run.Lanes[0].EngagementID = "another-assessment"; rehash(t, run) }
		}},
		{name: "unsealed header", reason: "not a sealed native run", tamper: func(_ *testing.T, s *tamperingRuns) {
			s.run = func(run *scanrun.ScanRun) { run.SealedAt = nil }
		}},
		// The run hash covers lanes only, so a header status change keeps every stored
		// hash valid. Each of these must still refuse.
		{name: "failed header", reason: "did not finish successfully", tamper: func(_ *testing.T, s *tamperingRuns) {
			s.run = func(run *scanrun.ScanRun) { run.TerminalStatus = scanrun.StatusFailed }
		}},
		{name: "cancelled header", reason: "did not finish successfully", tamper: func(_ *testing.T, s *tamperingRuns) {
			s.run = func(run *scanrun.ScanRun) { run.TerminalStatus = scanrun.StatusCancelled }
		}},
		{name: "unknown header", reason: "did not finish successfully", tamper: func(_ *testing.T, s *tamperingRuns) {
			s.run = func(run *scanrun.ScanRun) { run.TerminalStatus = scanrun.StatusUnknown }
		}},
		{name: "building header", reason: "did not finish successfully", tamper: func(_ *testing.T, s *tamperingRuns) {
			s.run = func(run *scanrun.ScanRun) { run.TerminalStatus = scanrun.StatusBuilding }
		}},
		{name: "succeeded header over a partial license lane", reason: "terminal status differs", tamper: func(_ *testing.T, s *tamperingRuns) {
			s.run = func(run *scanrun.ScanRun) { run.TerminalStatus = scanrun.StatusSucceeded }
		}},
		{name: "evidence of another run", reason: "stored evidence belongs to another run", tamper: func(_ *testing.T, s *tamperingRuns) {
			s.evidence = func(item *ports.ScanRunEvidence) { item.RunID = "another-run" }
		}},
		{name: "evidence of another tenant", reason: "stored evidence belongs to another run", tamper: func(_ *testing.T, s *tamperingRuns) {
			s.evidence = func(item *ports.ScanRunEvidence) { item.TenantID = "another-tenant" }
		}},
		// Lane seal times and the header schema version are outside every stored hash,
		// so these keep all hashes valid and must still refuse.
		{name: "unsealed lanes", reason: "a lane is not sealed", tamper: func(_ *testing.T, s *tamperingRuns) {
			s.run = func(run *scanrun.ScanRun) {
				for i := range run.Lanes {
					run.Lanes[i].SealedAt = nil
				}
			}
		}},
		{name: "zero lane seal time", reason: "a lane is not sealed", tamper: func(_ *testing.T, s *tamperingRuns) {
			s.run = func(run *scanrun.ScanRun) { run.Lanes[0].SealedAt = &time.Time{} }
		}},
		{name: "header schema version behind its lanes", reason: "lane manifest schema version differs", tamper: func(_ *testing.T, s *tamperingRuns) {
			s.run = func(run *scanrun.ScanRun) { run.ManifestSchemaVersion = scanrun.CurrentManifestSchemaVersion - 1 }
		}},
		{name: "unset header schema version", reason: "schema version is not supported", tamper: func(_ *testing.T, s *tamperingRuns) {
			s.run = func(run *scanrun.ScanRun) { run.ManifestSchemaVersion = 0 }
		}},
		{name: "future header schema version", reason: "schema version is not supported", tamper: func(_ *testing.T, s *tamperingRuns) {
			s.run = func(run *scanrun.ScanRun) { run.ManifestSchemaVersion = scanrun.CurrentManifestSchemaVersion + 1 }
		}},
		{name: "run manifest hash", reason: "run manifest hash does not verify", tamper: func(_ *testing.T, s *tamperingRuns) {
			s.run = func(run *scanrun.ScanRun) { run.ManifestHash = strings.Repeat("0", 64) }
		}},
		{name: "blank lane manifest hash", reason: "lane manifest hash does not verify", tamper: func(_ *testing.T, s *tamperingRuns) {
			// The run hash skips a blank stored lane hash, so only the lane check sees it.
			s.run = func(run *scanrun.ScanRun) { run.Lanes[0].ManifestHash = "" }
		}},
		{name: "missing evidence", reason: "has no stored evidence", tamper: func(_ *testing.T, s *tamperingRuns) {
			s.evidenceAbsent = true
		}},
		{name: "evidence integrity", reason: "stored evidence hash does not verify", tamper: func(_ *testing.T, s *tamperingRuns) {
			s.evidence = func(item *ports.ScanRunEvidence) { item.Payload = append(item.Payload, ' ') }
		}},
		{name: "evidence from another result", reason: "differs from this delivery's result", tamper: func(_ *testing.T, s *tamperingRuns) {
			s.evidence = func(item *ports.ScanRunEvidence) {
				item.Payload = []byte(`{"version":1,"records":[]}`)
				digest := sha256.Sum256(item.Payload)
				item.ContentHash = hex.EncodeToString(digest[:])
			}
		}},
		{name: "lane without the evidence", reason: "does not reference the stored evidence", tamper: func(t *testing.T, s *tamperingRuns) {
			s.run = func(run *scanrun.ScanRun) { run.Lanes[0].ResultSHA256 = strings.Repeat("a", 64); rehash(t, run) }
		}},
		{name: "changed admitted digest", reason: "target differs from the admitted SBOM", tamper: func(t *testing.T, s *tamperingRuns) {
			s.run = func(run *scanrun.ScanRun) {
				run.Lanes[0].Target.EvaluatedRevision = strings.Repeat("f", 64)
				rehash(t, run)
			}
		}},
		// The primary lane is checked against this delivery: its result reference,
		// and its status even when the header keeps the expected partial outcome.
		{name: "primary lane result of another run", reason: "result reference differs", tamper: func(t *testing.T, s *tamperingRuns) {
			s.run = func(run *scanrun.ScanRun) {
				for i := range run.Lanes {
					if run.Lanes[i].LaneKey == "license" {
						run.Lanes[i].ResultRef = "scan-result/another-run"
					}
				}
				rehash(t, run)
			}
		}},
		{name: "failed primary lane under a partial header", reason: "lane terminal status differs", tamper: func(t *testing.T, s *tamperingRuns) {
			s.run = func(run *scanrun.ScanRun) {
				for i := range run.Lanes {
					if run.Lanes[i].LaneKey == "license" {
						run.Lanes[i].TerminalStatus = scanrun.StatusFailed
					}
				}
				rehash(t, run)
			}
		}},
		{name: "no license lane", reason: "has no license lane", tamper: func(t *testing.T, s *tamperingRuns) {
			s.run = func(run *scanrun.ScanRun) {
				for i := range run.Lanes {
					if run.Lanes[i].LaneKey == "license" {
						run.Lanes[i].LaneKey, run.Lanes[i].Producer = "inventory", "inventory"
					}
				}
				rehash(t, run)
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newImportedLicenseFixture(t)
			job := f.start(t)
			if got := f.deliver(t, job.ID, delivery{interrupt: true}); got.Status != ports.ScanRunning {
				t.Fatalf("interrupted job = %s, want running", got.Status)
			}
			f.runs.mu.Lock()
			tc.tamper(t, f.runs)
			f.runs.mu.Unlock()
			done := f.deliver(t, job.ID, delivery{})
			if done.Status != ports.ScanFailed || !strings.Contains(done.Error, tc.reason) || !strings.Contains(done.Error, "start a new license scan") {
				t.Fatalf("job = %s (%q), want failed with %q", done.Status, done.Error, tc.reason)
			}
			if projected := f.observer.projected(); len(projected) != 1 {
				t.Fatalf("refused resume projected the run: %v", projected)
			}
			if snap := done.NotificationSnapshot; snap.Kind != "" || snap.TargetKey != "" || len(snap.Keys) != 0 || snap.Total != 0 {
				t.Fatalf("refused resume kept a success notification snapshot: %+v", snap)
			}
		})
	}
}

func TestImportedLicenseJobSealsAPartialRun(t *testing.T) {
	// The refusal cases above flip the header status; this pins what an honest
	// license run records, so the expected-outcome check has a fixed reference.
	f := newImportedLicenseFixture(t)
	job := f.start(t)
	if got := f.deliver(t, job.ID, delivery{interrupt: true}); got.Status != ports.ScanRunning {
		t.Fatalf("interrupted job = %s, want running", got.Status)
	}
	sealed, _ := f.sealedRun(t, job.ID)
	if sealed.TerminalStatus != scanrun.StatusPartial {
		t.Fatalf("sealed license run status = %s, want partial", sealed.TerminalStatus)
	}
	if done := f.deliver(t, job.ID, delivery{}); done.Status != ports.ScanSucceeded {
		t.Fatalf("honest resume = %s (%q), want succeeded", done.Status, done.Error)
	}
}

func TestImportedLicenseResumeFailsClosedOnDeliveryIdentity(t *testing.T) {
	t.Run("missing digest", func(t *testing.T) {
		f := newImportedLicenseFixture(t)
		job := f.start(t)
		f.deliver(t, job.ID, delivery{interrupt: true})
		resumed, err := f.svc.resumeSealedAssessmentScanRun(f.ctx, importedLicenseRecovery, f.eng.ID, shared.ID(job.ID), time.Unix(300, 0), ports.AcquireRequest{Kind: ports.TargetUpload}, &ScanResult{ScanMode: ScanModeLicenses}, "")
		if resumed || !errors.Is(err, errSealedRunResumeRefused) || !errors.Is(err, shared.ErrConflict) || !strings.Contains(err.Error(), "no admitted SBOM digest") {
			t.Fatalf("resume without digest = %v, %v; want refusal", resumed, err)
		}
	})
	t.Run("changed import", func(t *testing.T) {
		f := newImportedLicenseFixture(t)
		job := f.start(t)
		f.deliver(t, job.ID, delivery{interrupt: true})
		replacement := []byte(strings.Replace(string(importedLicenseCatalog), "MIT", "Apache-2.0", 1))
		if _, err := f.svc.ImportSBOMFile(f.ctx, "operator", f.eng.TenantID, f.eng.ID, "catalog.cdx.json", replacement); err != nil {
			t.Fatal(err)
		}
		done := f.deliver(t, job.ID, delivery{})
		if done.Status != ports.ScanFailed || !strings.Contains(done.Error, "admitted SBOM is no longer available") {
			t.Fatalf("changed import job = %s (%q), want failed", done.Status, done.Error)
		}
	})
	t.Run("ledger link without license facts", func(t *testing.T) {
		f := newImportedLicenseFixture(t)
		job := f.start(t)
		if _, err := f.svc.evidence.SealWithID(f.ctx, shared.ID(job.ID), f.eng.ID, "scan", []byte(`{"findings":[]}`), "operator"); err != nil {
			t.Fatal(err)
		}
		done := f.deliver(t, job.ID, delivery{})
		if _, snapshots := f.scans.counts(); done.Status != ports.ScanFailed || !strings.Contains(done.Error, "start a new license scan") || len(snapshots) != 0 {
			t.Fatalf("unproven ledger link = %s (%q), snapshots %v", done.Status, done.Error, snapshots)
		}
	})
	t.Run("different admitted generation", func(t *testing.T) {
		f := newImportedLicenseFixture(t)
		job := f.start(t)
		f.deliver(t, job.ID, delivery{interrupt: true})
		_, before := f.scans.counts()
		next, err := f.scans.AdmitInventory(f.ctx, f.eng.ID, sbom.InventoryScope(job.Target), f.svc.clock.Now())
		if err != nil {
			t.Fatal(err)
		}
		done := f.deliver(t, job.ID, delivery{admission: &next})
		if _, after := f.scans.counts(); done.Status != ports.ScanFailed || !strings.Contains(done.Error, "start a new license scan") || !maps.Equal(before, after) {
			t.Fatalf("generation replacement = %s (%q), snapshots %v -> %v", done.Status, done.Error, before, after)
		}
	})
	t.Run("payload without inventory admission", func(t *testing.T) {
		f := newImportedLicenseFixture(t)
		job := f.start(t)
		f.deliver(t, job.ID, delivery{interrupt: true})
		admitted, snapshots := f.scans.counts()
		done := f.deliver(t, job.ID, delivery{legacy: true})
		if done.Status != ports.ScanFailed || !strings.Contains(done.Error, "no admitted inventory generation") || !strings.Contains(done.Error, "start a new license scan") {
			t.Fatalf("legacy payload job = %s (%q), want refused resume", done.Status, done.Error)
		}
		if gotAdmitted, gotSnapshots := f.scans.counts(); gotAdmitted != admitted || len(gotSnapshots) != len(snapshots) {
			t.Fatalf("refused resume admitted %d -> %d and published %v -> %v", admitted, gotAdmitted, snapshots, gotSnapshots)
		}
	})
	for _, tc := range []struct {
		name string
		step delivery
	}{
		{"stale claim", delivery{stale: true}},
		{"claim released before replay", delivery{release: true}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newImportedLicenseFixture(t)
			job := f.start(t)
			f.deliver(t, job.ID, delivery{interrupt: true})
			_, before := f.scans.counts()
			cacheWrites := f.race.writes
			projections := len(f.observer.projected())
			done := f.deliver(t, job.ID, tc.step)
			if done.Status != ports.ScanRunning || done.FinishedAt != nil {
				t.Fatalf("stale claim published %s (%q), want running", done.Status, done.Error)
			}
			_, after := f.scans.counts()
			if !maps.Equal(before, after) || f.race.writes != cacheWrites || len(f.observer.projected()) != projections {
				t.Fatalf("stale replay changed publications %v -> %v, cache writes %d -> %d, projections %d -> %d",
					before, after, cacheWrites, f.race.writes, projections, len(f.observer.projected()))
			}
		})
	}
}

func TestImportedLicenseRedeliverySkipsReclaimedJob(t *testing.T) {
	f := newImportedLicenseFixture(t)
	job := f.start(t)
	f.deliver(t, job.ID, delivery{interrupt: true})
	f.svc.SetRunLock(memory.NewRunLock())
	f.svc.clock = fakeClock{t: time.Unix(10000, 0).UTC()}
	if n, err := f.svc.SweepStaleScans(context.Background(), 5*time.Minute); n != 1 || err != nil {
		t.Fatalf("sweep = %d, %v, want one reclaimed", n, err)
	}
	newer := ports.ScanJob{ID: "newer-ci-import", EngagementID: job.EngagementID, Kind: "ci-import", Target: "ci", Status: ports.ScanRunning, StartedAt: time.Unix(11000, 0).UTC()}
	if err := f.jobs.CreateRunning(f.ctx, newer); err != nil {
		t.Fatal(err)
	}
	done := f.deliver(t, job.ID, delivery{})
	if done.Status != ports.ScanFailed || done.Stage != "swept" || done.Error != strandedScanReasonSealedRun || len(f.observer.projected()) != 1 {
		t.Fatalf("reclaimed job became %s (%s), projections %v", done.Status, done.Stage, f.observer.projected())
	}
}

type storedReviewDecision struct{ repo *memory.FindingRepository }

func (d storedReviewDecision) Reapply(ctx context.Context, _ shared.ID, engagementID shared.ID) error {
	row, err := d.repo.GetByEngagementAndDedupKey(ctx, engagementID, "unrelated")
	if err != nil {
		return err
	}
	_, err = d.repo.UpdateStatus(ctx, engagementID, row.ID, finding.StatusTriage, row.Version)
	return err
}

func TestImportedLicenseReplayKeepsUnrelatedOperatorEdit(t *testing.T) {
	f := newImportedLicenseFixture(t)
	repo := memory.NewFindingRepository()
	f.svc.findings = repo
	f.svc.SetVEXReapplier(storedReviewDecision{repo})
	row := finding.Finding{ID: "review", EngagementID: f.eng.ID, DedupKey: "unrelated", Status: finding.StatusOpen}
	if err := repo.Upsert(f.ctx, []finding.Finding{row}); err != nil {
		t.Fatal(err)
	}
	job := f.start(t)
	f.deliver(t, job.ID, delivery{interrupt: true})
	applied, err := repo.GetByEngagementAndDedupKey(f.ctx, f.eng.ID, row.DedupKey)
	if err != nil || applied.Status != finding.StatusTriage {
		t.Fatalf("first delivery = %s, err=%v", applied.Status, err)
	}
	edited, err := repo.UpdateStatus(f.ctx, f.eng.ID, row.ID, finding.StatusConfirmed, applied.Version)
	if err != nil {
		t.Fatal(err)
	}
	if done := f.deliver(t, job.ID, delivery{}); done.Status != ports.ScanSucceeded {
		t.Fatalf("redelivery = %s (%q)", done.Status, done.Error)
	}
	got, err := repo.GetByEngagementAndDedupKey(f.ctx, f.eng.ID, row.DedupKey)
	if err != nil || got.Status != edited.Status || got.Version != edited.Version {
		t.Fatalf("operator edit = %s v%d, after replay = %s v%d, err=%v", edited.Status, edited.Version, got.Status, got.Version, err)
	}
}

func TestImportedLicenseReadRefundsExpire(t *testing.T) {
	for _, source := range []string{"job", "claim", "import", "run"} {
		t.Run(source, func(t *testing.T) {
			f := newImportedLicenseFixture(t)
			job := f.start(t)
			f.svc.clock = fakeClock{t: job.StartedAt.Add(time.Minute)}
			f.maxAttempts = 1
			switch source {
			case "job":
				f.svc.jobs = &flakyJobs{ScanJobStore: f.jobs, fail: 2, err: errTransientJobRead}
			case "claim":
				f.svc.SetAtomicCompletion(f.tx, &fakeLeasedQueue{err: errTransientJobRead})
			case "import":
				f.svc.SetImportedSBOMStore(failingLicenseImport{f.svc.importedSBOM, errTransientJobRead})
			case "run":
				f.svc.SetScanRunProvenance(unreadableLicenseRun{f.runs, errTransientJobRead}, f.tx)
			}
			f.deliver(t, job.ID, delivery{})
			if stats, err := f.queue.Stats(f.ctx, ScanJobKind); err != nil || stats.Queued != 1 {
				t.Fatalf("delayed first read: queue %+v, err=%v", stats, err)
			}
			f.deliver(t, job.ID, delivery{})
			if stats, err := f.queue.Stats(f.ctx, ScanJobKind); err != nil || stats.Failed != 1 || stats.Queued != 0 {
				t.Fatalf("repeated read after deadline: queue %+v, err=%v", stats, err)
			}
		})
	}
}

func TestImportedLicenseRedeliveryChargesPermanentReadFailures(t *testing.T) {
	for _, tc := range []struct {
		name string
		err  error
	}{
		{"missing record", shared.ErrNotFound},
		{"invalid stored record", shared.ErrValidation},
		{"unreadable stored record", ports.ErrInvalidScanJobRecord},
		{"denied record", shared.ErrForbidden},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newImportedLicenseFixture(t)
			job := f.start(t)
			f.svc.SetRunLock(memory.NewRunLock())
			f.svc.jobs = &flakyJobs{ScanJobStore: f.jobs, fail: 2, err: fmt.Errorf("read stored job: %w", tc.err)}
			f.maxAttempts = 2
			f.deliver(t, job.ID, delivery{}, delivery{})
			stats, err := f.queue.Stats(f.ctx, ScanJobKind)
			if err != nil || stats.Failed != 1 || stats.Queued != 0 || stats.Done != 0 || len(f.observer.projected()) != 0 {
				t.Fatalf("permanent read failure after two attempts: queue %+v, err=%v, projections %v", stats, err, f.observer.projected())
			}
		})
	}
}

type failingLicenseEngagement struct {
	ports.EngagementRepository
	failOn int
	err    error
}

func (s *failingLicenseEngagement) GetByID(ctx context.Context, id shared.ID) (*engagement.Engagement, error) {
	s.failOn--
	if s.failOn == 0 {
		return nil, s.err
	}
	return s.EngagementRepository.GetByID(ctx, id)
}

type failingLicenseImport struct {
	ports.ImportedSBOMStore
	err error
}

func (s failingLicenseImport) LatestByEngagement(context.Context, shared.ID, shared.ID) (importedsbom.Record, error) {
	return importedsbom.Record{}, s.err
}

func TestImportedLicenseResumeInputReadFailures(t *testing.T) {
	for _, source := range []struct {
		name string
		read int
	}{
		{"initial engagement", 1},
		{"active import", 0},
		{"replay engagement", 2},
	} {
		for _, tc := range []struct {
			name  string
			err   error
			retry bool
		}{
			{"temporary", errors.New("storage unavailable"), true},
			{"missing", shared.ErrNotFound, false},
			{"invalid", shared.ErrValidation, false},
			{"denied", shared.ErrForbidden, false},
		} {
			t.Run(source.name+"/"+tc.name, func(t *testing.T) {
				f := newImportedLicenseFixture(t)
				job := f.start(t)
				f.deliver(t, job.ID, delivery{interrupt: true})
				f.maxAttempts = 1
				imports := f.svc.importedSBOM
				cause := fmt.Errorf("read record: %w", tc.err)
				if source.read == 0 {
					f.svc.SetImportedSBOMStore(failingLicenseImport{imports, cause})
				} else {
					f.svc.engagements = &failingLicenseEngagement{f.engagements, source.read, cause}
				}
				got := f.deliver(t, job.ID, delivery{})
				stats, err := f.queue.Stats(f.ctx, ScanJobKind)
				if err != nil || len(f.observer.projected()) != 1 {
					t.Fatalf("read failure projections=%v, err=%v", f.observer.projected(), err)
				}
				if !tc.retry {
					if got.Status != ports.ScanFailed || stats.Done != 1 || stats.Queued != 0 {
						t.Fatalf("permanent error: job=%s, queue=%+v", got.Status, stats)
					}
					return
				}
				if got.Status != ports.ScanRunning || stats.Queued != 1 || stats.Done != 0 || stats.Failed != 0 {
					t.Fatalf("transient error: job=%s, queue=%+v", got.Status, stats)
				}
				f.svc.SetImportedSBOMStore(imports)
				if done := f.deliver(t, job.ID, delivery{}); done.Status != ports.ScanSucceeded {
					t.Fatalf("job after recovery = %s (%q)", done.Status, done.Error)
				}
			})
		}
	}
}

func TestImportedLicenseResumeRejectsUnknownStoredStatus(t *testing.T) {
	f := newImportedLicenseFixture(t)
	job := f.start(t)
	stored := f.deliver(t, job.ID, delivery{interrupt: true})
	stored.Status = "unknown"
	if err := f.jobs.Save(f.ctx, stored); err != nil {
		t.Fatal(err)
	}
	f.maxAttempts = 1
	done := f.deliver(t, job.ID, delivery{})
	stats, err := f.queue.Stats(f.ctx, ScanJobKind)
	if err != nil || stats.Failed != 1 || done.Status != stored.Status || len(f.observer.projected()) != 1 {
		t.Fatalf("unknown state: job=%s, queue=%+v, projections=%v, err=%v", done.Status, stats, f.observer.projected(), err)
	}
}

type storedLicenseJobs struct {
	*memory.ScanJobStore
	stored ports.ScanJob
	saves  int
}

func (s *storedLicenseJobs) GetJob(context.Context, string) (ports.ScanJob, error) {
	return s.stored, nil
}

func (s *storedLicenseJobs) Save(ctx context.Context, job ports.ScanJob) error {
	s.saves++
	return s.ScanJobStore.Save(ctx, job)
}

func TestImportedLicenseStoredJobIdentity(t *testing.T) {
	for _, field := range []string{"id", "engagement", "kind", "target", "job engagement", "outer engagement", "job kind"} {
		t.Run(field, func(t *testing.T) {
			f := newImportedLicenseFixture(t)
			job := f.start(t)
			before, snapshots := f.scans.counts()
			links, writes := f.scanEvidenceLinks(), f.race.writes
			queued, err := f.queue.Claim(f.ctx, time.Minute, ScanJobKind)
			if err != nil || queued == nil {
				t.Fatalf("claim job: %v", err)
			}
			var p scaJobPayload
			if err := json.Unmarshal(queued.Payload, &p); err != nil {
				t.Fatal(err)
			}
			store := &storedLicenseJobs{ScanJobStore: f.jobs, stored: job}
			f.svc.jobs = store
			switch field {
			case "id":
				store.stored.ID = "other-job"
			case "engagement":
				store.stored.EngagementID = "other-assessment"
			case "kind":
				store.stored.Kind = "other-kind"
			case "target":
				store.stored.Target = "other-target"
			case "job engagement":
				p.Job.EngagementID = "other-assessment"
			case "outer engagement":
				p.EngagementID = "other-assessment"
				p.InventoryAdmission = sbom.InventoryAdmission{}
			case "job kind":
				p.Job.Kind = "other-kind"
			}
			payload, err := json.Marshal(p)
			if err != nil {
				t.Fatal(err)
			}
			ctx, _ := ports.WithQueueClaim(f.ctx, queued.ID, queued.Fence)
			if err := f.svc.RunScanJob(ctx, payload); !errors.Is(err, shared.ErrValidation) || errors.Is(err, ports.ErrRetryable) {
				t.Errorf("mismatched job delivery returned %v, want permanent validation failure", err)
			}
			for _, options := range []ScanOptions{p.Options, {}} {
				p.Options = options
				deadLetter, err := json.Marshal(p)
				if err != nil {
					t.Fatal(err)
				}
				if err := f.svc.FailStrandedScanJob(f.ctx, deadLetter, errors.New("delivery rejected")); !errors.Is(err, shared.ErrValidation) || errors.Is(err, ports.ErrRetryable) {
					t.Errorf("mismatched dead letter (mode %q) returned %v, want permanent validation failure", options.Mode, err)
				}
			}
			got, err := f.jobs.GetJob(f.ctx, job.ID)
			if err != nil || store.saves != 0 || got.Status != job.Status || got.Stage != job.Stage || got.Progress != job.Progress {
				t.Fatalf("job changed after %d saves: %s %s %d, err=%v", store.saves, got.Status, got.Stage, got.Progress, err)
			}
			runs, err := f.runs.ListScanRuns(f.ctx, f.eng.TenantID, f.eng.ID)
			after, published := f.scans.counts()
			if err != nil || len(runs) != 0 || before != after || !maps.Equal(snapshots, published) || f.scanEvidenceLinks() != links || len(f.observer.projected()) != 0 || f.race.writes != writes {
				t.Fatalf("mismatched job published results: runs=%d, inventory=%v, evidence=%d -> %d, cache=%d -> %d, err=%v", len(runs), published, links, f.scanEvidenceLinks(), writes, f.race.writes, err)
			}
		})
	}
}

func TestImportedLicenseRedeliveryRetriesJobRead(t *testing.T) {
	f := newImportedLicenseFixture(t)
	job := f.start(t)
	f.deliver(t, job.ID, delivery{interrupt: true})
	f.maxAttempts = 1
	f.svc.jobs = &flakyJobs{ScanJobStore: f.jobs, fail: 1, err: errTransientJobRead}
	done := f.deliver(t, job.ID, delivery{})
	stats, err := f.queue.Stats(f.ctx, ScanJobKind)
	if err != nil || stats.Queued != 1 || done.Status != ports.ScanRunning || len(f.observer.projected()) != 1 {
		t.Fatalf("unreadable job = %s, queue %+v, err=%v", done.Status, stats, err)
	}
	if done := f.deliver(t, job.ID, delivery{}); done.Status != ports.ScanSucceeded {
		t.Fatalf("job after recovery = %s (%q)", done.Status, done.Error)
	}
}

func TestImportedLicenseResumeRetriesRunRead(t *testing.T) {
	f := newImportedLicenseFixture(t)
	job := f.start(t)
	f.deliver(t, job.ID, delivery{interrupt: true})
	f.maxAttempts = 1
	f.svc.SetScanRunProvenance(unreadableLicenseRun{f.runs, errors.New("scan run store unavailable")}, f.tx)
	got := f.deliver(t, job.ID, delivery{})
	stats, err := f.queue.Stats(f.ctx, ScanJobKind)
	if err != nil || got.Status != ports.ScanRunning || stats.Queued != 1 || stats.Done != 0 || stats.Failed != 0 || len(f.observer.projected()) != 1 {
		t.Fatalf("transient run read failure job = %s (%q), queue %+v, err=%v", got.Status, got.Error, stats, err)
	}
	f.svc.SetScanRunProvenance(f.runs, f.tx)
	if done := f.deliver(t, job.ID, delivery{}); done.Status != ports.ScanSucceeded {
		t.Fatalf("resume after storage recovery = %s (%q)", done.Status, done.Error)
	}
}

func TestImportedLicenseResumeRetriesEvidenceRead(t *testing.T) {
	f := newImportedLicenseFixture(t)
	job := f.start(t)
	f.deliver(t, job.ID, delivery{interrupt: true})
	f.maxAttempts = 1
	f.svc.SetScanRunProvenance(unreadableLicenseEvidence{f.runs, errors.New("evidence store unavailable")}, f.tx)
	got := f.deliver(t, job.ID, delivery{})
	stats, err := f.queue.Stats(f.ctx, ScanJobKind)
	if err != nil || got.Status != ports.ScanRunning || stats.Queued != 1 || stats.Done != 0 || stats.Failed != 0 || len(f.observer.projected()) != 1 {
		t.Fatalf("transient evidence failure job = %s (%q), queue %+v, err=%v", got.Status, got.Error, stats, err)
	}
	f.svc.SetScanRunProvenance(f.runs, f.tx)
	if done := f.deliver(t, job.ID, delivery{}); done.Status != ports.ScanSucceeded {
		t.Fatalf("resume after storage recovery = %s (%q)", done.Status, done.Error)
	}
}

func TestImportedLicenseLostClaimBeforeEvidenceLeavesNoFacts(t *testing.T) {
	f := newImportedLicenseFixture(t)
	job := f.start(t)
	claim, err := f.queue.Claim(f.ctx, time.Minute, ScanJobKind)
	if err != nil || claim == nil {
		t.Fatalf("first claim = %v, err=%v", claim, err)
	}
	if err := f.queue.Retry(f.ctx, claim.ID, claim.Fence, 0); err != nil {
		t.Fatal(err)
	}

	links, writes := f.scanEvidenceLinks(), f.race.writes
	_, before := f.scans.counts()
	facts := []ports.LicenseFinding{{License: "MIT", Verdict: ports.LicenseAllow, Components: []string{"sample"}}}
	f.svc.licScan = staticLic{facts}
	kept := f.deliver(t, job.ID, delivery{release: true})
	if kept.Status != ports.ScanRunning || f.scanEvidenceLinks() != links {
		t.Fatalf("released claim: job=%s, evidence links=%d -> %d", kept.Status, links, f.scanEvidenceLinks())
	}
	if _, err := f.runs.GetScanRun(f.ctx, f.eng.TenantID, job.ID); !errors.Is(err, shared.ErrNotFound) {
		t.Fatalf("released claim stored a native run: %v", err)
	}
	if _, err := f.runs.GetScanRunEvidence(f.ctx, f.eng.TenantID, job.ID); !errors.Is(err, shared.ErrNotFound) {
		t.Fatalf("released claim stored evidence: %v", err)
	}
	if _, after := f.scans.counts(); !maps.Equal(before, after) || f.race.writes != writes || len(f.observer.projected()) != 0 {
		t.Fatalf("released claim published inventory %v -> %v, cache writes %d -> %d, projections %v", before, after, writes, f.race.writes, f.observer.projected())
	}

	facts[0].Verdict = ports.LicenseWarn
	if done := f.deliver(t, job.ID, delivery{}); done.Status != ports.ScanSucceeded || f.scanEvidenceLinks() != links+1 {
		t.Fatalf("fresh claim with changed facts = %s (%q), evidence links=%d", done.Status, done.Error, f.scanEvidenceLinks())
	}
	f.sealedRun(t, job.ID)
}

func TestImportedLicenseRestartBeforeSealKeepsNewerCache(t *testing.T) {
	for _, timing := range []string{"replacement before read", "replacement after read", "newer CI job"} {
		t.Run(timing, func(t *testing.T) {
			f := newImportedLicenseFixture(t)
			job := f.start(t)
			// Release the first claim before the worker has sealed anything.
			claim, err := f.queue.Claim(f.ctx, time.Minute, ScanJobKind)
			if err != nil || claim == nil {
				t.Fatalf("first claim = %v, err=%v", claim, err)
			}
			if err := f.queue.Retry(f.ctx, claim.ID, claim.Fence, 0); err != nil {
				t.Fatal(err)
			}
			var want string
			replace := func() {
				replacement := []byte(strings.Replace(string(importedLicenseCatalog), "sample", "replacement", 1))
				if _, err := f.svc.ImportSBOMFile(f.ctx, "operator", f.eng.TenantID, f.eng.ID, "replacement.cdx.json", replacement); err != nil {
					t.Error(err)
				}
				data, err := f.results.LatestResult(f.ctx, f.eng.ID)
				if err != nil {
					t.Error(err)
				}
				want = string(data)
			}
			switch timing {
			case "replacement before read":
				f.race.beforeRead = replace
			case "replacement after read":
				f.race.afterRead = replace
			default:
				newer := ports.ScanJob{ID: "newer-ci-import", EngagementID: job.EngagementID, Kind: "ci-import", Target: "ci", Status: ports.ScanRunning, StartedAt: time.Unix(400, 0).UTC()}
				if err := f.jobs.CreateRunning(f.ctx, newer); err != nil {
					t.Fatal(err)
				}
				want = `{"target":"newer-ci-import"}`
				if err := f.results.SaveResult(f.ctx, f.eng.ID, []byte(want)); err != nil {
					t.Fatal(err)
				}
			}
			if done := f.deliver(t, job.ID, delivery{}); done.Status != ports.ScanSucceeded {
				t.Fatalf("restart = %s (%q)", done.Status, done.Error)
			}
			data, err := f.results.LatestResult(f.ctx, f.eng.ID)
			if err != nil || want == "" || string(data) != want {
				t.Fatalf("restart replaced the newer result, err=%v", err)
			}
		})
	}
}

func TestImportedLicenseResumeKeepsReplacementImport(t *testing.T) {
	for _, tc := range []struct {
		name   string
		first  bool
		before bool
	}{
		{"first before read", true, true},
		{"first after read", true, false},
		{"resume before read", false, true},
		{"resume after read", false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newImportedLicenseFixture(t)
			job := f.start(t)
			wantStatus := ports.ScanRunning
			if !tc.first {
				f.deliver(t, job.ID, delivery{interrupt: true})
				wantStatus = ports.ScanSucceeded
			}
			replacement := []byte(strings.Replace(string(importedLicenseCatalog), "sample", "replacement", 1))
			var want string
			replace := func() {
				if _, err := f.svc.ImportSBOMFile(f.ctx, "operator", f.eng.TenantID, f.eng.ID, "replacement.cdx.json", replacement); err != nil {
					t.Error(err)
				}
				data, err := f.results.LatestResult(f.ctx, f.eng.ID)
				if err != nil {
					t.Error(err)
				}
				want = string(data)
			}
			if tc.before {
				f.race.beforeRead = replace
			} else {
				f.race.afterRead = replace
			}
			if done := f.deliver(t, job.ID, delivery{interrupt: tc.first}); done.Status != wantStatus {
				t.Fatalf("delivery = %s (%q)", done.Status, done.Error)
			}
			data, err := f.results.LatestResult(f.ctx, f.eng.ID)
			if err != nil || want == "" || string(data) != want {
				t.Fatalf("delivery replaced the newer imported result, err=%v", err)
			}
		})
	}
}

func TestImportedLicenseResumeKeepsNewerCachedResult(t *testing.T) {
	f := newImportedLicenseFixture(t)
	job := f.start(t)
	f.deliver(t, job.ID, delivery{interrupt: true})
	// A CI import does not take the assessment's scan slot, so it can land while
	// the license job waits for redelivery.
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

func TestImportedResumeSkipsOtherModes(t *testing.T) {
	f := newImportedLicenseFixture(t)
	job := f.start(t)
	f.deliver(t, job.ID, delivery{interrupt: true})
	f.sealedRun(t, job.ID)
	for _, mode := range []string{ScanModeFull, ScanModeVulnerabilities, ""} {
		resumed, err := f.svc.resumeSealedAssessmentScanRun(f.ctx, importedLicenseRecovery, f.eng.ID, shared.ID(job.ID), job.StartedAt, ports.AcquireRequest{Kind: ports.TargetUpload}, &ScanResult{ScanMode: mode}, "")
		if resumed || err != nil {
			t.Errorf("mode %q: resume = %v, %v, want normal persistence", mode, resumed, err)
		}
	}
}

// A sealed import outside license mode gets the generic sealed-run action, never
// the license-specific one.
func TestStrandedImportOutsideLicenseModeNamesGenericRecovery(t *testing.T) {
	for _, tc := range []struct {
		name  string
		mixed bool
		sweep bool
	}{
		{name: "sweep sca", sweep: true},
		{name: "sweep full", mixed: true, sweep: true},
		{name: "dead-letter sca"},
		{name: "dead-letter full", mixed: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newImportedLicenseFixture(t)
			job := f.start(t)
			f.deliver(t, job.ID, delivery{interrupt: true})
			f.runs.run = func(run *scanrun.ScanRun) {
				run.Lanes = []scanrun.Lane{{
					LaneKey: "sca", Producer: "sca", SealedAt: run.SealedAt,
					EngineOutcomes: []scanrun.EngineOutcome{{Engine: "sca", Required: true}},
				}}
				if tc.mixed {
					run.Lanes = append(run.Lanes, scanrun.Lane{LaneKey: "license", Producer: "license", SealedAt: run.SealedAt})
				}
			}
			if tc.sweep {
				f.svc.clock = fakeClock{t: time.Unix(10000, 0).UTC()}
				f.svc.SetRunLock(memory.NewRunLock())
				if n, err := f.svc.SweepStaleScans(context.Background(), 5*time.Minute); n != 1 || err != nil {
					t.Fatalf("sweep = %d, %v, want 1 reclaimed", n, err)
				}
			} else {
				payload, err := json.Marshal(scaJobPayload{TenantID: strPtr(f.eng.TenantID.String()), EngagementID: f.eng.ID.String(), Job: job})
				if err != nil {
					t.Fatal(err)
				}
				if err := f.svc.FailStrandedScanJob(f.ctx, payload, errors.New("retry limit reached")); err != nil {
					t.Fatal(err)
				}
			}
			failed, err := f.jobs.GetJob(f.ctx, job.ID)
			if err != nil || failed.Status != ports.ScanFailed || failed.Error != strandedScanReasonSealedScanRun {
				t.Fatalf("job = %s (%q), err=%v, want failed with %q", failed.Status, failed.Error, err, strandedScanReasonSealedScanRun)
			}
		})
	}
}

type delayedTerminalSave struct {
	*failingTerminalSave
	svc *Service
}

func (s delayedTerminalSave) Save(ctx context.Context, job ports.ScanJob) error {
	err := s.failingTerminalSave.Save(ctx, job)
	if errors.Is(err, errTerminalJobSave) {
		s.svc.clock = fakeClock{t: s.svc.clock.Now().Add(5 * time.Second)}
		// PostgreSQL gives a failed transaction a separate rollback deadline.
		aftercommit.OnRollback(ctx, func(context.Context) {
			s.svc.clock = fakeClock{t: s.svc.clock.Now().Add(5 * time.Second)}
		})
	}
	return err
}

func (s delayedTerminalSave) GetJob(ctx context.Context, id string) (ports.ScanJob, error) {
	job, err := s.failingTerminalSave.GetJob(ctx, id)
	if errors.Is(err, errTransientJobRead) {
		s.svc.clock = fakeClock{t: s.svc.clock.Now().Add(5 * time.Second)}
	}
	return job, err
}

type unreadableLicenseSeal struct {
	unreadableLicenseRun
}

func (s unreadableLicenseSeal) NativeScanRunSealedAt(context.Context, shared.ID, string) (time.Time, error) {
	return time.Time{}, context.DeadlineExceeded
}

type delayedLicenseRelease struct{ svc *Service }

func (l delayedLicenseRelease) TryLock(context.Context, string) (func(), bool, error) {
	return func() { l.svc.clock = fakeClock{t: l.svc.clock.Now().Add(5 * time.Second)} }, true, nil
}

func TestImportedLicenseCompletionProtectsQueueBackoff(t *testing.T) {
	for _, slow := range []bool{false, true} {
		t.Run(fmt.Sprintf("slow=%t", slow), func(t *testing.T) {
			f := newImportedLicenseFixture(t)
			f.svc.SetRunLock(memory.NewRunLock())
			f.svc.timeout = 10 * time.Minute
			f.svc.SetProjectAnalysisCompletionTimeout(5 * time.Second)
			f.maxAttempts = 1
			job := f.start(t)
			seal := job.StartedAt.Add(21 * time.Minute)
			f.svc.clock = fakeClock{t: seal}
			store := &failingTerminalSave{ScanJobStore: f.jobs, saves: 1, readFails: slow}
			f.svc.jobs = store
			if slow {
				f.svc.jobs = delayedTerminalSave{store, f.svc}
				f.svc.SetScanRunObserver(delayedPublication{f.svc})
				f.svc.SetRunLock(delayedLicenseRelease{f.svc})
			}
			f.deliver(t, job.ID, delivery{})
			f.svc.SetRunLock(memory.NewRunLock())
			ready := f.svc.clock.Now().Add(10 * time.Second)
			if slow && !ready.Equal(seal.Add(40*time.Second)) {
				t.Fatalf("retry ready after %v, want 40s", ready.Sub(seal))
			}
			f.svc.clock = fakeClock{t: ready}
			unreadable := unreadableLicenseRun{f.runs, errTransientJobRead}
			f.svc.SetScanRunProvenance(unreadableLicenseSeal{unreadable}, f.tx)
			if n, err := f.svc.SweepStaleScans(context.Background(), 15*time.Minute); n != 0 || !errors.Is(err, context.DeadlineExceeded) {
				t.Fatalf("inconclusive seal read = %d, %v, want no reclamation and the read error", n, err)
			}
			f.svc.SetScanRunProvenance(unreadable, f.tx)
			if n, err := f.svc.SweepStaleScans(context.Background(), 15*time.Minute); n != 0 || !errors.Is(err, errTransientJobRead) {
				t.Fatalf("unreadable run during queue backoff = %d, %v, want no reclamation and the read error", n, err)
			}
			f.svc.SetScanRunProvenance(f.runs, f.tx)
			if n, err := f.svc.SweepStaleScans(context.Background(), 15*time.Minute); err != nil || n != 0 {
				t.Fatalf("sweep while awaiting the worker poll = %d, %v", n, err)
			}
			if done := f.deliver(t, job.ID, delivery{}); done.Status != ports.ScanSucceeded {
				t.Fatalf("redelivery = %s (%q)", done.Status, done.Error)
			}
		})
	}
}

type delayedPublication struct{ svc *Service }

func (p delayedPublication) AssessmentScanRunSealed(context.Context, shared.ID, shared.ID, shared.ID) error {
	p.svc.clock = fakeClock{t: p.svc.clock.Now().Add(10 * time.Second)}
	return nil
}

func TestImportedLicenseCompletionChargesReadbackAtDeadline(t *testing.T) {
	f := newImportedLicenseFixture(t)
	f.svc.timeout = 10 * time.Minute
	f.svc.SetProjectAnalysisCompletionTimeout(5 * time.Second)
	job := f.start(t)
	f.deliver(t, job.ID, delivery{interrupt: true})
	f.maxAttempts = 1
	f.svc.clock = fakeClock{t: job.StartedAt.Add(10*time.Minute - 10*time.Second)}
	f.svc.jobs = delayedTerminalSave{&failingTerminalSave{ScanJobStore: f.jobs, saves: 1, readFails: true}, f.svc}
	f.deliver(t, job.ID, delivery{})
	if stats, err := f.queue.Stats(f.ctx, ScanJobKind); err != nil || stats.Failed != 1 || stats.Queued != 0 {
		t.Fatalf("write, rollback and readback used the remaining budget: queue %+v, err=%v", stats, err)
	}
}

func TestSweepStaleScansAllowsReleaseOfLastImportedLicenseRetry(t *testing.T) {
	f := newImportedLicenseFixture(t)
	f.svc.timeout = 10 * time.Minute
	f.svc.SetProjectAnalysisCompletionTimeout(5 * time.Second)
	job := f.start(t)
	f.deliver(t, job.ID, delivery{interrupt: true})

	// A redelivery can still request a retry just before the original job's deadline.
	f.svc.clock = fakeClock{t: job.StartedAt.Add(10*time.Minute + 5*time.Second - time.Nanosecond)}
	f.svc.jobs = &failingTerminalSave{ScanJobStore: f.jobs, saves: 1}
	f.svc.SetRunLock(delayedLicenseRelease{f.svc})
	f.maxAttempts = 1
	f.deliver(t, job.ID, delivery{})
	if stats, err := f.queue.Stats(f.ctx, ScanJobKind); err != nil || stats.Queued != 1 {
		t.Fatalf("last retry: queue %+v, err=%v", stats, err)
	}

	f.svc.SetRunLock(memory.NewRunLock())
	f.svc.clock = fakeClock{t: f.svc.clock.Now().Add(11 * time.Second)}
	if n, err := f.svc.SweepStaleScans(context.Background(), 5*time.Minute); n != 0 || err != nil {
		t.Fatalf("sweep before final poll = %d, %v", n, err)
	}
	f.svc.clock = fakeClock{t: job.StartedAt.Add(10*time.Minute + 21*time.Second)}
	if n, err := f.svc.SweepStaleScans(context.Background(), 5*time.Minute); n != 1 || err != nil {
		t.Fatalf("sweep after final poll = %d, %v, want one stranded job reclaimed", n, err)
	}
}

func TestSweepStaleScansProtectsUnsealedLicenseRetry(t *testing.T) {
	for _, state := range []string{"retry", "dispatch only", "expired", "completed", "missing", "retry without provenance", "expired without provenance", "dead letter without provenance"} {
		t.Run(state, func(t *testing.T) {
			f := newImportedLicenseFixture(t)
			if strings.HasSuffix(state, "without provenance") {
				f.svc.SetScanRunProvenance(nil, nil)
			}
			f.svc.SetRunLock(memory.NewRunLock())
			f.svc.timeout = 10 * time.Minute
			f.svc.SetProjectAnalysisCompletionTimeout(10 * time.Minute)
			f.maxAttempts = 1
			job := f.start(t)
			// The worker sweeps with the leased completer and no enqueue service.
			f.svc.SetQueue(nil)
			f.svc.clock = fakeClock{t: job.StartedAt.Add(16 * time.Minute)}
			f.svc.jobs = &flakyJobs{ScanJobStore: f.jobs, fail: 1, err: errTransientJobRead}
			if got := f.deliver(t, job.ID, delivery{}); got.Status != ports.ScanRunning {
				t.Fatalf("temporary first read left job %s (%q)", got.Status, got.Error)
			}
			if stats, err := f.queue.Stats(f.ctx, ScanJobKind); err != nil || stats.Queued != 1 {
				t.Fatalf("first read: queue %+v, err=%v", stats, err)
			}
			f.svc.clock = fakeClock{t: f.svc.clock.Now().Add(10 * time.Second)}
			want := 1
			switch state {
			case "retry", "retry without provenance":
				want = 0
			case "dispatch only":
				f.svc.SetAtomicCompletion(nil, nil)
				f.svc.SetQueue(f.queue)
				want = 0
			case "expired", "expired without provenance":
				f.svc.clock = fakeClock{t: job.StartedAt.Add(20*time.Minute + 16*time.Second)}
			case "dead letter without provenance":
				f.svc.jobs = &flakyJobs{ScanJobStore: f.jobs, fail: 1, err: shared.ErrValidation}
				f.deliver(t, job.ID, delivery{})
				if stats, err := f.queue.Stats(f.ctx, ScanJobKind); err != nil || stats.Failed != 1 {
					t.Fatalf("dead letter: queue %+v, err=%v", stats, err)
				}
			case "completed":
				if err := f.queue.Invalidate(f.ctx, ports.ImportedLicenseQueueID(job.ID)); err != nil {
					t.Fatal(err)
				}
			case "missing":
				f.svc.SetAtomicCompletion(f.tx, memory.NewJobQueue(&sequenceIDs{}, time.Now))
			}
			if n, err := f.svc.SweepStaleScans(context.Background(), 15*time.Minute); n != want || err != nil {
				t.Fatalf("sweep = %d, %v, want %d reclaimed", n, err, want)
			}
			if state == "retry" || state == "retry without provenance" {
				if done := f.deliver(t, job.ID, delivery{}); done.Status != ports.ScanSucceeded {
					t.Fatalf("redelivery = %s (%q)", done.Status, done.Error)
				}
			}
		})
	}
}

func TestSweepStaleScansBoundsDeliveryWithoutProvenance(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newImportedLicenseFixture(t)
		f.svc.SetScanRunProvenance(nil, nil)
		f.svc.timeout = 10 * time.Minute
		f.svc.SetProjectAnalysisCompletionTimeout(10 * time.Minute)
		f.svc.SetRunLock(memory.NewRunLock())
		job := f.start(t)
		f.svc.SetAtomicCompletion(f.tx, stalledDeliveryStatus{f.queue})
		f.svc.clock = fakeClock{t: job.StartedAt.Add(16 * time.Minute)}
		ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
		defer cancel()
		start := time.Now()
		if n, err := f.svc.SweepStaleScans(ctx, 15*time.Minute); n != 0 || !errors.Is(err, context.DeadlineExceeded) || time.Since(start) != time.Second {
			t.Fatalf("queue status without provenance reclaimed %d after %v, err=%v", n, time.Since(start), err)
		}
	})
}

func TestSweepStaleScansPreservesImportedLicenseRetry(t *testing.T) {
	for _, delay := range []time.Duration{16 * time.Minute, 21 * time.Minute} {
		t.Run(delay.String(), func(t *testing.T) {
			f := newImportedLicenseFixture(t)
			f.svc.SetRunLock(memory.NewRunLock())
			f.svc.timeout = 10 * time.Minute
			f.svc.SetProjectAnalysisCompletionTimeout(10 * time.Minute)
			f.maxAttempts = 1
			job := f.start(t)
			baseline := f.scanEvidenceLinks()
			f.svc.clock = fakeClock{t: job.StartedAt.Add(delay)}
			f.svc.jobs = &failingTerminalSave{ScanJobStore: f.jobs, saves: 1}
			f.deliver(t, job.ID, delivery{})
			if stats, err := f.queue.Stats(f.ctx, ScanJobKind); err != nil || stats.Queued != 1 {
				t.Fatalf("unconfirmed terminal write: queue %+v, err=%v", stats, err)
			}

			f.svc.clock = fakeClock{t: job.StartedAt.Add(delay + 10*time.Second)}
			if n, err := f.svc.SweepStaleScans(context.Background(), 15*time.Minute); n != 0 || err != nil {
				t.Fatalf("sweep during backoff = %d, %v, want the delivery left for retry", n, err)
			}
			f.svc.SetScanRunProvenance(unreadableLicenseRun{f.runs, errTransientJobRead}, f.tx)
			if n, err := f.svc.SweepStaleScans(context.Background(), 15*time.Minute); n != 0 || !errors.Is(err, errTransientJobRead) {
				t.Fatalf("sweep with unreadable run = %d, %v, want the read error and no reclamation", n, err)
			}
			f.svc.SetScanRunProvenance(f.runs, f.tx)
			if done := f.deliver(t, job.ID, delivery{}); done.Status != ports.ScanSucceeded || f.scanEvidenceLinks() != baseline+1 {
				t.Fatalf("redelivery = %s (%q), evidence links = %d", done.Status, done.Error, f.scanEvidenceLinks())
			}
		})
	}
}

func TestSweepStaleScansReclaimsStrandedImports(t *testing.T) {
	for _, tc := range []struct {
		name    string
		sealed  bool
		age     time.Duration
		delay   time.Duration
		readErr error
		full    bool
	}{
		{name: "unsealed past stale cutoff", age: 16 * time.Minute},
		{name: "sealed at recovery deadline", sealed: true, age: 20*time.Minute + 31*time.Second},
		{name: "delayed seal at recovery deadline", sealed: true, age: 41*time.Minute + 31*time.Second, delay: 21 * time.Minute},
		{name: "invalid stored record", sealed: true, age: 21 * time.Minute, readErr: shared.ErrValidation},
		{name: "outage at fallback deadline", sealed: true, age: 30 * time.Minute, readErr: errTransientJobRead},
		{name: "missing seal during outage", age: 30 * time.Minute, readErr: errTransientJobRead},
		{name: "late seal expired during outage", sealed: true, age: 41*time.Minute + 31*time.Second, delay: 21 * time.Minute, readErr: errTransientJobRead},
		{name: "other import during outage", full: true, age: 16 * time.Minute, readErr: errTransientJobRead},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newImportedLicenseFixture(t)
			f.svc.SetRunLock(memory.NewRunLock())
			f.svc.timeout = 10 * time.Minute
			f.svc.SetProjectAnalysisCompletionTimeout(10 * time.Minute)
			job := f.start(t)
			if tc.sealed {
				f.svc.clock = fakeClock{t: job.StartedAt.Add(tc.delay)}
				f.deliver(t, job.ID, delivery{interrupt: true})
				f.svc.clock = fakeClock{t: job.StartedAt.Add(tc.delay + time.Minute)}
				f.maxAttempts = 1
				f.svc.jobs = &failingTerminalSave{ScanJobStore: f.jobs, saves: 1, failure: shared.ErrValidation}
				f.deliver(t, job.ID, delivery{})
			} else {
				claimed, err := f.queue.Claim(f.ctx, time.Minute, ScanJobKind)
				if err != nil || claimed == nil {
					t.Fatalf("claim = %v, err=%v", claimed, err)
				}
				if err := f.queue.Deadletter(f.ctx, claimed.ID, claimed.Fence); err != nil {
					t.Fatal(err)
				}
			}
			if stats, err := f.queue.Stats(f.ctx, ScanJobKind); err != nil || stats.Failed != 1 {
				t.Fatalf("stranded job: queue %+v, err=%v", stats, err)
			}
			f.svc.clock = fakeClock{t: job.StartedAt.Add(tc.age)}
			if tc.full {
				job.EngineOutcomes = f.svc.engineOutcomePlan(ScanOptions{Mode: ScanModeFull}, true, false)
				if err := f.jobs.Save(f.ctx, job); err != nil {
					t.Fatal(err)
				}
			}
			if tc.readErr != nil {
				f.svc.SetScanRunProvenance(unreadableLicenseRun{f.runs, tc.readErr}, f.tx)
			}
			if n, err := f.svc.SweepStaleScans(context.Background(), 15*time.Minute); n != 1 || err != nil {
				t.Fatalf("sweep = %d, %v, want one stranded job reclaimed", n, err)
			}
		})
	}
}

func TestSweepStaleScansNamesSealedImportedRunRecovery(t *testing.T) {
	f := newImportedLicenseFixture(t)
	job := f.start(t)
	f.deliver(t, job.ID, delivery{interrupt: true})
	sweeper := NewService(f.engagements, nil, nil, nil, f.jobs, f.runs, nil, &sequenceIDs{}, ports.Provenance{}, fakeClock{t: time.Unix(10000, 0).UTC()}, &fakeAudit{}, shared.SeverityHigh, 0, nil, nil, nil, nil, nil, fakeLic{}, nil)
	sweeper.SetScanRunProvenance(f.runs, f.tx)
	sweeper.SetRunLock(memory.NewRunLock())
	if n, err := sweeper.SweepStaleScans(context.Background(), 5*time.Minute); n != 1 || err != nil {
		t.Fatalf("sweep = %d, %v; want 1 reclaimed", n, err)
	}
	swept, err := f.jobs.GetJob(f.ctx, job.ID)
	if err != nil || swept.Status != ports.ScanFailed || swept.Error != strandedScanReasonSealedRun {
		t.Fatalf("swept job = %+v, err=%v; want the sealed-run recovery reason", swept, err)
	}
}

// When the worker exhausts its retries after the native run was sealed, the
// dead-letter hook keeps the documented recovery action, not the last error.
func TestDeadLetteredScanNamesSealedImportedRunRecovery(t *testing.T) {
	f := newImportedLicenseFixture(t)
	job := f.start(t)
	if got := f.deliver(t, job.ID, delivery{interrupt: true}); got.Status != ports.ScanRunning {
		t.Fatalf("interrupted job = %s, want running", got.Status)
	}
	f.sealedRun(t, job.ID)
	payload, err := json.Marshal(scaJobPayload{TenantID: strPtr(f.eng.TenantID.String()), EngagementID: f.eng.ID.String(), Job: job})
	if err != nil {
		t.Fatal(err)
	}
	if err := f.svc.FailStrandedScanJob(f.ctx, payload, errors.New("scan job dead-lettered after exhausting retries")); err != nil {
		t.Fatalf("FailStrandedScanJob: %v", err)
	}
	failed, err := f.jobs.GetJob(f.ctx, job.ID)
	if err != nil || failed.Status != ports.ScanFailed || failed.Stage != "dead-letter" || failed.Error != strandedScanReasonSealedRun {
		t.Fatalf("dead-lettered job = %+v, err=%v; want the sealed-run recovery reason", failed, err)
	}
	if projected := f.observer.projected(); len(projected) != 1 {
		t.Fatalf("dead-letter projected the run again: %v", projected)
	}
}

// Without a sealed run the dead-letter hook keeps the delivery error.
func TestDeadLetteredScanWithoutSealedRunKeepsCause(t *testing.T) {
	f := newImportedLicenseFixture(t)
	job := f.start(t)
	payload, err := json.Marshal(scaJobPayload{TenantID: strPtr(f.eng.TenantID.String()), EngagementID: f.eng.ID.String(), Job: job})
	if err != nil {
		t.Fatal(err)
	}
	if err := f.svc.FailStrandedScanJob(f.ctx, payload, errors.New("acquire failed")); err != nil {
		t.Fatalf("FailStrandedScanJob: %v", err)
	}
	failed, err := f.jobs.GetJob(f.ctx, job.ID)
	if err != nil || failed.Status != ports.ScanFailed || failed.Error != "acquire failed" {
		t.Fatalf("dead-lettered job = %+v, err=%v; want the delivery error", failed, err)
	}
}

// racingResults runs before() inside the conditional publication, immediately
// before the store compares and writes, to land a newer scan's writes in the
// window after the resumed delivery's freshness check.
type racingResults struct {
	*memory.ScanResultStore
	mu         sync.Mutex
	before     func()
	beforeRead func()
	afterRead  func()
	writes     int
}

func (r *racingResults) LatestResult(ctx context.Context, engagementID shared.ID) ([]byte, error) {
	if before := r.beforeRead; before != nil {
		r.beforeRead = nil
		before()
	}
	data, err := r.ScanResultStore.LatestResult(ctx, engagementID)
	if after := r.afterRead; after != nil {
		r.afterRead = nil
		after()
	}
	return data, err
}

func (r *racingResults) SaveResult(ctx context.Context, engagementID shared.ID, result []byte) error {
	r.writes++
	return r.ScanResultStore.SaveResult(ctx, engagementID, result)
}

func (r *racingResults) SaveResultIfUnchanged(ctx context.Context, admitted importedsbom.Metadata, expected []byte, expectedPresent bool, result []byte) (bool, error) {
	r.mu.Lock()
	r.writes++
	before := r.before
	r.before = nil
	r.mu.Unlock()
	if before != nil {
		before()
	}
	return r.ScanResultStore.SaveResultIfUnchanged(ctx, admitted, expected, expectedPresent, result)
}

func TestImportedLicenseResumeKeepsResultSavedAfterFreshnessCheck(t *testing.T) {
	f := newImportedLicenseFixture(t)
	job := f.start(t)
	f.deliver(t, job.ID, delivery{interrupt: true})
	f.resumeAcrossNewerResultSave(t, job.ID)
}

// resumeAcrossNewerResultSave redelivers jobID while a newer scan creates its job
// and saves its result inside the conditional publication, after the resumed
// delivery's freshness check. The newer result must survive.
func (f importedLicenseFixture) resumeAcrossNewerResultSave(t *testing.T, jobID string) {
	t.Helper()
	marker := []byte(`{"target":"newer-ci-import"}`)
	f.race.mu.Lock()
	f.race.before = func() {
		newer := ports.ScanJob{ID: "newer-ci-import", EngagementID: f.eng.ID.String(), Kind: "ci-import", Target: "ci", Status: ports.ScanRunning, StartedAt: time.Unix(400, 0).UTC()}
		if err := f.jobs.CreateRunning(f.ctx, newer); err != nil {
			t.Error(err)
		}
		if err := f.results.SaveResult(f.ctx, f.eng.ID, marker); err != nil {
			t.Error(err)
		}
	}
	f.race.mu.Unlock()
	if done := f.deliver(t, jobID, delivery{}); done.Status != ports.ScanSucceeded {
		t.Fatalf("resumed job = %s (%q), want succeeded", done.Status, done.Error)
	}
	f.race.mu.Lock()
	raced := f.race.before == nil
	f.race.mu.Unlock()
	if !raced {
		t.Fatal("the resumed delivery never reached the conditional publication")
	}
	cached, err := f.results.LatestResult(f.ctx, f.eng.ID)
	if err != nil || string(cached) != string(marker) {
		t.Fatalf("resume replaced a result saved after its freshness check: %s, err=%v", cached, err)
	}
	latest, err := f.jobs.LatestForEngagement(f.ctx, f.eng.ID)
	if err != nil || latest.ID != "newer-ci-import" {
		t.Fatalf("latest job = %q, err=%v; want newer-ci-import", latest.ID, err)
	}
}

// A store without a conditional write cannot prove freshness, so a resumed
// delivery leaves the cache alone.
type plainResults struct{ inner *memory.ScanResultStore }

func (p plainResults) SaveResult(ctx context.Context, engagementID shared.ID, result []byte) error {
	return p.inner.SaveResult(ctx, engagementID, result)
}

func (p plainResults) LatestResult(ctx context.Context, engagementID shared.ID) ([]byte, error) {
	return p.inner.LatestResult(ctx, engagementID)
}

func TestPublishScanResultSkipsResumeWithoutConditionalStore(t *testing.T) {
	ctx := shared.WithTenant(t.Context(), "tenant")
	inner := memory.NewScanResultStore()
	prior := []byte(`{"target":"prior"}`)
	if err := inner.SaveResult(ctx, "assessment", prior); err != nil {
		t.Fatal(err)
	}
	jobs := memory.NewScanJobStore()
	if err := jobs.CreateRunning(ctx, ports.ScanJob{ID: "job-1", EngagementID: "assessment", Kind: "sbom", Target: "t", Status: ports.ScanRunning, StartedAt: time.Unix(100, 0).UTC()}); err != nil {
		t.Fatal(err)
	}
	svc := &Service{results: plainResults{inner: inner}, jobs: jobs}
	svc.publishScanResult(ctx, "assessment", "job-1", &importedsbom.Metadata{EngagementID: "assessment"}, &ScanResult{}, prior, nil)
	if cached, err := inner.LatestResult(ctx, "assessment"); err != nil || string(cached) != string(prior) {
		t.Fatalf("resumed publication without a conditional store wrote %s, err=%v", cached, err)
	}
	svc.publishScanResult(ctx, "assessment", "job-1", nil, &ScanResult{}, prior, nil)
	if cached, _ := inner.LatestResult(ctx, "assessment"); string(cached) == string(prior) {
		t.Fatal("first delivery did not publish its result")
	}
}

// busyRunLock reports the run lease as held for the first busy attempts, as when a
// lease from a delivery that died after the native seal has not expired yet.
type busyRunLock struct {
	inner *memory.RunLock
	mu    sync.Mutex
	busy  int
}

func (l *busyRunLock) TryLock(ctx context.Context, runID string) (func(), bool, error) {
	l.mu.Lock()
	if l.busy > 0 {
		l.busy--
		l.mu.Unlock()
		return func() {}, false, nil
	}
	l.mu.Unlock()
	return l.inner.TryLock(ctx, runID)
}

func TestImportedLicenseResumeKeepsDeliveryWhileRunLockIsBusy(t *testing.T) {
	f := newImportedLicenseFixture(t)
	job := f.start(t)
	if got := f.deliver(t, job.ID, delivery{interrupt: true}); got.Status != ports.ScanRunning {
		t.Fatalf("interrupted job = %s, want running", got.Status)
	}
	f.sealedRun(t, job.ID)
	f.svc.SetRunLock(&busyRunLock{inner: memory.NewRunLock(), busy: 1})

	// The redelivery finds the lease held: the job is unfinished, so the delivery
	// must stay queued instead of being acknowledged.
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

	// Once the lease is released the next delivery resumes the sealed run.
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

// flakyJobs fails the next fail GetJob calls with err, as a storage backend with a
// transient outage, then reads through to the wrapped store.
type flakyJobs struct {
	*memory.ScanJobStore
	mu   sync.Mutex
	fail int
	err  error
}

func (s *flakyJobs) GetJob(ctx context.Context, id string) (ports.ScanJob, error) {
	s.mu.Lock()
	if s.fail > 0 {
		s.fail--
		s.mu.Unlock()
		return ports.ScanJob{}, s.err
	}
	s.mu.Unlock()
	return s.ScanJobStore.GetJob(ctx, id)
}

var errTransientJobRead = errors.New("scan job store temporarily unavailable")

func TestContendedScanDeliveryCompletesOnlyTerminalJobs(t *testing.T) {
	ctx := shared.WithTenant(t.Context(), "tenant")
	for _, tc := range []struct {
		name         string
		status       ports.ScanStatus
		stored       bool
		readFails    bool
		acknowledged bool
	}{
		{name: "running", status: ports.ScanRunning, stored: true},
		{name: "missing", stored: false},
		{name: "unreadable running", status: ports.ScanRunning, stored: true, readFails: true},
		{name: "unreadable succeeded", status: ports.ScanSucceeded, stored: true, readFails: true},
		{name: "succeeded", status: ports.ScanSucceeded, stored: true, acknowledged: true},
		{name: "failed", status: ports.ScanFailed, stored: true, acknowledged: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			jobs := memory.NewScanJobStore()
			if tc.stored {
				item := ports.ScanJob{ID: "job-1", EngagementID: "assessment", Kind: "sbom", Target: "t", Status: ports.ScanRunning, StartedAt: time.Unix(100, 0).UTC()}
				if err := jobs.CreateRunning(ctx, item); err != nil {
					t.Fatal(err)
				}
				if tc.status != ports.ScanRunning {
					item.Status = tc.status
					if err := jobs.Save(ctx, item); err != nil {
						t.Fatal(err)
					}
				}
			}
			var store ports.ScanJobStore = jobs
			if tc.readFails {
				store = &flakyJobs{ScanJobStore: jobs, fail: 1, err: errTransientJobRead}
			}
			err := (&Service{jobs: store}).contendedScanDelivery(ctx, "job-1")
			if tc.acknowledged && err != nil {
				t.Fatalf("contended %s job = %v, want acknowledged", tc.name, err)
			}
			if !tc.acknowledged && !errors.Is(err, ports.ErrRetryable) {
				t.Fatalf("contended %s job = %v, want ErrRetryable", tc.name, err)
			}
			// A failed read keeps its cause next to the retryable classification.
			if tc.readFails && !errors.Is(err, errTransientJobRead) {
				t.Fatalf("contended %s job = %v, want the storage error kept", tc.name, err)
			}
		})
	}
}

func TestContendedScanReadFailureAtAttemptLimitKeepsDelivery(t *testing.T) {
	f := newImportedLicenseFixture(t)
	job := f.start(t)
	if got := f.deliver(t, job.ID, delivery{interrupt: true}); got.Status != ports.ScanRunning {
		t.Fatalf("interrupted job = %s, want running", got.Status)
	}
	f.sealedRun(t, job.ID)

	// Every claim now sits at the attempt limit: any failure that consumes the
	// attempt dead-letters the delivery. The lease is held elsewhere and the one
	// status read fails transiently.
	f.maxAttempts = 1
	f.svc.clock = fakeClock{t: job.StartedAt.Add(time.Hour)}
	f.svc.SetRunLock(&busyRunLock{inner: memory.NewRunLock(), busy: 1})
	f.svc.jobs = &flakyJobs{ScanJobStore: f.jobs, fail: 1, err: errTransientJobRead}

	busy := f.deliver(t, job.ID, delivery{})
	if busy.Status != ports.ScanRunning {
		t.Fatalf("job after the failed status read = %s (%s), want running", busy.Status, busy.Error)
	}
	stats, err := f.queue.Stats(f.ctx, ScanJobKind)
	if err != nil {
		t.Fatal(err)
	}
	if stats.Failed != 0 || stats.Done != 0 || stats.Queued != 1 || stats.Claimed != 0 {
		t.Fatalf("queue after the failed status read = %+v, want the delivery queued, not dead-lettered", stats)
	}

	// The lease is released and the store reads again: one delivery, still at the
	// attempt limit, resumes the sealed run and completes.
	done := f.deliver(t, job.ID, delivery{})
	if done.Status != ports.ScanSucceeded || done.Error != "" {
		t.Fatalf("job after the lease release = %s (%s), want succeeded", done.Status, done.Error)
	}
	stats, err = f.queue.Stats(f.ctx, ScanJobKind)
	if err != nil {
		t.Fatal(err)
	}
	if stats.Done != 1 || stats.Failed != 0 || stats.Queued != 0 || stats.Claimed != 0 {
		t.Fatalf("queue after resume = %+v, want one done delivery", stats)
	}
}

// failingTerminalSave refuses the next terminal Save, as a storage error inside the
// completion transaction, then writes through. With afterWrite set, the terminal Save
// reaches the store first and the error follows it, as a transaction that fails after
// its last write and before commit. With readFails set, the read-back that follows the
// refused save fails once too.
type failingTerminalSave struct {
	*memory.ScanJobStore
	mu         sync.Mutex
	saves      int
	afterWrite bool
	readFails  bool
	armed      bool
	failure    error
}

var errTerminalJobSave = errors.New("scan job store rejected the terminal write")

func (s *failingTerminalSave) Save(ctx context.Context, job ports.ScanJob) error {
	s.mu.Lock()
	if s.saves > 0 && (job.Status == ports.ScanSucceeded || job.Status == ports.ScanFailed) {
		s.saves--
		s.armed = s.readFails
		afterWrite := s.afterWrite
		s.mu.Unlock()
		if afterWrite {
			if err := s.ScanJobStore.Save(ctx, job); err != nil {
				return err
			}
		}
		if s.failure != nil {
			return s.failure
		}
		return errTerminalJobSave
	}
	s.mu.Unlock()
	return s.ScanJobStore.Save(ctx, job)
}

func (s *failingTerminalSave) GetJob(ctx context.Context, id string) (ports.ScanJob, error) {
	s.mu.Lock()
	if s.armed {
		s.armed = false
		s.mu.Unlock()
		return ports.ScanJob{}, errTransientJobRead
	}
	s.mu.Unlock()
	return s.ScanJobStore.GetJob(ctx, id)
}

func (s *failingTerminalSave) refusedAll() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.saves == 0
}

// TestImportedLicenseCompletionKeepsDeliveryWhenTerminalWriteFails runs the atomic
// completion through the worker. A terminal write that fails inside the completion
// transaction rolls back the fenced acknowledgement with it. So does a terminal write
// that lands and is followed by a failure before commit: the stored record and the
// acknowledgement share one rollback. Whether the read-back finds the job running or
// cannot read it, the delivery must stay queued without spending its attempt, and once
// storage recovers the terminal record and the acknowledgement commit together.
func TestImportedLicenseCompletionKeepsDeliveryWhenTerminalWriteFails(t *testing.T) {
	for _, tc := range []struct {
		name       string
		afterWrite bool
		readFails  bool
	}{
		{name: "read-back running"},
		{name: "read-back unavailable", readFails: true},
		{name: "write lands then the transaction fails", afterWrite: true},
		{name: "write lands then the transaction fails, read-back unavailable", afterWrite: true, readFails: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newImportedLicenseFixture(t)
			job := f.start(t)
			if got := f.deliver(t, job.ID, delivery{interrupt: true}); got.Status != ports.ScanRunning {
				t.Fatalf("interrupted job = %s, want running", got.Status)
			}
			f.sealedRun(t, job.ID)
			links := f.scanEvidenceLinks()

			// Every claim sits at the attempt limit: a delivery that spent its attempt
			// on the failed write would be dead-lettered.
			f.maxAttempts = 1
			store := &failingTerminalSave{ScanJobStore: f.jobs, saves: 1, afterWrite: tc.afterWrite, readFails: tc.readFails}
			f.svc.jobs = store

			kept := f.deliver(t, job.ID, delivery{})
			if !store.refusedAll() {
				t.Fatal("the redelivery never attempted the terminal write")
			}
			if kept.Status != ports.ScanRunning || kept.FinishedAt != nil {
				t.Fatalf("job after the failed terminal write = %s (%s), want running with no terminal record", kept.Status, kept.Error)
			}
			stats, err := f.queue.Stats(f.ctx, ScanJobKind)
			if err != nil {
				t.Fatal(err)
			}
			if stats.Done != 0 || stats.Failed != 0 || stats.Queued != 1 || stats.Claimed != 0 {
				t.Fatalf("queue after the failed terminal write = %+v, want the delivery queued and not acknowledged", stats)
			}

			// Storage has recovered: the next delivery resumes the sealed run and
			// commits the terminal record with the fenced acknowledgement.
			done := f.deliver(t, job.ID, delivery{})
			if done.Status != ports.ScanSucceeded || done.FinishedAt == nil || done.Error != "" {
				t.Fatalf("job after storage recovered = %s (%s), want succeeded", done.Status, done.Error)
			}
			stats, err = f.queue.Stats(f.ctx, ScanJobKind)
			if err != nil {
				t.Fatal(err)
			}
			if stats.Done != 1 || stats.Failed != 0 || stats.Queued != 0 || stats.Claimed != 0 {
				t.Fatalf("queue after storage recovered = %+v, want one done delivery", stats)
			}
			if got := f.scanEvidenceLinks(); got != links {
				t.Fatalf("scan evidence links = %d after recovery, %d after the seal; want no new link", got, links)
			}
		})
	}
}

type revisedLicenseMetadata struct{}

func (revisedLicenseMetadata) Enrich(_ context.Context, components []sbom.Component) []sbom.Component {
	components[0].LicenseSource = "registry"
	return components
}

func TestImportedLicenseReplayPreservesOriginalFacts(t *testing.T) {
	for _, tc := range []struct {
		name       string
		beforeSeal bool
		nativeOnly bool
		change     func(*Service, []ports.LicenseFinding)
	}{
		{"identical", false, false, nil},
		{"denied component", false, false, func(_ *Service, facts []ports.LicenseFinding) {
			facts[0].Components[0] = "replacement"
		}},
		{"changed verdict before native seal", true, false, func(_ *Service, facts []ports.LicenseFinding) {
			facts[1].Verdict = ports.LicenseWarn
		}},
		{"enrichment in native evidence", false, true, func(s *Service, _ []ports.LicenseFinding) {
			s.licEnricher = revisedLicenseMetadata{}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newImportedLicenseFixture(t)
			repo := memory.NewFindingRepository()
			f.svc.findings = repo
			facts := []ports.LicenseFinding{
				{License: "MIT", Verdict: ports.LicenseDeny, Components: []string{"sample"}},
				{License: "BSD-2-Clause", Verdict: ports.LicenseAllow, Components: []string{"other"}},
			}
			f.svc.licScan = staticLic{facts}
			if tc.nativeOnly {
				f.svc.evidence = nil
			}
			if tc.beforeSeal {
				f.svc.SetScanRunProvenance(unreadableLicenseRun{f.runs, errors.New("temporary read outage")}, f.tx)
			}
			job := f.start(t)
			if got := f.deliver(t, job.ID, delivery{interrupt: !tc.beforeSeal}); got.Status != ports.ScanRunning {
				t.Fatalf("interrupted job = %s (%s)", got.Status, got.Error)
			}
			f.svc.SetScanRunProvenance(f.runs, f.tx)
			var reviewed finding.Finding
			if !tc.beforeSeal {
				row, err := repo.GetByEngagementAndDedupKey(f.ctx, f.eng.ID, "license:MIT")
				if err != nil {
					t.Fatal(err)
				}
				reviewed, err = repo.UpdateStatus(f.ctx, f.eng.ID, row.ID, finding.StatusConfirmed, row.Version)
				if err != nil {
					t.Fatal(err)
				}
			}
			links, writes, projections := f.scanEvidenceLinks(), f.race.writes, len(f.observer.projected())
			_, before := f.scans.counts()
			f.svc.clock = fakeClock{t: time.Unix(5000, 0).UTC()}
			if tc.change != nil {
				tc.change(f.svc, facts)
			}
			done := f.deliver(t, job.ID, delivery{})
			if tc.change == nil {
				if done.Status != ports.ScanSucceeded {
					t.Fatalf("identical replay = %s (%s)", done.Status, done.Error)
				}
			} else {
				if done.Status != ports.ScanFailed || !strings.Contains(done.Error, "start a new license scan") {
					t.Fatalf("changed replay = %s (%s), want refusal", done.Status, done.Error)
				}
				if _, after := f.scans.counts(); !maps.Equal(before, after) || f.race.writes != writes || len(f.observer.projected()) != projections {
					t.Fatalf("refused delivery republished inventory %v -> %v, cache writes %d -> %d, projections %v", before, after, writes, f.race.writes, f.observer.projected())
				}
			}
			if f.scanEvidenceLinks() != links {
				t.Fatal("added another scan evidence link")
			}
			row, err := repo.GetByEngagementAndDedupKey(f.ctx, f.eng.ID, "license:MIT")
			if tc.beforeSeal {
				if !errors.Is(err, shared.ErrNotFound) {
					t.Fatalf("unpublished license row returned %v", err)
				}
			} else if err != nil || row.Description != reviewed.Description || row.Version != reviewed.Version || row.Status != reviewed.Status {
				t.Fatalf("reviewed license changed to %q v%d %s (%v)", row.Description, row.Version, row.Status, err)
			}
		})
	}
}

type inlineLicenseLock struct {
	admitted func()
	released chan struct{}
}

func (l inlineLicenseLock) TryLock(context.Context, string) (func(), bool, error) {
	l.admitted()
	return func() { close(l.released) }, true, nil
}

func TestImportedLicenseInlineReadFailure(t *testing.T) {
	for _, step := range []string{"job", "job twice", "import", "engagement", "run", "persistence"} {
		t.Run(step, func(t *testing.T) {
			f := newImportedLicenseFixture(t)
			f.svc.SetQueue(nil)
			released := make(chan struct{})
			f.svc.SetRunLock(inlineLicenseLock{released: released, admitted: func() {
				switch step {
				case "job":
					f.svc.jobs = &flakyJobs{ScanJobStore: f.jobs, fail: 1, err: errTransientJobRead}
				case "job twice":
					f.svc.jobs = &flakyJobs{ScanJobStore: f.jobs, fail: 2, err: errTransientJobRead}
				case "import":
					f.svc.SetImportedSBOMStore(failingLicenseImport{f.svc.importedSBOM, errTransientJobRead})
				case "engagement":
					f.svc.engagements = &failingLicenseEngagement{f.engagements, 1, errTransientJobRead}
				case "run":
					f.svc.SetScanRunProvenance(unreadableLicenseRun{f.runs, errTransientJobRead}, f.tx)
				case "persistence":
					f.svc.engagements = &failingLicenseEngagement{f.engagements, 3, errTransientJobRead}
				}
			}})
			job := f.start(t)
			select {
			case <-released:
			case <-time.After(5 * time.Second):
				t.Fatal("inline job did not release its run lock")
			}
			done, err := f.jobs.GetJob(f.ctx, job.ID)
			if err != nil || done.Status != ports.ScanFailed || done.FinishedAt == nil || !strings.Contains(done.Error, errTransientJobRead.Error()) || strings.Contains(done.Error, ports.ErrRetryable.Error()) {
				t.Fatalf("inline job = %s (%q), err=%v, want the original failure recorded", done.Status, done.Error, err)
			}
		})
	}
}

func TestImportedLicenseInlineUnreadableJob(t *testing.T) {
	for _, tc := range []struct {
		name  string
		cause error
		reads int
	}{
		{"persistent", errTransientJobRead, 4},
		{"permanent", shared.ErrForbidden, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newImportedLicenseFixture(t)
			f.svc.SetQueue(nil)
			var log strings.Builder
			f.svc.SetLogger(slog.New(slog.NewTextHandler(&log, nil)))
			const failures = 100
			store := &flakyJobs{ScanJobStore: f.jobs, fail: failures, err: fmt.Errorf("private storage detail: %w", tc.cause)}
			released := make(chan struct{})
			f.svc.SetRunLock(inlineLicenseLock{released: released, admitted: func() { f.svc.jobs = store }})
			job := f.start(t)
			select {
			case <-released:
			case <-time.After(5 * time.Second):
				t.Fatal("inline job did not release its run lock")
			}
			if reads := failures - store.fail; reads != tc.reads {
				t.Errorf("job reads = %d, want %d", reads, tc.reads)
			}
			got, err := f.jobs.GetJob(f.ctx, job.ID)
			if err != nil || got.Status != ports.ScanRunning || got.Stage != job.Stage || got.Progress != job.Progress || got.FinishedAt != nil || got.Error != "" {
				t.Fatalf("unverified job was modified: %s %s %d, err=%v", got.Status, got.Stage, got.Progress, err)
			}
			if message := log.String(); !strings.Contains(message, "level=ERROR") || !strings.Contains(message, "job_id="+job.ID) || strings.Contains(message, "private storage detail") {
				t.Errorf("expected a redacted inline job error for %s", job.ID)
			}
		})
	}
}

func TestImportedLicenseLedgerOnlyPersistenceRead(t *testing.T) {
	for _, tc := range []struct {
		name  string
		cause error
		retry bool
	}{
		{"temporary", errTransientJobRead, true},
		{"missing", shared.ErrNotFound, false},
		{"invalid", shared.ErrValidation, false},
		{"denied", shared.ErrForbidden, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newImportedLicenseFixture(t)
			job := f.start(t)
			f.maxAttempts = 1
			baseline := f.scanEvidenceLinks()
			f.svc.SetScanRunProvenance(unreadableLicenseRun{f.runs, errTransientJobRead}, f.tx)
			f.deliver(t, job.ID, delivery{})
			f.svc.SetScanRunProvenance(f.runs, f.tx)
			f.svc.engagements = &failingLicenseEngagement{f.engagements, 3, tc.cause}
			got := f.deliver(t, job.ID, delivery{})
			stats, err := f.queue.Stats(f.ctx, ScanJobKind)
			if err != nil || len(f.observer.projected()) != 0 || f.scanEvidenceLinks() != baseline+1 {
				t.Fatalf("unexpected projection or ledger change, queue err=%v", err)
			}
			if !tc.retry {
				if got.Status != ports.ScanFailed || stats.Done != 1 {
					t.Fatalf("permanent failure job = %s, stats=%+v", got.Status, stats)
				}
				return
			}
			if got.Status != ports.ScanRunning || stats.Queued != 1 {
				t.Fatalf("transient error job = %s (%q), stats=%+v, err=%v", got.Status, got.Error, stats, err)
			}
			done := f.deliver(t, job.ID, delivery{})
			if done.Status != ports.ScanSucceeded || f.scanEvidenceLinks() != baseline+1 || len(f.observer.projected()) != 1 {
				t.Fatalf("recovered job = %s (%q), want one publication and no duplicate evidence", done.Status, done.Error)
			}
		})
	}
}

func TestImportedLicenseInlineReadFailureKeepsTerminalJob(t *testing.T) {
	f := newImportedLicenseFixture(t)
	job := f.start(t)
	if done := f.deliver(t, job.ID, delivery{}); done.Status != ports.ScanSucceeded {
		t.Fatalf("first job = %s (%q)", done.Status, done.Error)
	}
	f.svc.SetQueue(nil)
	f.svc.jobs = &flakyJobs{ScanJobStore: f.jobs, fail: 2, err: errTransientJobRead}
	if err := f.svc.runScanJob(f.ctx, "operator", f.eng.ID, job.StartedAt, ports.AcquireRequest{}, ScanOptions{Mode: ScanModeLicenses}, job); err != nil {
		t.Fatal(err)
	}
	done, err := f.jobs.GetJob(f.ctx, job.ID)
	if err != nil || done.Status != ports.ScanSucceeded || len(f.observer.projected()) != 1 {
		t.Fatalf("prior terminal job = %s (%q), err=%v", done.Status, done.Error, err)
	}
}
