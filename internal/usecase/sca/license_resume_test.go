package sca

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/engagement"
	"github.com/KKloudTarus/synapse-ce/internal/domain/sbom"
	"github.com/KKloudTarus/synapse-ce/internal/domain/scanrun"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/domain/vulnerability"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/persistence/memory"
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
	tx, results := memory.NewTenantTransactionRunner(), memory.NewScanResultStore()
	race := &racingResults{ScanResultStore: results}
	scans := &countingScans{ScanRepository: memory.NewScanRepository()}
	svc := NewService(engagements, nil, scans, race, jobs, runs, sealer, ids, ports.Provenance{}, clock, audit, shared.SeverityHigh, 0, nil, nil, nil, nil, nil, fakeLic{}, nil)
	svc.SetImportedSBOMStore(memory.NewImportedSBOMStore())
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
	legacy    bool // drop the admitted inventory generation, as a payload from an older binary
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
		if step.legacy || step.deferred {
			var fields map[string]json.RawMessage
			if err := json.Unmarshal(payload, &fields); err != nil {
				t.Errorf("decode payload: %v", err)
				return err
			}
			if step.legacy {
				delete(fields, "inventory_admission")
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
	t.Run("stale claim", func(t *testing.T) {
		f := newImportedLicenseFixture(t)
		job := f.start(t)
		f.deliver(t, job.ID, delivery{interrupt: true})
		done := f.deliver(t, job.ID, delivery{stale: true})
		if done.Status != ports.ScanRunning || done.FinishedAt != nil {
			t.Fatalf("stale claim published %s (%q), want running", done.Status, done.Error)
		}
	})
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
	mu     sync.Mutex
	before func()
}

func (r *racingResults) SaveResultIfUnchanged(ctx context.Context, engagementID shared.ID, expected []byte, expectedPresent bool, result []byte) (bool, error) {
	r.mu.Lock()
	before := r.before
	r.before = nil
	r.mu.Unlock()
	if before != nil {
		before()
	}
	return r.ScanResultStore.SaveResultIfUnchanged(ctx, engagementID, expected, expectedPresent, result)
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
	svc.publishScanResult(ctx, "assessment", "job-1", true, &ScanResult{})
	if cached, err := inner.LatestResult(ctx, "assessment"); err != nil || string(cached) != string(prior) {
		t.Fatalf("resumed publication without a conditional store wrote %s, err=%v", cached, err)
	}
	svc.publishScanResult(ctx, "assessment", "job-1", false, &ScanResult{})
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
