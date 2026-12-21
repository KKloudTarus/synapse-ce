package sca

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/sbom"
	"github.com/KKloudTarus/synapse-ce/internal/domain/scanrun"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/persistence/memory"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

type interruptedImportAdmission struct {
	ports.ScanRepository
	check func(context.Context)
}

func (a interruptedImportAdmission) AdmitInventory(ctx context.Context, _ shared.ID, _ string, _ time.Time) (sbom.InventoryAdmission, error) {
	a.check(ctx)
	return sbom.InventoryAdmission{}, errTransientJobRead
}

func TestDispatchOnlyImportAdmissionWithoutSnapshots(t *testing.T) {
	f := newImportedLicenseFixture(t)
	f.svc.SetAtomicCompletion(nil, nil)
	f.svc.SetScanRunProvenance(nil, nil)
	f.svc.SetScanRunObserver(nil)
	// The API has a tenant runner even when it does not execute jobs.
	f.svc.SetScanAdmissionTransactions(f.tx)
	f.svc.scans = interruptedImportAdmission{f.scans, func(txCtx context.Context) {
		if got, err := f.jobs.LatestForEngagement(txCtx, f.eng.ID); err != nil || got.Status != ports.ScanRunning {
			t.Fatalf("missing admission reservation: %s, %v", got.Status, err)
		}
		if got, err := f.jobs.LatestForEngagement(f.ctx, f.eng.ID); !errors.Is(err, shared.ErrNotFound) {
			t.Errorf("slot visible outside interrupted admission: %s, %v", got.Status, err)
		}
	}}
	if _, err := f.svc.StartScanWithOptions(f.ctx, "operator", f.eng.ID, ports.AcquireRequest{}, ScanOptions{Mode: ScanModeLicenses}); !errors.Is(err, errTransientJobRead) {
		t.Fatalf("interrupting admission = %v", err)
	}
	if got, err := f.jobs.LatestForEngagement(f.ctx, f.eng.ID); !errors.Is(err, shared.ErrNotFound) {
		t.Fatalf("interrupted admission persisted %s: %v", got.Status, err)
	}
	if stats, err := f.queue.Stats(f.ctx, ScanJobKind); err != nil || stats.Queued != 0 {
		t.Fatalf("queue after interrupted admission = %+v, %v", stats, err)
	}
	if f.svc.runProvenance != nil || f.svc.leasedCompleter != nil {
		t.Fatal("dispatch-only admission enabled native writing or claim completion")
	}
}

func TestSnapshotDisabledOwnerSweepsWorkerSeal(t *testing.T) {
	for _, tc := range []struct {
		name      string
		delay     time.Duration
		control   bool
		expired   bool
		readError bool
	}{
		{name: "API during backoff", delay: 21 * time.Minute},
		{name: "API after expiry", delay: 21 * time.Minute, expired: true},
		{name: "control during backoff", delay: 16 * time.Minute, control: true},
		{name: "control after expiry with unreadable lanes", delay: 21 * time.Minute, control: true, expired: true, readError: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newImportedLicenseFixture(t)
			lock := memory.NewRunLock()
			f.svc.SetRunLock(lock)
			f.svc.timeout = 10 * time.Minute
			f.svc.SetProjectAnalysisCompletionTimeout(10 * time.Minute)
			f.maxAttempts = 1
			job := f.start(t)
			f.svc.clock = fakeClock{t: job.StartedAt.Add(tc.delay)}
			f.svc.jobs = &failingTerminalSave{ScanJobStore: f.jobs, saves: 1}
			if got := f.deliver(t, job.ID, delivery{}); got.Status != ports.ScanRunning {
				t.Fatalf("first delivery = %s (%s)", got.Status, got.Error)
			}
			sealed, proof := f.sealedRun(t, job.ID)
			now := job.StartedAt.Add(tc.delay + 10*time.Second)
			want := 0
			if tc.expired {
				now = job.StartedAt.Add(tc.delay + 20*time.Minute + 31*time.Second)
				want = 1
			}
			// The maintenance owner shares the history store but has no snapshot writer.
			owner := NewService(f.engagements, nil, nil, nil, f.jobs, f.runs, nil, &sequenceIDs{}, ports.Provenance{}, fakeClock{t: now}, &fakeAudit{}, shared.SeverityHigh, 10*time.Minute, nil, nil, nil, nil, nil, nil, nil)
			if tc.control {
				// A proven seal does not need the status of an unsealed delivery.
				owner.SetAtomicCompletion(f.tx, stalledDeliveryStatus{f.queue})
			} else {
				owner.SetQueue(f.queue)
			}
			if tc.readError {
				owner.runs = unreadableLicenseRun{f.runs, errTransientJobRead}
			}
			owner.SetRunLock(lock)
			if n, err := owner.SweepStaleScans(context.Background(), 15*time.Minute); n != want || err != nil {
				t.Fatalf("split owner reclaimed %d, want %d, err=%v", n, want, err)
			}
			if !tc.expired {
				if got := f.deliver(t, job.ID, delivery{}); got.Status != ports.ScanSucceeded {
					t.Fatalf("redelivery = %s (%s)", got.Status, got.Error)
				}
			} else {
				reason := strandedScanReasonSealedRun
				if tc.readError {
					// A seal header alone cannot identify a license-only run.
					reason = strandedScanReasonDefault
				}
				if got, err := f.jobs.GetJob(f.ctx, job.ID); err != nil || got.Status != ports.ScanFailed || got.Error != reason {
					t.Fatalf("expired job = %s (%s), err=%v", got.Status, got.Error, err)
				}
			}
			after, afterProof := f.sealedRun(t, job.ID)
			if owner.runProvenance != nil || owner.scanRunObserver != nil || sealed.ManifestHash != after.ManifestHash || proof.ContentHash != afterProof.ContentHash {
				t.Fatal("read-only sweep changed the native run or enabled native writes")
			}
		})
	}
}

func TestDisabledSnapshotsStillWriteLegacyHistory(t *testing.T) {
	f := newImportedLicenseFixture(t)
	f.svc.SetScanAdmissionTransactions(f.tx)
	f.svc.SetScanRunProvenance(nil, nil)
	f.svc.SetScanRunObserver(nil)
	job := f.start(t)
	if got := f.deliver(t, job.ID, delivery{}); got.Status != ports.ScanSucceeded {
		t.Fatalf("legacy delivery = %s (%s)", got.Status, got.Error)
	}
	run, err := f.runs.GetScanRun(f.ctx, f.eng.TenantID, job.ID)
	if err != nil || run.Provenance != scanrun.ProvenanceLegacy {
		t.Fatalf("legacy history provenance = %s, err=%v", run.Provenance, err)
	}
}
