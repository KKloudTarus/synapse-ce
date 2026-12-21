package sca

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/sbom"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

func TestImportedLicenseRejectedStartKeepsAdmission(t *testing.T) {
	for _, mode := range []string{ScanModeLicenses, ScanModeFull} {
		t.Run(mode, func(t *testing.T) {
			f := newImportedLicenseFixture(t)
			complete := bytes.Replace(importedLicenseCatalog, []byte(`"sample"`), []byte(`"sample","version":"1.0.0"`), 1)
			if _, err := f.svc.ImportSBOMFile(f.ctx, "operator", f.eng.TenantID, f.eng.ID, "catalog.cdx.json", complete); err != nil {
				t.Fatal(err)
			}
			observer := &fakeSCAObserver{}
			f.svc.SetObserver(observer)
			job := f.start(t)
			if _, err := f.svc.StartScanWithOptions(f.ctx, "operator", f.eng.ID, ports.AcquireRequest{}, ScanOptions{Mode: mode}); !errors.Is(err, shared.ErrConflict) {
				t.Fatalf("duplicate start = %v, want conflict", err)
			}
			if stats, err := f.queue.Stats(f.ctx, ScanJobKind); err != nil || stats.Queued != 1 {
				t.Fatalf("queue after rejection = %+v, err=%v", stats, err)
			}
			if got := f.deliver(t, job.ID, delivery{interrupt: true}, delivery{}); got.Status != ports.ScanSucceeded {
				t.Fatalf("accepted job = %s (%q)", got.Status, got.Error)
			}
			n, snapshots := f.scans.counts()
			if n != 1 || len(snapshots) != 1 || len(f.scans.publications) != 2 {
				t.Fatalf("admissions=%d snapshots=%d publications=%d", n, len(snapshots), len(f.scans.publications))
			}
			for _, publication := range f.scans.publications {
				if !publication.Current || publication.Superseded || publication.Generation != 1 {
					t.Fatalf("first admission displaced: %+v", publication)
				}
			}
			data, err := f.results.LatestResult(f.ctx, f.eng.ID)
			var cached ScanResult
			if err != nil || json.Unmarshal(data, &cached) != nil || cached.ExecutionMode != ScanModeLicenses || cached.Manifest.SBOMSHA256 != hashHex(complete) {
				t.Fatalf("expected the accepted license result, got %q, err=%v", cached.ExecutionMode, err)
			}
			if calls := observer.snapshot(); len(calls) != 1 || calls[0].outcome != "success" {
				t.Fatalf("terminal outcomes = %+v", calls)
			}
		})
	}
}

type rejectedInventoryAdmission struct {
	ports.ScanRepository
	cancel context.CancelFunc
}

func (r rejectedInventoryAdmission) AdmitInventory(ctx context.Context, id shared.ID, scope string, at time.Time) (sbom.InventoryAdmission, error) {
	if r.cancel == nil {
		return sbom.InventoryAdmission{}, errTransientJobRead
	}
	admission, err := r.ScanRepository.AdmitInventory(ctx, id, scope, at)
	r.cancel()
	return admission, err
}

func TestImportedLicenseFailedAdmissionReleasesSlot(t *testing.T) {
	for _, scenario := range []string{"failure", "cancel after increment", "standalone failure", "standalone cancellation"} {
		t.Run(scenario, func(t *testing.T) {
			f := newImportedLicenseFixture(t)
			observer := &fakeSCAObserver{}
			f.svc.SetObserver(observer)
			standalone := scenario == "standalone failure" || scenario == "standalone cancellation"
			if standalone {
				f.svc.SetScanRunProvenance(nil, nil)
				f.svc.SetAtomicCompletion(nil, nil)
			}
			ctx, cancel := context.WithCancel(f.ctx)
			defer cancel()
			reject := rejectedInventoryAdmission{ScanRepository: f.scans}
			want := errTransientJobRead
			if scenario == "cancel after increment" || scenario == "standalone cancellation" {
				reject.cancel, want = cancel, context.Canceled
			}
			f.svc.scans = reject
			if _, err := f.svc.StartScanWithOptions(ctx, "operator", f.eng.ID, ports.AcquireRequest{}, ScanOptions{Mode: ScanModeLicenses}); !errors.Is(err, want) {
				t.Fatalf("admission error = %v, want %v", err, want)
			}
			if stats, err := f.queue.Stats(f.ctx, ScanJobKind); err != nil || stats.Queued != 0 {
				t.Fatalf("queue after rejected admission = %+v, err=%v", stats, err)
			}
			job, err := f.jobs.LatestForEngagement(f.ctx, f.eng.ID)
			calls := observer.snapshot()
			if standalone {
				if err != nil || job.Status != ports.ScanFailed || job.FinishedAt == nil || len(calls) != 1 || calls[0].outcome != "failed" {
					t.Fatalf("standalone cleanup = %s, err=%v, outcomes=%v", job.Status, err, calls)
				}
			} else if !errors.Is(err, shared.ErrNotFound) || len(calls) != 0 {
				t.Fatalf("rolled-back job = %s, err=%v, outcomes=%v", job.Status, err, calls)
			}
			f.svc.scans = f.scans
			f.svc.SetScanRunProvenance(f.runs, f.tx)
			f.svc.SetAtomicCompletion(f.tx, f.queue)
			next := f.start(t)
			if done := f.deliver(t, next.ID, delivery{}); done.Status != ports.ScanSucceeded {
				t.Fatalf("next job = %s (%q)", done.Status, done.Error)
			}
			if !standalone && f.scans.publications[0].Generation != 1 {
				t.Fatalf("rolled-back admission consumed generation %d", f.scans.publications[0].Generation-1)
			}
		})
	}
}
