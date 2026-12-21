package sca

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/finding"
	"github.com/KKloudTarus/synapse-ce/internal/domain/importedsbom"
	"github.com/KKloudTarus/synapse-ce/internal/domain/sbom"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

func TestImportedLicenseCacheReplacesEarlierSource(t *testing.T) {
	for _, scenario := range []string{"first", "resume", "no digest", "different artifact ID", "newer job", "superseded admission", "different import", "replacement at write", "failed import cache", "metadata unavailable", "concurrent write"} {
		t.Run(scenario, func(t *testing.T) {
			f := newImportedLicenseFixture(t)
			if scenario == "superseded admission" {
				// A complete inventory reports whether a later admission displaced it.
				complete := bytes.Replace(importedLicenseCatalog, []byte(`"sample"`), []byte(`"sample","version":"1.0.0"`), 1)
				if _, err := f.svc.ImportSBOMFile(f.ctx, "operator", f.eng.TenantID, f.eng.ID, "catalog.cdx.json", complete); err != nil {
					t.Fatal(err)
				}
			}
			record, err := f.svc.importedSBOM.LatestByEngagement(f.ctx, f.eng.TenantID, f.eng.ID)
			if err != nil {
				t.Fatal(err)
			}
			doc := &sbom.SBOM{TargetRef: "source", Components: []sbom.Component{{Name: "source-package", Version: "1"}}}
			previous := ScanResult{
				Target: doc.TargetRef, SBOM: doc, Manifest: buildManifest(nil, "source", "", doc),
				Findings:     []finding.Finding{{DedupKey: "source-only", Kind: finding.KindSCA}},
				ToolVersions: map[string]string{"source-only": "1"},
			}
			if previous.Manifest.SBOMSHA256 == "" || previous.Manifest.SBOMSHA256 == record.SHA256 {
				t.Fatal("fixture needs distinct normalized component and imported file digests")
			}
			switch scenario {
			case "no digest":
				previous.Manifest.SBOMSHA256 = ""
			case "different artifact ID":
				previous.Manifest.SBOMSHA256 = record.SHA256
				previous.SBOM.ID = "earlier-upload"
			}
			prior, err := json.Marshal(previous)
			if err != nil {
				t.Fatal(err)
			}
			if err := f.results.SaveResult(f.ctx, f.eng.ID, prior); err != nil {
				t.Fatal(err)
			}
			job := f.start(t)
			var preserve []byte
			switch scenario {
			case "resume":
				if got := f.deliver(t, job.ID, delivery{interrupt: true}); got.Status != ports.ScanRunning {
					t.Fatalf("interruption = %s (%s)", got.Status, got.Error)
				}
				// The first publication may have failed or been evicted before redelivery.
				if err := f.results.SaveResult(f.ctx, f.eng.ID, prior); err != nil {
					t.Fatal(err)
				}
			case "newer job":
				newer := ports.ScanJob{ID: "newer", EngagementID: job.EngagementID, Kind: "ci-import", Target: "source", Status: ports.ScanRunning, StartedAt: job.StartedAt.Add(time.Minute)}
				if err := f.jobs.CreateRunning(f.ctx, newer); err != nil {
					t.Fatal(err)
				}
				preserve = prior
			case "superseded admission":
				if _, err := f.scans.AdmitInventory(f.ctx, f.eng.ID, sbom.InventoryScope(job.Target), job.StartedAt.Add(time.Minute)); err != nil {
					t.Fatal(err)
				}
				preserve = prior
			case "different import", "replacement at write":
				// Even a byte-identical replacement can become active before its cache write.
				replace := func() {
					record.ID = "replacement"
					if err := f.svc.importedSBOM.SaveActive(f.ctx, record); err != nil {
						t.Error(err)
					}
				}
				if scenario == "replacement at write" {
					f.race.before = replace
				} else {
					f.race.afterRead = replace
				}
				preserve = prior
			case "failed import cache":
				writer := newImportedLicenseFixture(t)
				writer.svc.ids = &sequenceIDs{next: 100}
				writer.svc.SetImportedSBOMStore(f.svc.importedSBOM)
				writer.svc.results = rejectedImportCache{f.results}
				f.race.before = func() {
					data := bytes.Replace(importedLicenseCatalog, []byte("sample"), []byte("replacement"), 1)
					_, err := writer.svc.ImportSBOMFile(f.ctx, "operator", f.eng.TenantID, f.eng.ID, "replacement.cdx.json", data)
					if !errors.Is(err, errTransientJobRead) {
						t.Errorf("import cache rejection = %v", err)
					}
					active, err := f.svc.importedSBOM.LatestByEngagement(f.ctx, f.eng.TenantID, f.eng.ID)
					if err != nil || active.ID == record.ID || active.SHA256 != hashHex(data) {
						t.Errorf("replacement did not become active: %v", err)
					}
				}
				preserve = prior
			case "metadata unavailable":
				f.svc.results = unavailableImportMetadata{f.race}
				preserve = prior
			case "concurrent write":
				preserve = []byte(`{"target":"concurrent"}`)
				f.race.before = func() {
					if err := f.results.SaveResult(f.ctx, f.eng.ID, preserve); err != nil {
						t.Error(err)
					}
				}
			}
			if got := f.deliver(t, job.ID, delivery{}); got.Status != ports.ScanSucceeded {
				t.Fatalf("delivery = %s (%s)", got.Status, got.Error)
			}
			data, err := f.results.LatestResult(f.ctx, f.eng.ID)
			if err != nil {
				t.Fatal(err)
			}
			if preserve != nil {
				if !bytes.Equal(data, preserve) {
					t.Fatal("changed the cache without proof of freshness")
				}
				return
			}
			var cached ScanResult
			if err := json.Unmarshal(data, &cached); err != nil {
				t.Fatal(err)
			}
			if cached.ExecutionMode != ScanModeLicenses || cached.Manifest.SBOMSHA256 != record.SHA256 || cached.SBOM == nil || cached.SBOM.ID != record.ID {
				t.Fatalf("expected current imported licenses, got mode %q, target %q, digest %q", cached.ExecutionMode, cached.Target, cached.Manifest.SBOMSHA256)
			}
			if cached.IncludesPreviousResults || cached.ToolVersions["source-only"] != "" || len(cached.Findings) != 0 {
				t.Fatal("merged unrelated source results into imported licenses")
			}
		})
	}
}

type unavailableImportMetadata struct{ ports.ScanResultStore }

func (unavailableImportMetadata) SaveResultIfUnchanged(context.Context, importedsbom.Metadata, []byte, bool, []byte) (bool, error) {
	return false, errTransientJobRead
}

type rejectedImportCache struct{ ports.ScanResultStore }

func (rejectedImportCache) SaveResult(context.Context, shared.ID, []byte) error {
	return errTransientJobRead
}

func TestImportedLicenseCacheGuardsInlineJob(t *testing.T) {
	f := newImportedLicenseFixture(t)
	f.svc.SetQueue(nil)
	released := make(chan struct{})
	f.svc.SetRunLock(inlineLicenseLock{released: released, admitted: func() {}})
	previous, err := f.results.LatestResult(f.ctx, f.eng.ID)
	if err != nil {
		t.Fatal(err)
	}
	f.race.afterRead = func() {
		record, err := f.svc.importedSBOM.LatestByEngagement(f.ctx, f.eng.TenantID, f.eng.ID)
		if err != nil {
			t.Error(err)
			return
		}
		record.ID = "replacement"
		if err := f.svc.importedSBOM.SaveActive(f.ctx, record); err != nil {
			t.Error(err)
		}
	}
	job := f.start(t)
	select {
	case <-released:
	case <-time.After(5 * time.Second):
		t.Fatal("inline job did not release its lock")
	}
	if got, err := f.jobs.GetJob(f.ctx, job.ID); err != nil || got.Status != ports.ScanSucceeded {
		t.Fatalf("inline result = %s, err=%v", got.Status, err)
	}
	if data, err := f.results.LatestResult(f.ctx, f.eng.ID); err != nil || !bytes.Equal(data, previous) {
		t.Fatalf("inline job overwrote cache after replacement: %v", err)
	}
}

func TestImportedLicenseCachePreservesIdenticalReimport(t *testing.T) {
	for _, stage := range []string{"first delivery", "sealed replay"} {
		t.Run(stage, func(t *testing.T) {
			f := newImportedLicenseFixture(t)
			original, err := f.svc.importedSBOM.LatestByEngagement(f.ctx, f.eng.TenantID, f.eng.ID)
			if err != nil {
				t.Fatal(err)
			}
			job := f.start(t)
			var manifest, evidence string
			if stage == "sealed replay" {
				if got := f.deliver(t, job.ID, delivery{interrupt: true}); got.Status != ports.ScanRunning {
					t.Fatalf("interrupted delivery = %s (%s)", got.Status, got.Error)
				}
				run, proof := f.sealedRun(t, job.ID)
				manifest, evidence = run.ManifestHash, proof.ContentHash
			}
			if _, err := f.svc.ImportSBOMFile(f.ctx, "operator", f.eng.TenantID, f.eng.ID, original.Filename, importedLicenseCatalog); err != nil {
				t.Fatal(err)
			}
			replacement, err := f.svc.importedSBOM.LatestByEngagement(f.ctx, f.eng.TenantID, f.eng.ID)
			if err != nil || replacement.ID == original.ID || replacement.SHA256 != original.SHA256 {
				t.Fatalf("expected a new artifact with the same digest: %v", err)
			}
			before, err := f.results.LatestResult(f.ctx, f.eng.ID)
			if err != nil {
				t.Fatal(err)
			}
			links := f.scanEvidenceLinks()
			if got := f.deliver(t, job.ID, delivery{}); got.Status != ports.ScanSucceeded {
				t.Fatalf("delivery = %s (%s)", got.Status, got.Error)
			}
			if manifest != "" {
				run, proof := f.sealedRun(t, job.ID)
				if run.ManifestHash != manifest || proof.ContentHash != evidence || f.scanEvidenceLinks() != links {
					t.Fatal("replay changed the original sealed evidence")
				}
			}
			if after, err := f.results.LatestResult(f.ctx, f.eng.ID); err != nil || !bytes.Equal(before, after) {
				t.Fatalf("older job overwrote the identical re-import's cache: %v", err)
			}
		})
	}
}

func TestImportedLicenseCacheAdmissionIdentity(t *testing.T) {
	for _, path := range []string{"inline", "inline replacement", "legacy queue"} {
		t.Run(path, func(t *testing.T) {
			f := newImportedLicenseFixture(t)
			active, err := f.svc.importedSBOM.LatestByEngagement(f.ctx, f.eng.TenantID, f.eng.ID)
			if err != nil {
				t.Fatal(err)
			}
			var opts ScanOptions
			if err := json.Unmarshal([]byte(`{"mode":"licenses","imported_sbom_id":"caller"}`), &opts); err != nil || !opts.importedSBOMID.IsZero() {
				t.Fatalf("request selected an import ID: %v", err)
			}
			previous, err := f.results.LatestResult(f.ctx, f.eng.ID)
			if err != nil {
				t.Fatal(err)
			}
			released := make(chan struct{})
			if path != "legacy queue" {
				f.svc.SetQueue(nil)
				f.svc.SetRunLock(inlineLicenseLock{released: released, admitted: func() {
					if path == "inline replacement" {
						replacement := active
						replacement.ID = "replacement"
						if err := f.svc.importedSBOM.SaveActive(f.ctx, replacement); err != nil {
							t.Error(err)
						}
					}
				}})
			}
			job, err := f.svc.StartScanWithOptions(f.ctx, "operator", f.eng.ID, ports.AcquireRequest{}, opts)
			if err != nil {
				t.Fatal(err)
			}
			if path == "legacy queue" {
				queued, err := f.queue.Claim(f.ctx, time.Minute, ScanJobKind)
				if err != nil || queued == nil {
					t.Fatalf("claim = %v, err=%v", queued, err)
				}
				var payload scaJobPayload
				if err := json.Unmarshal(queued.Payload, &payload); err != nil || payload.ImportedSBOMID != active.ID || !payload.Options.importedSBOMID.IsZero() {
					t.Fatalf("queue did not pin the server's active import: %v", err)
				}
				payload.ImportedSBOMID = ""
				legacy, err := json.Marshal(payload)
				if err != nil || bytes.Contains(legacy, []byte("imported_sbom_id")) {
					t.Fatalf("legacy payload retained an import ID: %v", err)
				}
				ctx, claim := ports.WithQueueClaim(f.ctx, queued.ID, queued.Fence)
				if err := f.svc.RunScanJob(ctx, legacy); err != nil || !claim.Completed() {
					t.Fatalf("legacy claim completion = %v, err=%v", claim.Completed(), err)
				}
			} else {
				select {
				case <-released:
				case <-time.After(5 * time.Second):
					t.Fatal("inline job did not release its lock")
				}
			}
			if done, err := f.jobs.GetJob(f.ctx, job.ID); err != nil || done.Status != ports.ScanSucceeded {
				t.Fatalf("job = %s (%s), err=%v", done.Status, done.Error, err)
			}
			f.sealedRun(t, job.ID)
			cached, err := f.results.LatestResult(f.ctx, f.eng.ID)
			if err != nil {
				t.Fatal(err)
			}
			if path == "inline" {
				var result ScanResult
				if err := json.Unmarshal(cached, &result); err != nil || result.ExecutionMode != ScanModeLicenses || result.SBOM == nil || result.SBOM.ID != active.ID {
					t.Fatalf("inline admission did not publish its own import: %v", err)
				}
			} else if !bytes.Equal(cached, previous) {
				t.Fatal("unproven import identity changed the cache")
			}
		})
	}
}
