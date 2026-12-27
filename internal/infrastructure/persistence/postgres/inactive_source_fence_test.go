package postgres

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/advisory"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/domain/vulnerabilitysync"
	"github.com/KKloudTarus/synapse-ce/internal/platform/idgen"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

func TestReenableDoesNotReviveSkippedRun(t *testing.T) {
	for _, update := range []bool{false, true} {
		t.Run(fmt.Sprintf("update=%v", update), func(t *testing.T) {
			f := newAdvisorySnapshotPostgresFixture(t)
			ctx, cancel := context.WithTimeout(shared.WithTenant(f.ctx, f.tenantID), 10*time.Second)
			defer cancel()
			runs, sources := NewSyncRunStore(f.pool, idgen.RandomID{}), NewVulnerabilitySourceStore(f.pool)
			if err := runs.MarkRunning(ctx, f.runID); err != nil {
				t.Fatal(err)
			}
			writer, err := f.pool.Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = writer.Rollback(f.ctx) }()
			if _, err := writer.Exec(ctx, `SELECT id FROM vulnerability_sync_runs WHERE id=$1 FOR SHARE`, f.runID.String()); err != nil {
				t.Fatal(err)
			}
			source, err := sources.Get(ctx, f.sourceID)
			if err != nil {
				t.Fatal(err)
			}
			disabled, err := sources.SetEnabled(ctx, f.sourceID, false, source.Version)
			if err != nil {
				t.Fatal(err)
			}
			enable := func() error {
				if update {
					edited := disabled
					edited.Enabled = true
					edited.AdapterConfig = []byte(`{"public_openpgp_key":"fixture"}`)
					return sources.Update(ctx, edited, disabled.Version)
				}
				_, err := sources.SetEnabled(ctx, f.sourceID, true, disabled.Version)
				return err
			}
			if err := enable(); !errors.Is(err, shared.ErrConflict) {
				t.Fatalf("enable during write: %v", err)
			}
			if err := writer.Rollback(ctx); err != nil {
				t.Fatal(err)
			}
			if err := enable(); err != nil {
				t.Fatal(err)
			}
			run, err := runs.Get(ctx, f.runID)
			if err != nil || run.State != vulnerabilitysync.StateSuperseded {
				t.Fatalf("run=%v err=%v", run.State, err)
			}
			rec := f.record(f.advisoryID(), "stale")
			rec.SyncRunID = f.runID.String()
			if _, err := f.materializer.Materialize(ctx, []advisory.ObservationRecord{rec}); !errors.Is(err, shared.ErrConflict) {
				t.Errorf("late write: %v", err)
			}
		})
	}
}

func TestStartRejectsDisabledAndOutdatedSource(t *testing.T) {
	f := newAdvisorySnapshotPostgresFixture(t)
	ctx := shared.WithTenant(f.ctx, f.tenantID)
	runs, sources := NewSyncRunStore(f.pool, idgen.RandomID{}), NewVulnerabilitySourceStore(f.pool)
	source, err := sources.Get(ctx, f.sourceID)
	if err != nil {
		t.Fatal(err)
	}
	req := ports.SyncRunStart{SourceID: f.sourceID, AdapterType: "oval", Mode: vulnerabilitysync.ModeFull, Trigger: "manual", Actor: "test", JobKind: "vulnerability_sync", JobPayload: []byte("{}"), SourceSnapshot: []byte(fmt.Sprintf(`{"version":%d}`, source.Version))}
	disabled, err := sources.SetEnabled(ctx, f.sourceID, false, source.Version)
	if err != nil {
		t.Fatal(err)
	}
	if _, created, err := runs.Start(ctx, req); created || !errors.Is(err, shared.ErrConflict) {
		t.Fatalf("disabled created=%v err=%v", created, err)
	}
	if _, err := sources.SetEnabled(ctx, f.sourceID, true, disabled.Version); err != nil {
		t.Fatal(err)
	}
	if _, created, err := runs.Start(ctx, req); created || !errors.Is(err, shared.ErrConflict) {
		t.Fatalf("outdated snapshot created=%v err=%v", created, err)
	}
}

// Disable skips a final write in flight. No later record may arrive to
// observe the disabled source, so Finish must make the final check.
func TestFinishAfterDisableDuringLastWrite(t *testing.T) {
	for _, published := range []bool{false, true} {
		t.Run(fmt.Sprintf("published=%v", published), func(t *testing.T) {
			f := newAdvisorySnapshotPostgresFixture(t)
			ctx := shared.WithTenant(f.ctx, f.tenantID)
			runs, sources := NewSyncRunStore(f.pool, idgen.RandomID{}), NewVulnerabilitySourceStore(f.pool)
			if err := runs.MarkRunning(ctx, f.runID); err != nil {
				t.Fatal(err)
			}
			if published {
				rec := f.record(f.advisoryID(), "snapshot")
				rec.SyncRunID = f.runID.String()
				if _, err := f.materializer.PublishSourceSnapshot(ctx, ports.SourceSnapshotPublication{SyncRunID: f.runID, NextCheckpoint: []byte("{}")}, []advisory.ObservationRecord{rec}); err != nil {
					t.Fatal(err)
				}
				f.published = true
			}
			tx, err := f.pool.Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = tx.Rollback(f.ctx) }()
			if _, err := tx.Exec(ctx, `SELECT id FROM vulnerability_sync_runs WHERE id=$1 FOR SHARE`, f.runID.String()); err != nil {
				t.Fatal(err)
			}
			src, err := sources.Get(ctx, f.sourceID)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := sources.SetEnabled(ctx, f.sourceID, false, src.Version); err != nil {
				t.Fatal(err)
			}
			if err := tx.Commit(ctx); err != nil {
				t.Fatal(err)
			}
			samples := make([]string, vulnerabilitysync.MaxErrorSamples)
			for i := range samples {
				samples[i] = fmt.Sprintf("warning %d", i)
			}
			result, err := runs.Finish(ctx, f.runID, vulnerabilitysync.StateSucceeded, vulnerabilitysync.Counts{}, samples)
			if err != nil {
				t.Fatal(err)
			}
			want, last := vulnerabilitysync.StateSuperseded, "the source was disabled or archived"
			if published {
				want, last = vulnerabilitysync.StateSucceeded, samples[len(samples)-1]
			}
			if result.State != want || len(result.ErrorSamples) != len(samples) || result.ErrorSamples[len(samples)-1] != last || result.FinishedAt == nil {
				t.Errorf("state=%s samples=%v finished=%v", result.State, result.ErrorSamples, result.FinishedAt)
			}
		})
	}
}
