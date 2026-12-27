package postgres

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/advisory"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/domain/vulnerabilitysync"
	"github.com/KKloudTarus/synapse-ce/internal/platform/idgen"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

// Stop each writer after its initial run check. The disable must commit
// before the writer continues, and no part of its transaction may survive.
func TestDisableDuringCatalogWrite(t *testing.T) {
	for _, kind := range []string{"stream", "snapshot", "withheld"} {
		t.Run(kind, func(t *testing.T) {
			f := newAdvisorySnapshotPostgresFixture(t)
			ctx, cancel := context.WithTimeout(shared.WithTenant(f.ctx, f.tenantID), 25*time.Second)
			defer cancel()
			runs, sources := NewSyncRunStore(f.pool, idgen.RandomID{}), NewVulnerabilitySourceStore(f.pool)
			if err := runs.MarkRunning(ctx, f.runID); err != nil {
				t.Fatal(err)
			}
			source, err := sources.Get(ctx, f.sourceID)
			if err != nil {
				t.Fatal(err)
			}
			rec := f.record(f.advisoryID(), "pending")
			rec.SyncRunID = f.runID.String()
			blocker, err := f.pool.Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = blocker.Rollback(f.ctx) }()
			lock := "LOCK TABLE advisory_observations IN SHARE MODE"
			if kind == "withheld" {
				lock = "LOCK TABLE advisory_withheld_records IN SHARE MODE"
				t.Cleanup(func() {
					if _, err := f.pool.Exec(f.ctx, "DELETE FROM advisory_withheld_records WHERE source_id=$1", f.sourceID.String()); err != nil {
						t.Error(err)
					}
				})
			}
			if _, err := blocker.Exec(ctx, lock); err != nil {
				t.Fatal(err)
			}
			done := make(chan error, 1)
			go func() {
				var err error
				switch kind {
				case "stream":
					_, err = f.materializer.Materialize(ctx, []advisory.ObservationRecord{rec})
				case "snapshot":
					_, err = f.materializer.PublishSourceSnapshot(ctx, ports.SourceSnapshotPublication{SyncRunID: f.runID, NextCheckpoint: []byte("{}")}, []advisory.ObservationRecord{rec})
				case "withheld":
					err = f.materializer.RecordWithheldAdvisory(ctx, ports.WithheldAdvisory{SourceID: f.sourceID.String(), RecordID: rec.Observation.RecordID, SyncRunID: rec.SyncRunID, Advisory: rec.Observation.Advisory})
				}
				done <- err
			}()
			for ; ; time.Sleep(20 * time.Millisecond) {
				var waiting bool
				if err := f.pool.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_locks WHERE NOT granted AND $1::int=ANY(pg_blocking_pids(pid)))`, blocker.Conn().PgConn().PID()).Scan(&waiting); err != nil {
					t.Fatal(err)
				}
				if waiting {
					break
				}
				select {
				case err := <-done:
					t.Fatalf("writer did not block: %v", err)
				default:
				}
			}
			if _, err := sources.SetEnabled(ctx, f.sourceID, false, source.Version); err != nil {
				t.Fatal(err)
			}
			if err := blocker.Rollback(ctx); err != nil {
				t.Fatal(err)
			}
			if err := <-done; !errors.Is(err, shared.ErrConflict) {
				t.Errorf("write after disable: %v", err)
			}
			_, published, err := f.materializer.PublishedSourceSnapshot(ctx, f.runID)
			f.published = published
			if err != nil || published {
				t.Errorf("receipt=%v err=%v", published, err)
			}
			if _, err := f.materializer.GetCanonical(ctx, rec.Observation.Advisory.ID); !errors.Is(err, shared.ErrNotFound) {
				t.Errorf("canonical after disable: %v", err)
			}
			var held bool
			if err := f.pool.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM advisory_withheld_records WHERE source_id=$1)", f.sourceID.String()).Scan(&held); err != nil || held {
				t.Errorf("withheld=%v err=%v", held, err)
			}
			if _, err := runs.Advance(ctx, f.runID, []byte("{}"), []byte(`{"cursor":"late"}`), vulnerabilitysync.Counts{}, nil); !errors.Is(err, shared.ErrConflict) {
				t.Errorf("checkpoint after disable: %v", err)
			}
		})
	}
}

func TestPublishedCheckpointAfterDisable(t *testing.T) {
	f := newAdvisorySnapshotPostgresFixture(t)
	ctx := shared.WithTenant(f.ctx, f.tenantID)
	runs, sources := NewSyncRunStore(f.pool, idgen.RandomID{}), NewVulnerabilitySourceStore(f.pool)
	if err := runs.MarkRunning(ctx, f.runID); err != nil {
		t.Fatal(err)
	}
	rec := f.record(f.advisoryID(), "snapshot")
	rec.SyncRunID = f.runID.String()
	next := []byte(`{"cursor":"published"}`)
	if _, err := f.materializer.PublishSourceSnapshot(ctx, ports.SourceSnapshotPublication{SyncRunID: f.runID, NextCheckpoint: next}, []advisory.ObservationRecord{rec}); err != nil {
		t.Fatal(err)
	}
	f.published = true
	src, err := sources.Get(ctx, f.sourceID)
	if err != nil {
		t.Fatal(err)
	}
	if err := sources.Archive(ctx, f.sourceID, src.Version); err != nil {
		t.Fatal(err)
	}
	if _, err := runs.Advance(ctx, f.runID, []byte("{}"), next, vulnerabilitysync.Counts{}, nil); err != nil {
		t.Fatal(err)
	}
}
