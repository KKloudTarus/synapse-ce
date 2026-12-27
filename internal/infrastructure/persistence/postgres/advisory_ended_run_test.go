package postgres

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/KKloudTarus/synapse-ce/internal/domain/advisory"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/domain/vulnerabilitysync"
	"github.com/KKloudTarus/synapse-ce/internal/platform/idgen"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

// The worker of a stale run can still be active after a long download. The run is not
// recovered while it writes, and it writes nothing after its recovery, so older records cannot replace those of the next run.
func TestEndedSyncRunWritesNoAdvisory(t *testing.T) {
	fixture := newAdvisorySnapshotPostgresFixture(t)
	ctx, runs := shared.WithTenant(fixture.ctx, fixture.tenantID), NewSyncRunStore(fixture.pool, idgen.RandomID{})
	if err := runs.MarkRunning(ctx, fixture.runID); err != nil {
		t.Fatal(err)
	}
	record := fixture.record(fixture.advisoryID(), "old")
	record.SyncRunID = fixture.runID.String()

	// Hold the lock of the advisory, so the write of the old worker stops after the check of its run.
	blocker, err := fixture.pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = blocker.Rollback(fixture.ctx) }()
	if _, err := blocker.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1, 0))`, record.Observation.Advisory.ID); err != nil {
		t.Fatal(err)
	}
	written := make(chan error, 1)
	go func() {
		_, err := fixture.materializer.Materialize(ctx, []advisory.ObservationRecord{record})
		written <- err
	}()
	for deadline := time.Now().Add(20 * time.Second); ; time.Sleep(20 * time.Millisecond) {
		var blocked bool
		if err := fixture.pool.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_locks WHERE NOT granted AND locktype='advisory'
			AND $1::int = ANY(pg_blocking_pids(pid)))`, blocker.Conn().PgConn().PID()).Scan(&blocked); err != nil {
			t.Fatal(err)
		}
		if blocked {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the write does not wait")
		}
	}
	if _, err := recoverAdvisoryRun(t, ctx, fixture, runs); !errors.Is(err, shared.ErrConflict) {
		t.Fatalf("recovery during a write: %v", err)
	}
	if err := runs.Supersede(ctx, fixture.runID); !errors.Is(err, shared.ErrConflict) { // of a disabled source
		t.Fatalf("supersede during a write: %v", err)
	}
	if err := blocker.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	if err := <-written; err != nil {
		t.Fatalf("the write that had begun: %v", err)
	}
	next, err := recoverAdvisoryRun(t, ctx, fixture, runs)
	if err != nil {
		t.Fatal(err)
	}
	fresh := fixture.record(record.Observation.Advisory.ID, "new")
	fresh.SyncRunID = next.ID.String()
	if _, err := fixture.materializer.Materialize(ctx, []advisory.ObservationRecord{fresh}); err != nil {
		t.Fatal(err)
	}
	if _, err := fixture.materializer.Materialize(ctx, []advisory.ObservationRecord{record}); !errors.Is(err, shared.ErrConflict) || errors.Is(err, advisory.ErrAliasConflict) {
		t.Errorf("write of the replaced run: %v", err)
	}
	got, err := NewAdvisoryRepository(fixture.pool).ByPackage(ctx, record.Observation.Advisory.Affected[0].Ecosystem, record.Observation.Advisory.Affected[0].Package)
	if err != nil || len(got) != 1 || got[0].Summary != "new" {
		t.Errorf("advisories = %+v, err = %v, want the record of the new run", got, err)
	}
}

func recoverAdvisoryRun(t *testing.T, ctx context.Context, fixture *advisorySnapshotPostgresFixture, runs *SyncRunStore) (vulnerabilitysync.Run, error) {
	t.Helper()
	run, _, err := runs.RecoverStale(ctx, fixture.runID, time.Now().Add(time.Hour), ports.SyncRunStart{
		SourceID: fixture.sourceID, AdapterType: "oval", Mode: vulnerabilitysync.ModeFull,
		Trigger: "recovery", Actor: "test", JobKind: "vulnerability_sync", JobPayload: []byte("{}"),
	})

	if err != nil {
		return run, err
	}
	t.Cleanup(func() {
		for _, statement := range []string{
			`DELETE FROM advisory_observations WHERE sync_run_id=$1`,
			`DELETE FROM advisory_revision_sync_runs WHERE sync_run_id=$1`,
			`DELETE FROM vulnerability_sync_runs WHERE id=$1`,
		} {
			if _, err := fixture.pool.Exec(fixture.ctx, statement, run.ID.String()); err != nil {
				t.Error(err)
			}
		}
		if _, err := fixture.pool.Exec(fixture.ctx, `DELETE FROM jobs WHERE id=$1`, run.DurableJobID); err != nil {
			t.Error(err)
		}
	})

	return run, nil
}

func TestEndedSyncRunCannotRestoreQuarantine(t *testing.T) {
	fixture := newAdvisorySnapshotPostgresFixture(t)
	ctx, runs := shared.WithTenant(fixture.ctx, fixture.tenantID), NewSyncRunStore(fixture.pool, idgen.RandomID{})
	if err := runs.MarkRunning(ctx, fixture.runID); err != nil {
		t.Fatal(err)
	}
	record := fixture.record(fixture.advisoryID(), "old")
	record.SyncRunID = fixture.runID.String()
	// Alias conflicts roll back the materialization transaction. The worker
	// records the quarantine separately, and recovery can race that write.
	rejected := record
	rejected.Observation.Advisory.Aliases = []string{"CVE-2099-98761", "CVE-2099-98762"}
	_, conflict := fixture.materializer.Materialize(ctx, []advisory.ObservationRecord{rejected})
	if !errors.Is(conflict, advisory.ErrAliasConflict) {
		t.Fatalf("expected alias conflict: %v", conflict)
	}
	withheld := ports.WithheldAdvisory{
		SourceID: rejected.Observation.SourceID, RecordID: rejected.Observation.RecordID, SyncRunID: rejected.SyncRunID,
		Advisory: rejected.Observation.Advisory, Reason: string(advisory.ConflictReasonOf(conflict)),
		Identities: advisory.ConflictIdentities(conflict),
	}
	t.Cleanup(func() {
		if _, err := fixture.pool.Exec(fixture.ctx, `DELETE FROM advisory_withheld_records WHERE source_id=$1`, withheld.SourceID); err != nil {
			t.Error(err)
		}
	})
	checkWithheld := func(want int) {
		t.Helper()
		pkg := withheld.Advisory.Affected[0]
		got, err := NewAdvisoryRepository(fixture.pool).WithheldAdvisories(ctx, []ports.AdvisoryPackageKey{{Ecosystem: pkg.Ecosystem, Package: pkg.Package}})
		if err != nil || len(got) != want {
			t.Fatalf("withheld for %s: %v, err=%v, want %d", pkg.Package, got, err, want)
		}
	}
	if err := fixture.materializer.RecordWithheldAdvisory(fixture.ctx, withheld); !errors.Is(err, shared.ErrValidation) {
		t.Errorf("quarantine without a tenant: %v", err)
	}
	if err := fixture.materializer.RecordWithheldAdvisory(shared.WithTenant(ctx, "other-tenant"), withheld); !errors.Is(err, shared.ErrNotFound) {
		t.Errorf("quarantine for another tenant: %v", err)
	}
	checkWithheld(0)
	if err := fixture.materializer.RecordWithheldAdvisory(ctx, withheld); err != nil {
		t.Fatalf("active quarantine: %v", err)
	}
	checkWithheld(1)

	next, err := recoverAdvisoryRun(t, ctx, fixture, runs)
	if err != nil {
		t.Fatal(err)
	}
	fresh := fixture.record(record.Observation.Advisory.ID, "new")
	fresh.SyncRunID = next.ID.String()
	if _, err := fixture.materializer.Materialize(ctx, []advisory.ObservationRecord{fresh}); err != nil {
		t.Fatal(err)
	}
	checkWithheld(0)
	if err := fixture.materializer.RecordWithheldAdvisory(ctx, withheld); !errors.Is(err, shared.ErrConflict) || errors.Is(err, advisory.ErrAliasConflict) {
		t.Errorf("late quarantine from the replaced run: %v", err)
	}
	checkWithheld(0)

}

// writeTimeout records the idle timeout that a transaction has set before it locks its run.
type writeTimeout struct{ pending, locked any }

func (w *writeTimeout) TraceQueryStart(ctx context.Context, _ *pgx.Conn, data pgx.TraceQueryStartData) context.Context {
	switch {
	case strings.Contains(data.SQL, "'idle_in_transaction_session_timeout',$2,true"):
		w.pending = data.Args[1]
	case strings.Contains(data.SQL, "FOR SHARE OF runs"):
		w.locked = w.pending
	case strings.HasPrefix(data.SQL, "commit"):
		w.pending = nil
	}
	return ctx
}

func (*writeTimeout) TraceQueryEnd(context.Context, *pgx.Conn, pgx.TraceQueryEndData) {}

// The host of a worker can be lost in the middle of a write. The server then ends the transaction, so its run is not
// locked for as long as the dead connection lives.
func TestAdvisoryWriteLimitsAnIdleTransaction(t *testing.T) {
	fixture := newAdvisorySnapshotPostgresFixture(t)
	ctx, seen := shared.WithTenant(fixture.ctx, fixture.tenantID), &writeTimeout{}
	config := fixture.pool.Config()
	config.MaxConns, config.ConnConfig.Tracer = 1, seen
	pool, err := pgxpool.NewWithConfig(ctx, config)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	var before string
	if err := pool.QueryRow(ctx, `SELECT current_setting('idle_in_transaction_session_timeout')`).Scan(&before); err != nil {
		t.Fatal(err)
	}
	record := fixture.record(fixture.advisoryID(), "timeout")
	record.SyncRunID = fixture.runID.String()
	if _, err := NewAdvisoryMaterializer(pool).Materialize(ctx, []advisory.ObservationRecord{record}); err != nil {
		t.Fatal(err)
	}
	var after string
	if err := pool.QueryRow(ctx, `SELECT current_setting('idle_in_transaction_session_timeout')`).Scan(&after); err != nil {
		t.Fatal(err)
	}
	if seen.locked != advisoryWriteIdleTimeout || after != before {
		t.Errorf("timeout %v while the run is locked, %s before and %s after the write", seen.locked, before, after)
	}
}

// Disabling a source ends its active run. A run that writes at that moment is left alone, so the administrator does not
// wait, but its next record is refused.
func TestInactiveSourceEndsItsRun(t *testing.T) {
	for _, writing := range []bool{false, true} {
		for _, archive := range []bool{false, true} {
			t.Run(fmt.Sprintf("writing=%v archive=%v", writing, archive), func(t *testing.T) {
				fixture := newAdvisorySnapshotPostgresFixture(t)
				ctx := shared.WithTenant(fixture.ctx, fixture.tenantID)
				runs, sources := NewSyncRunStore(fixture.pool, idgen.RandomID{}), NewVulnerabilitySourceStore(fixture.pool)
				if err := runs.MarkRunning(ctx, fixture.runID); err != nil {
					t.Fatal(err)
				}
				writer, err := fixture.pool.Begin(ctx)
				if err != nil {
					t.Fatal(err)
				}
				defer func() { _ = writer.Rollback(fixture.ctx) }()
				if writing {
					if _, err := writer.Exec(ctx, `SELECT 1 FROM vulnerability_sync_runs WHERE id=$1 FOR SHARE`, fixture.runID.String()); err != nil {
						t.Fatal(err)
					}
				}
				source, err := sources.Get(ctx, fixture.sourceID)
				if err != nil || !source.Enabled {
					t.Fatalf("source = %+v, err = %v", source, err)
				}
				if _, err := sources.SetEnabled(ctx, source.ID, true, source.Version); err != nil { // no change
					t.Fatal(err)
				}
				if run, err := runs.Get(ctx, fixture.runID); err != nil || run.State != vulnerabilitysync.StateRunning {
					t.Fatalf("run of an enabled source: %+v, err = %v", run, err)
				}
				if archive {
					err = sources.Archive(ctx, source.ID, source.Version+1)
				} else {
					_, err = sources.SetEnabled(ctx, source.ID, false, source.Version+1)
				}
				if err != nil {
					t.Fatal(err)
				}
				run, err := runs.Get(ctx, fixture.runID)
				if want := map[bool]vulnerabilitysync.State{false: vulnerabilitysync.StateSuperseded, true: vulnerabilitysync.StateRunning}[writing]; err != nil || run.State != want {
					t.Errorf("run = %+v, err = %v, want %s", run, err, want)
				}
				if !writing && (len(run.ErrorSamples) != 1 || run.FinishedAt == nil) {
					t.Errorf("run = %+v, want a reason and an end", run)
				}
				if err := writer.Rollback(ctx); err != nil {
					t.Fatal(err)
				}
				record := fixture.record(fixture.advisoryID(), "late")
				record.SyncRunID = fixture.runID.String()
				if _, err := fixture.materializer.Materialize(ctx, []advisory.ObservationRecord{record}); !errors.Is(err, shared.ErrConflict) {
					t.Errorf("write of an inactive source: %v", err)
				}
				if err := fixture.materializer.RecordWithheldAdvisory(ctx, ports.WithheldAdvisory{SourceID: fixture.sourceID.String(), RecordID: record.Observation.RecordID,
					SyncRunID: fixture.runID.String(), Advisory: record.Observation.Advisory}); !errors.Is(err, shared.ErrConflict) {
					t.Errorf("withheld record of an inactive source: %v", err)
				}
			})
		}
	}
}

// A snapshot is published only while its source is active. Once it is published, disabling the source lets the run finish
// the work that follows.
func TestSnapshotOfAnInactiveSource(t *testing.T) {
	for _, published := range []bool{false, true} {
		t.Run(fmt.Sprintf("published=%v", published), func(t *testing.T) {
			fixture := newAdvisorySnapshotPostgresFixture(t)
			ctx := shared.WithTenant(fixture.ctx, fixture.tenantID)
			runs, sources := NewSyncRunStore(fixture.pool, idgen.RandomID{}), NewVulnerabilitySourceStore(fixture.pool)
			if err := runs.MarkRunning(ctx, fixture.runID); err != nil {
				t.Fatal(err)
			}
			record := fixture.record(fixture.advisoryID(), "snapshot")
			record.SyncRunID = fixture.runID.String()
			publish := func() error {
				_, err := fixture.materializer.PublishSourceSnapshot(ctx, ports.SourceSnapshotPublication{SyncRunID: fixture.runID, NextCheckpoint: []byte(`{"next":1}`)}, []advisory.ObservationRecord{record})
				return err
			}
			want := vulnerabilitysync.StateSuperseded
			if published {
				want = vulnerabilitysync.StateRunning
				if err := publish(); err != nil {
					t.Fatal(err)
				}
				fixture.published = true
			}
			source, err := sources.Get(ctx, fixture.sourceID)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := sources.SetEnabled(ctx, source.ID, false, source.Version); err != nil {
				t.Fatal(err)
			}
			if run, err := runs.Get(ctx, fixture.runID); err != nil || run.State != want {
				t.Errorf("run = %+v, err = %v, want %s", run, err, want)
			}
			if err := publish(); !errors.Is(err, shared.ErrConflict) {
				t.Errorf("publication of an inactive source: %v", err)
			}
			if _, err := fixture.materializer.GetCanonical(ctx, record.Observation.Advisory.ID); published != (err == nil) {
				t.Errorf("catalog: err = %v, published = %v", err, published)
			}
			if _, err := sources.SetEnabled(ctx, source.ID, true, source.Version+1); err != nil {
				t.Fatal(err)
			}
			if run, err := runs.Get(ctx, fixture.runID); err != nil || run.State != want {
				t.Errorf("run after re-enabling source = %s, want %s, err = %v", run.State, want, err)
			}
			receipt, found, err := fixture.materializer.PublishedSourceSnapshot(ctx, fixture.runID)
			if err != nil || found != published || (published && (receipt.SourceID != fixture.sourceID || len(receipt.Results) != 1)) {
				t.Errorf("receipt after re-enabling source: found=%v source=%s results=%d err=%v", found, receipt.SourceID, len(receipt.Results), err)
			}
		})
	}
}

type syncRunRaceIDs func() shared.ID

func (generate syncRunRaceIDs) NewID() shared.ID { return generate() }

// Start and RecoverStale allocate IDs inside the source lock, before the new
// run is visible. Disable on another connection at precisely that point.
func TestDisableDuringSyncRunCreation(t *testing.T) {
	for _, recovery := range []bool{false, true} {
		t.Run(fmt.Sprintf("recovery=%v", recovery), func(t *testing.T) {
			f := newAdvisorySnapshotPostgresFixture(t)
			ctx, cancel := context.WithTimeout(shared.WithTenant(f.ctx, f.tenantID), 20*time.Second)
			defer cancel()
			sources := NewVulnerabilitySourceStore(f.pool)
			source, err := sources.Get(ctx, f.sourceID)
			if err != nil || !source.Enabled {
				t.Fatalf("source=%s enabled=%v err=%v", source.ID, source.Enabled, err)
			}
			disable := func() error {
				_, err := sources.SetEnabled(ctx, source.ID, false, source.Version)
				return err
			}
			var during error
			attempted := false
			runs := NewSyncRunStore(f.pool, syncRunRaceIDs(func() shared.ID {
				if !attempted {
					attempted = true
					during = disable()
				}
				return idgen.RandomID{}.NewID()
			}))
			req := ports.SyncRunStart{SourceID: source.ID, AdapterType: "oval", Mode: vulnerabilitysync.ModeFull,
				Trigger: "manual", Actor: "test", JobKind: "vulnerability_sync", JobPayload: []byte("{}"), SourceSnapshot: []byte(fmt.Sprintf(`{"version":%d}`, source.Version))}
			var run vulnerabilitysync.Run
			var created bool
			if recovery {
				req.Trigger = "recovery"
				run, created, err = runs.RecoverStale(ctx, f.runID, time.Now().Add(time.Hour), req)
			} else {
				if err := runs.Supersede(ctx, f.runID); err != nil {
					t.Fatal(err)
				}
				run, created, err = runs.Start(ctx, req)
			}
			if err != nil || !created {
				t.Fatalf("created=%v err=%v", created, err)
			}
			t.Cleanup(func() {
				if _, err := f.pool.Exec(f.ctx, `DELETE FROM vulnerability_sync_runs WHERE id=$1`, run.ID.String()); err != nil {
					t.Error(err)
				}
				if _, err := f.pool.Exec(f.ctx, `DELETE FROM jobs WHERE id=$1`, run.DurableJobID); err != nil {
					t.Error(err)
				}
			})
			if !attempted || !errors.Is(during, shared.ErrConflict) {
				t.Errorf("disable while inserting a run: attempted=%v err=%v", attempted, during)
			} else if err := disable(); err != nil {
				t.Fatal(err)
			}
			stored, err := runs.Get(ctx, run.ID)
			if err != nil || stored.State != vulnerabilitysync.StateSuperseded || len(stored.ErrorSamples) == 0 || stored.FinishedAt == nil {
				t.Errorf("new run state=%s samples=%v finished=%v err=%v", stored.State, stored.ErrorSamples, stored.FinishedAt, err)
			}
		})
	}
}
