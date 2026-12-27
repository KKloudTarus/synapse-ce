package postgres

import (
	"context"
	"errors"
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
			AND pid IN (SELECT pid FROM pg_stat_activity WHERE datname=current_database()))`).Scan(&blocked); err != nil {
			t.Fatal(err)
		}
		if blocked {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the write does not wait")
		}
	}
	recoverRun := func() (vulnerabilitysync.Run, error) {
		run, _, err := runs.RecoverStale(ctx, fixture.runID, time.Now().Add(time.Hour), ports.SyncRunStart{
			SourceID: fixture.sourceID, AdapterType: "oval", Mode: vulnerabilitysync.ModeFull,
			Trigger: "recovery", Actor: "test", JobKind: "vulnerability_sync", JobPayload: []byte("{}"),
		})
		return run, err
	}
	if _, err := recoverRun(); !errors.Is(err, shared.ErrConflict) {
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
	next, err := recoverRun()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		for _, statement := range []string{
			`DELETE FROM advisory_observations WHERE sync_run_id=$1`,
			`DELETE FROM advisory_revision_sync_runs WHERE sync_run_id=$1`,
			`DELETE FROM vulnerability_sync_runs WHERE id=$1`,
		} {
			if _, err := fixture.pool.Exec(fixture.ctx, statement, next.ID.String()); err != nil {
				t.Error(err)
			}
		}
		if _, err := fixture.pool.Exec(fixture.ctx, `DELETE FROM jobs WHERE id=$1`, next.DurableJobID); err != nil {
			t.Error(err)
		}
	})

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
	record := fixture.record(fixture.advisoryID(), "timeout")
	record.SyncRunID = fixture.runID.String()
	if _, err := NewAdvisoryMaterializer(pool).Materialize(ctx, []advisory.ObservationRecord{record}); err != nil {
		t.Fatal(err)
	}
	var after string
	if err := pool.QueryRow(ctx, `SELECT current_setting('idle_in_transaction_session_timeout')`).Scan(&after); err != nil {
		t.Fatal(err)
	}
	if seen.locked != advisoryWriteIdleTimeout || after == "1min" {
		t.Errorf("timeout %v while the run is locked, %s after the write", seen.locked, after)
	}
}
