package postgres

import (
	"context"
	"errors"
	"os"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// TestAWaitingMigratorDoesNotDeadlockAConcurrentIndexBuild: while one session holds the migration lock and
// builds an index concurrently, as migration 0179 does, another migrator waits for the lock. A waiter
// blocked inside pg_advisory_lock holds a snapshot the index build must outlive, which PostgreSQL reports
// as a deadlock; a polling waiter holds none.
func TestAWaitingMigratorDoesNotDeadlockAConcurrentIndexBuild(t *testing.T) {
	dsn := os.Getenv("SYNAPSE_TEST_DB_DSN")
	if dsn == "" {
		t.Skip("set SYNAPSE_TEST_DB_DSN to run the postgres integration test")
	}
	ctx := context.Background()
	if err := MigrateLocked(ctx, dsn); err != nil {
		t.Fatal(err)
	}
	holder, err := pgx.Connect(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = holder.Close(context.Background()) }()
	table := "migrate_lock_probe_" + uuid.NewString()[:8]
	if _, err := holder.Exec(ctx, "CREATE TABLE "+table+" (id int)"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = holder.Exec(context.Background(), "DROP TABLE IF EXISTS "+table) })
	if _, err := holder.Exec(ctx, "SELECT pg_advisory_lock($1)", migrationLockKey()); err != nil {
		t.Fatal(err)
	}
	waiter := make(chan error, 1)
	go func() {
		waitCtx, cancel := context.WithTimeout(ctx, time.Minute)
		defer cancel()
		waiter <- MigrateLocked(waitCtx, dsn)
	}()
	time.Sleep(500 * time.Millisecond) // the second migrator is now waiting for the lock
	buildCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	if _, err := holder.Exec(buildCtx, "CREATE INDEX CONCURRENTLY "+table+"_id ON "+table+"(id)"); err != nil {
		t.Fatalf("the concurrent index build failed while a migrator waited: %v", err)
	}
	if _, err := holder.Exec(ctx, "SELECT pg_advisory_unlock($1)", migrationLockKey()); err != nil {
		t.Fatal(err)
	}
	if err := <-waiter; err != nil {
		t.Fatalf("the waiting migrator failed: %v", err)
	}
}

// TestMigrateWaitsForTheMigrationLock: Migrate takes the same lock as MigrateLocked, so a run that starts
// while another migrator holds it waits instead of migrating beside it.
func TestMigrateWaitsForTheMigrationLock(t *testing.T) {
	dsn := os.Getenv("SYNAPSE_TEST_DB_DSN")
	if dsn == "" {
		t.Skip("set SYNAPSE_TEST_DB_DSN to run the postgres integration test")
	}
	ctx := context.Background()
	if err := MigrateLocked(ctx, dsn); err != nil {
		t.Fatal(err)
	}
	holder, err := pgx.Connect(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = holder.Close(context.Background()) }()
	if _, err := holder.Exec(ctx, "SELECT pg_advisory_lock($1)", migrationLockKey()); err != nil {
		t.Fatal(err)
	}
	waitCtx, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	if err := Migrate(waitCtx, dsn); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Migrate with the lock held = %v, want it to wait until the deadline", err)
	}
	if _, err := holder.Exec(ctx, "SELECT pg_advisory_unlock($1)", migrationLockKey()); err != nil {
		t.Fatal(err)
	}
	if err := Migrate(ctx, dsn); err != nil {
		t.Fatalf("Migrate after the lock was released: %v", err)
	}
}
