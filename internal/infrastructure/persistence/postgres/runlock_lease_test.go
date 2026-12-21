package postgres

import (
	"context"
	"testing"
	"time"
)

// TestLeaseRunLockMutualExclusion proves the row-lease run lock serializes runs across owners
// (≈ processes) WITHOUT pinning a connection, and is re-acquirable after release. Gated on
// SYNAPSE_TEST_DB_DSN. Mirrors the advisory RunLock test but for the lease implementation.
func TestLeaseRunLockMutualExclusion(t *testing.T) {
	dsn := testDSN(t)
	ctx := context.Background()
	if err := MigrateLocked(ctx, dsn); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	pool, err := Connect(ctx, dsn)
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	t.Cleanup(pool.Close)

	a := NewLeaseRunLock(pool, "owner-A", time.Minute)
	b := NewLeaseRunLock(pool, "owner-B", time.Minute)

	rel, ok, err := a.TryLock(ctx, "runLease1")
	if err != nil || !ok {
		t.Fatalf("first lease should succeed: ok=%v err=%v", ok, err)
	}
	// The lease does NOT hold a pooled connection – verify the pool isn't pinned.
	if got := pool.Stat().AcquiredConns(); got != 0 {
		t.Fatalf("lease must not pin a pooled connection, AcquiredConns=%d", got)
	}
	if _, ok2, _ := b.TryLock(ctx, "runLease1"); ok2 {
		t.Fatal("a second owner must NOT acquire a held, unexpired lease")
	}
	rel()
	rel2, ok3, _ := b.TryLock(ctx, "runLease1")
	if !ok3 {
		t.Fatal("the lease must be re-acquirable by another owner after release")
	}
	rel2()
}

func TestLeaseRunLockSharedInstanceDoesNotReleaseAnotherAcquisition(t *testing.T) {
	dsn := testDSN(t)
	ctx := context.Background()
	if err := MigrateLocked(ctx, dsn); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	pool, err := Connect(ctx, dsn)
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	t.Cleanup(pool.Close)

	lock := NewLeaseRunLock(pool, "shared-owner", time.Minute)
	firstRelease, firstOK, err := lock.TryLock(ctx, "runLease-first")
	if err != nil || !firstOK {
		t.Fatalf("first lease = ok=%v err=%v", firstOK, err)
	}
	secondRelease, secondOK, err := lock.TryLock(ctx, "runLease-second")
	if err != nil || !secondOK {
		t.Fatalf("second lease = ok=%v err=%v", secondOK, err)
	}
	firstRelease()
	other := NewLeaseRunLock(pool, "other-owner", time.Minute)
	if _, ok, err := other.TryLock(ctx, "runLease-second"); err != nil || ok {
		t.Fatalf("first release affected second acquisition: ok=%v err=%v", ok, err)
	}
	secondRelease()
}

// A request that is cancelled while it holds the lease still releases it: the DELETE runs on its
// own bounded context, so another owner can claim the key at once instead of waiting for the TTL.
func TestLeaseRunLockReleaseAfterCallerCancellation(t *testing.T) {
	dsn := testDSN(t)
	ctx := context.Background()
	if err := MigrateLocked(ctx, dsn); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	pool, err := Connect(ctx, dsn)
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	t.Cleanup(pool.Close)

	runID := "runLease-cancel-" + randHex(t)
	a := NewLeaseRunLock(pool, "owner-A", time.Hour)
	b := NewLeaseRunLock(pool, "owner-B", time.Hour)

	callerCtx, cancel := context.WithCancel(ctx)
	leaseCtx, release, ok, err := a.TryLockLeased(callerCtx, runID)
	if err != nil || !ok {
		t.Fatalf("first lease: ok=%v err=%v", ok, err)
	}
	cancel()
	<-leaseCtx.Done()

	start := time.Now()
	release()
	if elapsed := time.Since(start); elapsed > leaseReleaseTimeout+time.Second {
		t.Fatalf("release took %s, want at most %s", elapsed, leaseReleaseTimeout)
	}
	relB, okB, err := b.TryLock(ctx, runID)
	if err != nil || !okB {
		t.Fatalf("lease not released after the caller was cancelled: ok=%v err=%v", okB, err)
	}
	relB()
}
