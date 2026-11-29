package postgres

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/domain/user"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

func bootstrapFixture(t *testing.T, pool *pgxpool.Pool) (*user.User, ports.AuditEntry) {
	t.Helper()
	id := shared.ID("bootstrap-" + randHex(t))
	u, err := user.New(id, "", "Bootstrap", user.RoleAdmin, "hash-"+randHex(t), time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	entry := ports.AuditEntry{
		Actor: id.String(), Action: "user.bootstrap_admin_seeded", Target: id.String(),
		Metadata: map[string]string{"idempotency_key": "bootstrap-admin:" + id.String()}, At: time.Now().UTC(),
	}
	t.Cleanup(func() {
		bg := context.Background()
		_, _ = pool.Exec(bg, `DELETE FROM users WHERE id=$1`, id.String())
		conn, err := pool.Acquire(bg)
		if err != nil {
			return
		}
		defer conn.Release()
		if _, err := conn.Exec(bg, `SET session_replication_role = replica`); err != nil {
			return
		}
		defer conn.Exec(bg, `SET session_replication_role = origin`)
		_, _ = conn.Exec(bg, `DELETE FROM audit_log WHERE action=$1 AND target=$2`, entry.Action, entry.Target)
	})
	return u, entry
}

// ON CONFLICT (id) does not arbitrate the api_key_hash unique index, so two bootstraps of the same
// user racing past the id check used to fail with 23505 on idx_users_api_key_hash. Many rounds of
// several concurrent bootstraps must all succeed and leave one row and one audit event.
func TestConcurrentBootstrapsNeverCollideOnTheKeyHash(t *testing.T) {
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

	const rounds, callers = 40, 6
	for round := range rounds {
		u, entry := bootstrapFixture(t, pool)
		start := make(chan struct{})
		errs := make(chan error, callers)
		var wg sync.WaitGroup
		for range callers {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				errs <- NewUserRepository(pool).Bootstrap(ctx, u, entry)
			}()
		}
		close(start)
		wg.Wait()
		close(errs)
		for err := range errs {
			if err != nil {
				t.Fatalf("round %d: concurrent bootstrap: %v", round, err)
			}
		}
		var users, audits int
		if err := pool.QueryRow(ctx, `SELECT count(*) FROM users WHERE id=$1`, u.ID.String()).Scan(&users); err != nil {
			t.Fatal(err)
		}
		if err := pool.QueryRow(ctx, `SELECT count(*) FROM audit_log WHERE action=$1 AND target=$2`, entry.Action, entry.Target).Scan(&audits); err != nil {
			t.Fatal(err)
		}
		if users != 1 || audits != 1 {
			t.Fatalf("round %d: users=%d audits=%d, want one each", round, users, audits)
		}
	}
}

// A bootstrap serializes on a per-user transaction lock: while another session holds it, the
// bootstrap waits, and it completes once the lock is released.
func TestBootstrapWaitsForThePerUserLock(t *testing.T) {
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
	u, entry := bootstrapFixture(t, pool)

	holder, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = holder.Rollback(ctx) }()
	if _, err := holder.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1, 0))`, bootstrapLockKey(u.ID)); err != nil {
		t.Fatal(err)
	}

	done := make(chan error, 1)
	go func() { done <- NewUserRepository(pool).Bootstrap(ctx, u, entry) }()
	select {
	case err := <-done:
		t.Fatalf("bootstrap finished while the per-user lock was held: %v", err)
	case <-time.After(500 * time.Millisecond):
	}
	if err := holder.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("bootstrap after release: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("bootstrap did not finish after the lock was released")
	}
}
