package identitycompose

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/persistence/postgres"
	"github.com/KKloudTarus/synapse-ce/internal/platform/config"
	"github.com/KKloudTarus/synapse-ce/internal/platform/idgen"
)

func TestPeriodicRunsNowAndOnEachTickUntilCancelled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	var runs atomic.Int32
	done := make(chan struct{})
	go func() { periodic(ctx, 5*time.Millisecond, func() { runs.Add(1) }); close(done) }()
	deadline := time.Now().Add(5 * time.Second)
	for runs.Load() < 3 {
		if time.Now().After(deadline) {
			t.Fatal("periodic did not tick")
		}
		time.Sleep(time.Millisecond)
	}
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("periodic did not stop on cancel")
	}
}

func TestNewNeedsPostgres(t *testing.T) {
	if _, err := New(config.Config{}, nil, nil, idgen.SystemClock{}, idgen.RandomID{}, slog.New(slog.NewTextHandler(io.Discard, nil))); err == nil {
		t.Fatal("identity maintenance built without a database")
	}
}

// TestTheTasksRunAgainstPostgresAndStopOnCancel: the heartbeat and the cleanup each complete a pass
// against a real schema and return when their context ends.
func TestTheTasksRunAgainstPostgresAndStopOnCancel(t *testing.T) {
	dsn := os.Getenv("SYNAPSE_TEST_DB_DSN")
	if dsn == "" {
		t.Skip("set SYNAPSE_TEST_DB_DSN to run the postgres integration test")
	}
	ctx := context.Background()
	if err := postgres.MigrateLocked(ctx, dsn); err != nil {
		t.Fatal(err)
	}
	pool, err := postgres.Connect(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	m, err := New(config.Config{}, pool, nil, idgen.SystemClock{}, idgen.RandomID{}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	if m.AlertTask() != nil {
		t.Fatal("an alert task without SMTP")
	}
	for name, task := range map[string]func(context.Context){"heartbeat": m.HeartbeatTask(), "cleanup": m.CleanupTask()} {
		runCtx, cancel := context.WithTimeout(ctx, 500*time.Millisecond)
		started := time.Now()
		task(runCtx)
		cancel()
		if time.Since(started) > 5*time.Second {
			t.Fatalf("%s did not stop with its context", name)
		}
	}
}

// TestASlowTenantDelaysOnlyItsOwnSlot: tenants run at most limit at a time, a tenant stuck until its own
// timeout does not hold the others back, and the pass ends when its context does.
func TestASlowTenantDelaysOnlyItsOwnSlot(t *testing.T) {
	tenants := []shared.ID{"stuck", "a", "b", "c", "d", "e", "f", "g"}
	var running, peak, done atomic.Int32
	started := time.Now()
	forTenants(context.Background(), tenants, 4, 200*time.Millisecond, func(ctx context.Context, tenant shared.ID) {
		now := running.Add(1)
		for {
			p := peak.Load()
			if now <= p || peak.CompareAndSwap(p, now) {
				break
			}
		}
		defer running.Add(-1)
		if tenant == "stuck" {
			<-ctx.Done() // a hung relay or lock, cut by the per-tenant timeout
		} else {
			time.Sleep(5 * time.Millisecond)
		}
		done.Add(1)
	})
	if done.Load() != int32(len(tenants)) || peak.Load() > 4 {
		t.Fatalf("done=%d peak=%d, want every tenant and at most 4 at once", done.Load(), peak.Load())
	}
	if elapsed := time.Since(started); elapsed > time.Second {
		t.Fatalf("pass took %s; the stuck tenant held the others back", elapsed)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	var calls atomic.Int32
	forTenants(ctx, tenants, 4, time.Second, func(context.Context, shared.ID) { calls.Add(1) })
	if calls.Load() > 4 {
		t.Fatalf("a cancelled pass started %d tenants", calls.Load())
	}
}

// TestTheHeartbeatCoversEveryConfiguredTenantAndTheDefault: each cutover read tenant and the default
// tenant get a writer heartbeat from this replica, under the legacy generation while the tenant has not
// cut over.
func TestTheHeartbeatCoversEveryConfiguredTenantAndTheDefault(t *testing.T) {
	dsn := os.Getenv("SYNAPSE_TEST_DB_DSN")
	if dsn == "" {
		t.Skip("set SYNAPSE_TEST_DB_DSN to run the postgres integration test")
	}
	ctx := context.Background()
	if err := postgres.MigrateLocked(ctx, dsn); err != nil {
		t.Fatal(err)
	}
	pool, err := postgres.Connect(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	tenant := "tenant-heartbeat-" + time.Now().Format("150405.000000000")
	if _, err := pool.Exec(ctx, `INSERT INTO tenants (id, name) VALUES ($1, 'heartbeat-test')`, tenant); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = pool.Exec(context.Background(), `DELETE FROM identity_cutover_writer_heartbeats WHERE tenant_id=$1`, tenant)
		_, _ = pool.Exec(context.Background(), `DELETE FROM tenants WHERE id=$1`, tenant)
	})
	started := time.Now().Add(-time.Second)
	m, err := New(config.Config{IdentityCutoverReadTenants: []string{tenant}}, pool, nil, idgen.SystemClock{}, idgen.RandomID{}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	runCtx, cancel := context.WithTimeout(ctx, 500*time.Millisecond)
	m.HeartbeatTask()(runCtx)
	cancel()
	for _, want := range []string{tenant, shared.TenantOrDefault("").String()} {
		var generation string
		err := pool.QueryRow(ctx, `SELECT generation FROM identity_cutover_writer_heartbeats WHERE tenant_id=$1 AND seen_at >= $2 ORDER BY seen_at DESC LIMIT 1`, want, started).Scan(&generation)
		if err != nil || !strings.HasPrefix(generation, "legacy:") {
			t.Fatalf("tenant %s: generation=%q err=%v, want a fresh legacy heartbeat", want, generation, err)
		}
	}
}

// TestPassesRotateSoEveryTenantIsReached: when every tenant hangs until its own timeout, each pass reaches
// only a few, and successive passes start where the last one stopped, so no tenant is starved.
func TestPassesRotateSoEveryTenantIsReached(t *testing.T) {
	var tenants []shared.ID
	for i := 0; i < 20; i++ {
		tenants = append(tenants, shared.ID(fmt.Sprintf("t%02d", i)))
	}
	reached := map[shared.ID]int{}
	var mu sync.Mutex
	var next int64
	for pass := 0; pass < 5; pass++ {
		passCtx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
		started := forTenants(passCtx, rotate(tenants, next), 4, 50*time.Millisecond, func(ctx context.Context, tenant shared.ID) {
			mu.Lock()
			reached[tenant]++
			mu.Unlock()
			<-ctx.Done()
		})
		cancel()
		next += int64(started)
	}
	for _, tenant := range tenants {
		if reached[tenant] == 0 {
			t.Fatalf("%s never reached in 5 passes: %v", tenant, reached)
		}
	}
}

// TestTwoTasksOnOneMaintenanceEachReachEveryTenant: cleanup and alert passes run side by side, both cut
// short while every tenant hangs; each keeps its own place, so neither starves part of the list.
func TestTwoTasksOnOneMaintenanceEachReachEveryTenant(t *testing.T) {
	var tenants []shared.ID
	for i := 0; i < 16; i++ {
		tenants = append(tenants, shared.ID(fmt.Sprintf("t%02d", i)))
	}
	list := func(context.Context) ([]shared.ID, error) { return tenants, nil }
	m := &Maintenance{}
	reached := map[string]map[shared.ID]bool{"cleanup": {}, "alerts": {}}
	var mu sync.Mutex
	for round := 0; round < 8; round++ {
		var wait sync.WaitGroup
		for task, next := range map[string]*atomic.Int64{"cleanup": &m.cleanupNext, "alerts": &m.alertNext} {
			wait.Add(1)
			go func(task string, next *atomic.Int64) {
				defer wait.Done()
				passTenants(context.Background(), next, list, func() {}, 100*time.Millisecond, 50*time.Millisecond, func(ctx context.Context, tenant shared.ID) {
					mu.Lock()
					reached[task][tenant] = true
					mu.Unlock()
					<-ctx.Done()
				})
			}(task, next)
		}
		wait.Wait()
	}
	for task, seen := range reached {
		if len(seen) != len(tenants) {
			t.Fatalf("%s reached %d of %d tenants in 8 passes", task, len(seen), len(tenants))
		}
	}
}
