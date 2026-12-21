package postgres

import (
	"context"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/blob"
	evidenceuc "github.com/KKloudTarus/synapse-ce/internal/usecase/evidence"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

// captureReservationAudit is an in-test idempotent audit log: one entry per idempotency key.
// The test is about pool liveness between the reservation and the evidence store, so the
// audit log stays out of the pool on purpose.
type captureReservationAudit struct {
	mu      sync.Mutex
	entries []ports.AuditEntry
	keys    map[string]bool
}

func (a *captureReservationAudit) Record(_ context.Context, e ports.AuditEntry) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.entries = append(a.entries, e)
	return nil
}

func (a *captureReservationAudit) RecordOnce(_ context.Context, e ports.AuditEntry) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.keys == nil {
		a.keys = map[string]bool{}
	}
	key := e.Metadata["idempotency_key"]
	if a.keys[key] {
		return nil
	}
	a.keys[key] = true
	a.entries = append(a.entries, e)
	return nil
}

func (a *captureReservationAudit) captured(evidenceID shared.ID) int {
	a.mu.Lock()
	defer a.mu.Unlock()
	n := 0
	for _, e := range a.entries {
		if e.Action == "evidence.captured" && e.Metadata["evidence_id"] == evidenceID.String() {
			n++
		}
	}
	return n
}

type captureReservationClock struct{ at time.Time }

func (c captureReservationClock) Now() time.Time { return c.at }

type captureReservationIDs struct {
	mu sync.Mutex
	n  int
}

func (i *captureReservationIDs) NewID() shared.ID {
	i.mu.Lock()
	defer i.mu.Unlock()
	i.n++
	return shared.ID(fmt.Sprintf("capture-reservation-%d", i.n))
}

// captureReservationFixture opens a ONE-connection pool and wires the evidence service the way
// the API does: the production row-lease reservation and the evidence store share that pool.
func captureReservationFixture(t *testing.T) (context.Context, *evidenceuc.Service, *captureReservationAudit, shared.ID) {
	t.Helper()
	dsn := testDSN(t)
	ctx := shared.WithTenant(context.Background(), "default")
	if err := MigrateLocked(ctx, dsn); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	pool, err := ConnectPool(ctx, dsn, PoolConfig{MaxConns: 1})
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	t.Cleanup(pool.Close)
	if got := pool.Config().MaxConns; got != 1 {
		t.Skipf("the DSN overrides pool_max_conns (%d); this test needs a one-connection pool", got)
	}
	eng := shared.ID("cap-" + randHex(t))
	if _, err := pool.Exec(ctx, `INSERT INTO engagements (id, tenant_id, name) VALUES ($1, 'default', 'capture reservation') ON CONFLICT (id) DO NOTHING`, eng.String()); err != nil {
		t.Fatalf("seed engagement: %v", err)
	}
	audit := &captureReservationAudit{}
	svc, err := evidenceuc.NewService(NewEvidenceStore(pool), blob.NewMemory(), audit,
		captureReservationClock{at: time.Date(2026, 12, 15, 9, 0, 0, 0, time.UTC)}, &captureReservationIDs{})
	if err != nil {
		t.Fatal(err)
	}
	svc.SetCaptureLock(NewLeaseRunLock(pool, "capture-test-"+randHex(t), time.Minute))
	return ctx, svc, audit, eng
}

// countCaptureLinks reads the committed links for the engagement.
func countCaptureLinks(t *testing.T, ctx context.Context, svc *evidenceuc.Service, eng shared.ID) int {
	t.Helper()
	links, err := svc.List(ctx, eng)
	if err != nil {
		t.Fatalf("list evidence: %v", err)
	}
	return len(links)
}

// A keyed capture and its replay complete on a one-connection pool shared by the reservation
// and the evidence store, within a bound, and leave one link and one audit entry.
func TestKeyedCaptureCompletesOnAOneConnectionPool(t *testing.T) {
	ctx, svc, audit, eng := captureReservationFixture(t)
	bounded, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()

	first, replayed, err := svc.CaptureArtifactOnce(bounded, eng, "op@example.com", "key-one", "screenshot", "a.png", []byte("payload-one"), "note")
	if err != nil {
		t.Fatalf("first capture: %v", err)
	}
	if replayed {
		t.Fatal("first capture reported a replay")
	}
	again, replayed, err := svc.CaptureArtifactOnce(bounded, eng, "op@example.com", "key-one", "screenshot", "a.png", []byte("payload-one"), "note")
	if err != nil {
		t.Fatalf("replay: %v", err)
	}
	if !replayed || again.ID != first.ID {
		t.Fatalf("replay = %s replayed=%v, want %s replayed=true", again.ID, replayed, first.ID)
	}
	if bounded.Err() != nil {
		t.Fatalf("capture and replay did not finish within the bound: %v", bounded.Err())
	}
	if n := countCaptureLinks(t, ctx, svc, eng); n != 1 {
		t.Fatalf("evidence links = %d, want 1", n)
	}
	if n := audit.captured(first.ID); n != 1 {
		t.Fatalf("evidence.captured entries = %d, want 1", n)
	}
}

// Distinct keys reserved at the same moment on a one-connection pool all complete: no
// reservation keeps a connection the others need.
func TestKeyedCapturesWithDistinctKeysDoNotStarveAOneConnectionPool(t *testing.T) {
	ctx, svc, audit, eng := captureReservationFixture(t)
	bounded, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()

	const n = 4
	start := make(chan struct{})
	type result struct {
		id  shared.ID
		err error
	}
	results := make([]result, n)
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start
			link, _, err := svc.CaptureArtifactOnce(bounded, eng, "op@example.com", fmt.Sprintf("key-%d", i), "screenshot",
				fmt.Sprintf("%d.png", i), []byte(fmt.Sprintf("payload-%d", i)), "")
			results[i] = result{id: link.ID, err: err}
		}(i)
	}
	close(start)
	wg.Wait()
	if bounded.Err() != nil {
		t.Fatalf("captures did not finish within the bound: %v", bounded.Err())
	}

	// Chain races between the captures are retried inside the reserved seal, so every
	// capture completes in one call.
	for i, r := range results {
		if r.err != nil {
			t.Fatalf("capture %d did not complete: %v", i, r.err)
		}
	}
	if got := countCaptureLinks(t, ctx, svc, eng); got != n {
		t.Fatalf("evidence links = %d, want %d", got, n)
	}
	for i, r := range results {
		if c := audit.captured(r.id); c != 1 {
			t.Fatalf("capture %d: evidence.captured entries = %d, want 1", i, c)
		}
	}
}
