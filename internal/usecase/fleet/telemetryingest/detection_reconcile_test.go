package telemetryingest

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
)

type heldDetectionPass struct {
	ctx     context.Context
	release chan struct{}
}

type detectionPasses chan heldDetectionPass

func (passes detectionPasses) ReconcilePendingDetections(ctx context.Context) (int, error) {
	pass := heldDetectionPass{ctx: ctx, release: make(chan struct{})}
	passes <- pass
	select {
	case <-pass.release:
		return 1, nil
	case <-ctx.Done():
		return 0, ctx.Err()
	}
}

func (passes detectionPasses) next(t *testing.T, want shared.ID) heldDetectionPass {
	t.Helper()
	synctest.Wait()
	select {
	case pass := <-passes:
		if got, ok := shared.TenantFrom(pass.ctx); !ok || got != want {
			t.Fatalf("pass tenant = %q, want %q", got, want)
		}
		return pass
	default:
		t.Fatalf("no eager detection pass for %q", want)
		return heldDetectionPass{}
	}
}

func TestIngestCoalescesDetectionReconciliationAcrossConcurrentBatches(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const batches = 8 // the stream's optimistic retry budget allows 8 concurrent writers
		h := newHarness(t)
		lifetime, stop := context.WithCancel(t.Context())
		defer stop()
		passes := make(detectionPasses, batches)
		h.svc.SetDetectionReconciler(lifetime, passes)
		if _, err := h.svc.Ingest(h.ctx, "agent-1", h.signedBatch(1, 1, 0, "e1")); err != nil {
			t.Fatal(err)
		}
		first := passes.next(t, tenant)

		var wg sync.WaitGroup
		for seq := uint64(2); seq <= batches; seq++ {
			batch := h.signedBatch(1, seq, seq-1, shared.ID(fmt.Sprintf("e%d", seq)))
			wg.Go(func() {
				if got, err := h.svc.Ingest(h.ctx, "agent-1", batch); err != nil || !got.Accepted {
					t.Errorf("batch %d = %+v, %v", seq, got, err)
				}
			})
		}
		wg.Wait()
		synctest.Wait()
		if len(passes) != 0 {
			t.Fatalf("%d passes started while the first was blocked", len(passes))
		}
		if state, err := h.transport.StreamState(h.ctx, "agent-1", h.stream, 1); err != nil || state.Contiguous != batches {
			t.Fatalf("stream state = %+v, %v; want ACK %d", state, err, batches)
		}

		close(first.release)
		second := passes.next(t, tenant)
		close(second.release)
		synctest.Wait()
		if len(passes) != 0 {
			t.Fatalf("%d extra passes after the post-commit pass", len(passes))
		}
	})
}

func TestDetectionRepairUsesTheServiceLifetimeAndOnlyTheRequestTenant(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		lifetime, stop := context.WithCancel(t.Context())
		defer stop()
		passes := make(detectionPasses, 4)
		runs := newDetectionReconcileRuns(lifetime, passes)
		runs.schedule(context.Background())
		synctest.Wait()
		if len(passes) != 0 {
			t.Fatal("a request without a tenant scheduled detection repair")
		}

		type requestKey struct{}
		request, finish := context.WithCancel(context.WithValue(context.Background(), requestKey{}, "agent-credential"))
		defer finish()
		tenantA := shared.WithTenant(request, "tenant-a")
		runs.schedule(tenantA)
		a := passes.next(t, "tenant-a")
		finish()
		if a.ctx.Err() != nil || a.ctx.Value(requestKey{}) != nil {
			t.Fatal("background repair inherited the requesting agent's cancellation or credentials")
		}

		runs.schedule(shared.WithTenant(context.Background(), "tenant-b"))
		b := passes.next(t, "tenant-b")
		runs.schedule(tenantA)
		stop()
		synctest.Wait()
		if !errors.Is(a.ctx.Err(), context.Canceled) || !errors.Is(b.ctx.Err(), context.Canceled) || len(passes) != 0 {
			t.Fatalf("shutdown left active or queued passes: A %v, B %v, queued %d", a.ctx.Err(), b.ctx.Err(), len(passes))
		}
		runs.schedule(tenantA)
		synctest.Wait()
		if len(passes) != 0 {
			t.Fatal("a pass started after shutdown")
		}
	})
}

func TestDetectionRepairBoundsConcurrentTenantsAndReusesFreedSlots(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		lifetime, stop := context.WithCancel(t.Context())
		defer stop()
		passes := make(detectionPasses, maxEagerDetectionTenants+1)
		runs := newDetectionReconcileRuns(lifetime, passes)
		var active []heldDetectionPass
		for i := range maxEagerDetectionTenants {
			tenantID := shared.ID(fmt.Sprintf("tenant-%d", i))
			runs.schedule(shared.WithTenant(context.Background(), tenantID))
			active = append(active, passes.next(t, tenantID))
		}
		overflow := shared.WithTenant(context.Background(), "tenant-overflow")
		runs.schedule(overflow)
		synctest.Wait()
		if len(passes) != 0 {
			t.Fatal("a saturated scheduler started another tenant's pass")
		}

		close(active[0].release)
		synctest.Wait()
		runs.schedule(overflow)
		passes.next(t, "tenant-overflow")
	})
}

func TestDetectionRepairTimesOutAStuckPass(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		lifetime, stop := context.WithCancel(t.Context())
		defer stop()
		passes := make(detectionPasses, 2)
		runs := newDetectionReconcileRuns(lifetime, passes)
		request := shared.WithTenant(context.Background(), tenant)
		runs.schedule(request)
		pass := passes.next(t, tenant)
		time.Sleep(eagerDetectionTimeout) // virtual time inside synctest
		synctest.Wait()
		if !errors.Is(pass.ctx.Err(), context.DeadlineExceeded) {
			t.Fatalf("stuck pass ended with %v, want deadline exceeded", pass.ctx.Err())
		}
		runs.schedule(request)
		passes.next(t, tenant)
	})
}

func TestDetectionRepairRecoversFromPanicAndRedactsPassDiagnostics(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var logs bytes.Buffer
		previous := slog.Default()
		slog.SetDefault(slog.New(slog.NewTextHandler(&logs, nil)))
		defer slog.SetDefault(previous)
		const private = "agent-2 private detection"
		calls := 0
		runs := newDetectionReconcileRuns(t.Context(), detectionRepairFunc(func(context.Context) (int, error) {
			calls++
			if calls == 1 {
				panic(private)
			}
			return 0, errors.New(private)
		}))
		ctx := shared.WithTenant(context.Background(), tenant)
		for range 2 {
			runs.schedule(ctx)
			synctest.Wait()
		}
		if calls != 2 || !strings.Contains(logs.String(), "panicked") || !strings.Contains(logs.String(), "failed") || strings.Contains(logs.String(), private) {
			t.Fatalf("recovery made %d calls and logged %q", calls, logs.String())
		}
	})
}
