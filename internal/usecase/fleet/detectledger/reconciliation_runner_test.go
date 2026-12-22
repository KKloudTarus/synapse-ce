package detectledger

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"reflect"
	"testing"
	"testing/synctest"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

type detectionTenantStoreStub struct {
	tenants []shared.ID
	err     error
}

func (s detectionTenantStoreStub) ListTenantIDs(context.Context) ([]shared.ID, error) {
	return append([]shared.ID(nil), s.tenants...), s.err
}

type pendingDetectionReconcilerStub struct {
	calls  []shared.ID
	fail   shared.ID
	cancel context.CancelFunc
	done   chan struct{}
}

func (r *pendingDetectionReconcilerStub) ResumePendingDetections(ctx context.Context, after ports.PendingCursor) (int, ports.PendingCursor, error) {
	tenantID, ok := shared.TenantFrom(ctx)
	if !ok {
		return 0, after, errors.New("missing tenant context")
	}
	r.calls = append(r.calls, tenantID)
	if r.cancel != nil {
		r.cancel()
		<-ctx.Done()
	}
	if r.done != nil {
		select {
		case r.done <- struct{}{}:
		default:
		}
	}
	if tenantID == r.fail {
		return 0, after, errors.New("reconcile failure")
	}
	return 1, ports.PendingCursor{}, nil
}

func testDetectionReconciliationLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

func newDetectionReconciliationRunner(
	t *testing.T,
	tenants ports.DetectionReconciliationTenantStore,
	reconciler ports.PendingDetectionReconciler,
) *ReconciliationRunner {
	t.Helper()
	runner, err := NewReconciliationRunner(tenants, reconciler, testDetectionReconciliationLogger())
	if err != nil {
		t.Fatal(err)
	}
	return runner
}

func TestNewReconciliationRunnerRejectsMissingDependencies(t *testing.T) {
	tenants := detectionTenantStoreStub{}
	reconciler := &pendingDetectionReconcilerStub{}
	for _, tc := range []struct {
		name       string
		tenants    ports.DetectionReconciliationTenantStore
		reconciler ports.PendingDetectionReconciler
		log        *slog.Logger
	}{
		{name: "tenant store", reconciler: reconciler, log: testDetectionReconciliationLogger()},
		{name: "reconciler", tenants: tenants, log: testDetectionReconciliationLogger()},
		{name: "logger", tenants: tenants, reconciler: reconciler},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := NewReconciliationRunner(tc.tenants, tc.reconciler, tc.log); !errors.Is(err, shared.ErrValidation) {
				t.Fatalf("NewReconciliationRunner() error = %v, want validation", err)
			}
		})
	}
}

func TestReconciliationRunnerBindsEveryTenant(t *testing.T) {
	reconciler := &pendingDetectionReconcilerStub{}
	runner := newDetectionReconciliationRunner(t, detectionTenantStoreStub{tenants: []shared.ID{"tenant-a", "tenant-b"}}, reconciler)
	if err := runner.RunOnce(context.Background()); err != nil {
		t.Fatalf("RunOnce: %v", err)
	}
	if want := []shared.ID{"tenant-a", "tenant-b"}; !reflect.DeepEqual(reconciler.calls, want) {
		t.Fatalf("reconciliation calls = %#v, want %#v", reconciler.calls, want)
	}
}

func TestReconciliationRunnerReturnsTenantDiscoveryFailure(t *testing.T) {
	want := errors.New("tenant discovery failure")
	runner := newDetectionReconciliationRunner(t, detectionTenantStoreStub{err: want}, &pendingDetectionReconcilerStub{})
	if err := runner.RunOnce(context.Background()); !errors.Is(err, want) {
		t.Fatalf("RunOnce() error = %v, want discovery failure", err)
	}
}

type pendingVisitFunc func(context.Context, ports.PendingCursor) (int, ports.PendingCursor, error)

func (f pendingVisitFunc) ResumePendingDetections(ctx context.Context, after ports.PendingCursor) (int, ports.PendingCursor, error) {
	return f(ctx, after)
}

func TestReconciliationRunnerKeepsPositionsOnlyForDiscoveredTenants(t *testing.T) {
	tenants := &detectionTenantStoreStub{tenants: []shared.ID{"a", "b"}}
	seen := map[shared.ID]ports.PendingCursor{}
	runner := newDetectionReconciliationRunner(t, tenants, pendingVisitFunc(func(ctx context.Context, after ports.PendingCursor) (int, ports.PendingCursor, error) {
		id, _ := shared.TenantFrom(ctx)
		seen[id] = after
		return 0, ports.PendingCursor{EngagementID: id, DetectionID: "partial"}, context.DeadlineExceeded
	}))
	visit := func() {
		t.Helper()
		clear(seen)
		if err := runner.RunOnce(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	visit()
	tenants.err = errors.New("discovery unavailable")
	if err := runner.RunOnce(t.Context()); !errors.Is(err, tenants.err) {
		t.Fatal(err)
	}
	tenants.err = nil
	tenants.tenants = []shared.ID{"b"}
	visit()
	b := ports.PendingCursor{EngagementID: "b", DetectionID: "partial"}
	if !reflect.DeepEqual(seen, map[shared.ID]ports.PendingCursor{"b": b}) {
		t.Fatalf("visit after discovery recovered = %+v, want B's continuation", seen)
	}
	tenants.tenants = []shared.ID{"a", "b"}
	visit()
	if !reflect.DeepEqual(seen, map[shared.ID]ports.PendingCursor{"a": {}, "b": b}) {
		t.Fatalf("rediscovered tenant A should start fresh while B resumes: %+v", seen)
	}
}

func TestReconciliationRunnerCancelsAnOverlappingSweepWhileTheOwnerContinues(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		release := make(chan struct{})
		calls := 0
		runner := newDetectionReconciliationRunner(t, detectionTenantStoreStub{tenants: []shared.ID{"a"}}, pendingVisitFunc(func(ctx context.Context, after ports.PendingCursor) (int, ports.PendingCursor, error) {
			calls++
			select {
			case <-release:
				return 1, ports.PendingCursor{}, nil
			case <-ctx.Done():
				return 0, after, ctx.Err()
			}
		}))
		owner := make(chan error, 1)
		go func() { owner <- runner.RunOnce(t.Context()) }()
		synctest.Wait()
		ctx, stop := context.WithCancel(t.Context())
		waiter := make(chan error, 1)
		go func() { waiter <- runner.RunOnce(ctx) }()
		synctest.Wait()
		stop()
		err := <-waiter
		close(release)
		if ownerErr := <-owner; ownerErr != nil || !errors.Is(err, context.Canceled) || calls != 1 {
			t.Fatalf("owner %v, waiter %v, visits %d; want the owner alone to complete", ownerErr, err, calls)
		}
	})
}

func TestReconciliationRunnerContinuesAfterTenantFailureAndSkipsZeroTenant(t *testing.T) {
	reconciler := &pendingDetectionReconcilerStub{fail: "tenant-a"}
	runner := newDetectionReconciliationRunner(t, detectionTenantStoreStub{tenants: []shared.ID{"tenant-a", "", "tenant-b"}}, reconciler)
	if err := runner.RunOnce(context.Background()); err != nil {
		t.Fatalf("RunOnce: %v", err)
	}
	if want := []shared.ID{"tenant-a", "tenant-b"}; !reflect.DeepEqual(reconciler.calls, want) {
		t.Fatalf("calls after failed and invalid tenants = %#v, want %#v", reconciler.calls, want)
	}
}

func TestReconciliationRunnerHonorsCancellation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		for _, tenants := range [][]shared.ID{{"tenant-a", "tenant-b"}, {"tenant-a"}} {
			ctx, cancel := context.WithCancel(t.Context())
			reconciler := &pendingDetectionReconcilerStub{cancel: cancel}
			runner := newDetectionReconciliationRunner(t, detectionTenantStoreStub{tenants: tenants}, reconciler)
			started := time.Now()
			if err := runner.RunOnce(ctx); !errors.Is(err, context.Canceled) {
				t.Fatalf("RunOnce(%v) error = %v, want context.Canceled", tenants, err)
			}
			if elapsed := time.Since(started); elapsed != 0 {
				t.Fatalf("parent cancellation took %v of virtual time to reach the active visit", elapsed)
			}
			if want := []shared.ID{"tenant-a"}; !reflect.DeepEqual(reconciler.calls, want) {
				t.Fatalf("calls after cancellation = %#v, want %#v", reconciler.calls, want)
			}
		}
	})
}

func TestReconciliationRunnerRejectsCanceledContextBeforeDiscovery(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	runner := newDetectionReconciliationRunner(t, detectionTenantStoreStub{tenants: []shared.ID{"tenant-a"}}, &pendingDetectionReconcilerStub{})
	if err := runner.RunOnce(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("RunOnce() error = %v, want context.Canceled", err)
	}
}

func TestReconciliationRunnerPeriodicStopsOnCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	reconciler := &pendingDetectionReconcilerStub{done: make(chan struct{}, 1)}
	runner := newDetectionReconciliationRunner(t, detectionTenantStoreStub{tenants: []shared.ID{"tenant-a"}}, reconciler)
	stopped := make(chan struct{})
	go func() {
		runner.RunPeriodic(ctx, time.Millisecond)
		close(stopped)
	}()
	select {
	case <-reconciler.done:
		cancel()
	case <-time.After(time.Second):
		t.Fatal("periodic reconciliation did not run")
	}
	select {
	case <-stopped:
	case <-time.After(time.Second):
		t.Fatal("periodic reconciliation did not stop after cancellation")
	}
}

// Every tenant visit continues that tenant's unfinished correlations, and a failure there does not stop
// the repair of pending detections.
func TestReconciliationRunnerResumesCorrelationPerTenant(t *testing.T) {
	reconciler := &pendingDetectionReconcilerStub{}
	runner := newDetectionReconciliationRunner(t, detectionTenantStoreStub{tenants: []shared.ID{"tenant-a", "tenant-b"}}, reconciler)
	var resumed []shared.ID
	runner.SetCorrelationResume(func(ctx context.Context) error {
		tenant, _ := shared.TenantFrom(ctx)
		resumed = append(resumed, tenant)
		return errors.New("state store down")
	})
	if err := runner.RunOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	want := []shared.ID{"tenant-a", "tenant-b"}
	if !reflect.DeepEqual(resumed, want) || !reflect.DeepEqual(reconciler.calls, want) {
		t.Fatalf("resumed = %v, reconciled = %v, want %v for both", resumed, reconciler.calls, want)
	}
}
