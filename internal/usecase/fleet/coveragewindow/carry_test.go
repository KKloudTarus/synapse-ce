package coveragewindow

import (
	"context"
	"errors"
	"reflect"
	"testing"
	"testing/synctest"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/detection"
	"github.com/KKloudTarus/synapse-ce/internal/domain/sensorstate"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/persistence/memory"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

type carryReader struct {
	*memory.SensorStateStore
	read func(time.Time) error
}

func (r carryReader) ListCoverageSensorStates(ctx context.Context, q ports.CoverageSensorStateQuery) ([]sensorstate.Observation, error) {
	rows, err := r.SensorStateStore.ListCoverageSensorStates(ctx, q)
	if err == nil && r.read != nil {
		err = r.read(q.Since)
	}
	return rows, err
}

func TestSensorCarryResumesAfterInterruptedPage(t *testing.T) {
	ctx := shared.WithTenant(t.Context(), "tenant-a")
	other := shared.WithTenant(t.Context(), "tenant-b")
	states := &carryReader{SensorStateStore: memory.NewSensorStateStore()}
	store := memory.NewCoverageWindowStore()
	transport := memory.NewTelemetryTransportStore()
	start := time.Date(2026, 8, 27, 12, 0, 0, 0, time.UTC)
	at := func(n int) time.Time { return start.Add(time.Duration(n) * DefaultInterval) }
	newService := func() *Service {
		t.Helper()
		svc, err := NewService(states, transport, transport, store, fixedClock{now: at(100)})
		if err != nil {
			t.Fatal(err)
		}
		return svc
	}
	active := coverageObservation("initial", at(-1), detection.StateActive, "")
	network := active.States[0]
	network.Class = detection.ClassNetwork
	active.States = append(active.States, network)
	recovery := coverageObservation("recovered", at(7), detection.StateActive, "")
	for _, c := range []context.Context{ctx, other} {
		for _, state := range []sensorstate.Observation{active, recovery} {
			if err := states.AppendSensorState(c, state); err != nil {
				t.Fatal(err)
			}
		}
	}
	svc := newService()
	base := ComposeRequest{AgentID: active.AgentID, AssetID: active.AssetID, HostID: active.HostID}
	seed := func(c context.Context, req ComposeRequest, since, until time.Time) {
		t.Helper()
		req.Since, req.Until = since, until
		if _, err := svc.Compose(c, req); err != nil {
			t.Fatal(err)
		}
	}
	for _, n := range []int{0, 1, 4, 7, 8, 10} {
		seed(ctx, base, at(n), at(n+1))
	}
	seed(other, base, at(2), at(3))
	for i := range 3 {
		foreign := base
		switch i {
		case 0:
			foreign.HostID = "host-2"
		case 1:
			foreign.AssetID = "asset-2"
		case 2:
			foreign.AgentID = "agent-2"
		}
		seed(ctx, foreign, at(2), at(3))
	}
	seed(ctx, base, at(2), at(4))
	seed(ctx, base, at(2).Add(time.Second), at(3).Add(time.Second))
	rows := func(c context.Context) []sensorstate.CoverageWindow {
		t.Helper()
		windows, err := store.ListCoverageWindows(c, ports.CoverageWindowQuery{})
		if err != nil {
			t.Fatal(err)
		}
		return windows
	}
	before, unrelated := rows(ctx), rows(other)
	failure := coverageObservation("delayed", at(0), detection.StateFailed, "offline")
	if err := states.AppendSensorState(ctx, failure); err != nil {
		t.Fatal(err)
	}
	req := ports.CoverageReconcileRequest{AgentID: base.AgentID, AssetID: base.AssetID, HostID: base.HostID, SensorReportID: failure.ReportID, Since: at(0), Until: at(0)}
	reconcile := func(bound int) error {
		t.Helper()
		r, err := NewReconciler(newService(), DefaultInterval, bound)
		if err != nil {
			t.Fatal(err)
		}
		return r.ReconcileCoverage(ctx, req)
	}
	req.SensorReportID = "absent"
	if err := reconcile(1); !errors.Is(err, shared.ErrValidation) || !reflect.DeepEqual(rows(ctx), before) {
		t.Fatalf("missing source report changed coverage: %v", err)
	}
	req.SensorReportID = failure.ReportID
	var reads []time.Time
	interrupted := errors.New("source interrupted")
	states.read = func(atTime time.Time) error {
		reads = append(reads, atTime)
		if atTime.Equal(at(1)) {
			return interrupted
		}
		return nil
	}
	if err := reconcile(3); !errors.Is(err, interrupted) || !reflect.DeepEqual(rows(ctx), before) {
		t.Fatalf("failed page published partial coverage: %v", err)
	}
	states.read = func(atTime time.Time) error { reads = append(reads, atTime); return nil }
	for i, n := range []int{0, 1, 4, 7, 8} {
		reads = nil
		err := reconcile(1)
		if n == 8 && err != nil || n != 8 && !errors.Is(err, shared.ErrSaturated) {
			t.Fatalf("page %d: %v", i, err)
		}
		if len(reads) != 1 || !reads[0].Equal(at(n)) {
			t.Fatalf("page %d read starts %v, want only %v", i, reads, at(n))
		}
		if got, want := len(rows(ctx)), len(before)+min(i+1, 4); got != want {
			t.Fatalf("page %d: %d revisions, want %d", i, got, want)
		}
	}
	after := rows(ctx)
	if err := reconcile(1); err != nil || !reflect.DeepEqual(rows(ctx), after) || !reflect.DeepEqual(rows(other), unrelated) {
		t.Fatalf("completed retry changed revisions or another tenant: %v", err)
	}
	for _, n := range []int{0, 1, 4, 7, 8, 10} {
		q := ports.CoverageWindowQuery{AgentID: base.AgentID, AssetID: base.AssetID, HostID: base.HostID, Since: at(n), Until: at(n + 1)}
		got, err := store.ListCoverageWindowsBounded(ctx, q, 1)
		if err != nil || len(got) != 1 || got[0].Vector.Network != 100 || (n <= 7 && got[0].Vector.Process != 0) || (n > 7 && got[0].Vector.Process != 100) {
			t.Fatalf("latest window %d = %+v, %v", n, got, err)
		}
	}
}

func TestSlowSensorCarryCommitsProgressBeforeSenderTimeout(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx := shared.WithTenant(t.Context(), "tenant")
		start := time.Now().UTC().Truncate(DefaultInterval)
		states := &carryReader{SensorStateStore: memory.NewSensorStateStore()}
		store := memory.NewCoverageWindowStore()
		sources := &sourceFixture{}
		svc, err := NewService(states, sources, sources, store, fixedClock{now: start.Add(time.Hour)})
		if err != nil {
			t.Fatal(err)
		}
		active := coverageObservation("active", start.Add(-time.Minute), detection.StateActive, "")
		if err := states.AppendSensorState(ctx, active); err != nil {
			t.Fatal(err)
		}
		q := ComposeRequest{AgentID: active.AgentID, AssetID: active.AssetID, HostID: active.HostID}
		for i := range 4 {
			q.Since = start.Add(time.Duration(i) * DefaultInterval)
			q.Until = q.Since.Add(DefaultInterval)
			if _, err := svc.Compose(ctx, q); err != nil {
				t.Fatal(err)
			}
		}
		failure := coverageObservation("late", start, detection.StateFailed, "offline")
		if err := states.AppendSensorState(ctx, failure); err != nil {
			t.Fatal(err)
		}
		var reads []time.Time
		states.read = func(at time.Time) error {
			reads = append(reads, at)
			time.Sleep(11 * time.Second)
			return nil
		}
		request := ports.CoverageReconcileRequest{AgentID: q.AgentID, AssetID: q.AssetID, HostID: q.HostID, SensorReportID: failure.ReportID, Since: start, Until: start}
		for i := range 5 {
			r, err := NewReconciler(svc, DefaultInterval, DefaultMaxAffectedWindows)
			if err != nil {
				t.Fatal(err)
			}
			call, cancel := context.WithTimeout(ctx, 30*time.Second)
			err = r.ReconcileCoverage(call, request)
			cancel()
			if (i < 3 && !errors.Is(err, shared.ErrSaturated)) || (i >= 3 && err != nil) {
				t.Fatalf("attempt %d: %v", i, err)
			}
			rows, err := store.ListCoverageWindows(ctx, ports.CoverageWindowQuery{})
			if err != nil || len(rows) != 4+min(i+1, 4) || len(reads) != min(i+1, 4) {
				t.Fatalf("attempt %d: %d revisions, reads=%v, err=%v", i, len(rows), reads, err)
			}
		}
		for i, at := range reads {
			if !at.Equal(start.Add(time.Duration(i) * DefaultInterval)) {
				t.Fatalf("unexpected replay order %v", reads)
			}
		}
	})
}

func TestSensorCarrySerializesConcurrentOrdinaryComposition(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx := shared.WithTenant(t.Context(), "tenant")
		start := time.Date(2026, 8, 27, 12, 0, 0, 0, time.UTC)
		states := memory.NewSensorStateStore()
		store := memory.NewCoverageWindowStore()
		sources := &sourceFixture{}
		active := coverageObservation("active", start.Add(-time.Minute), detection.StateActive, "")
		if err := states.AppendSensorState(ctx, active); err != nil {
			t.Fatal(err)
		}
		paused, release := make(chan struct{}), make(chan struct{})
		stale := carryReader{SensorStateStore: states, read: func(time.Time) error { close(paused); <-release; return nil }}
		clock := fixedClock{now: start.Add(time.Hour)}
		ordinary, err := NewService(stale, sources, sources, store, clock)
		if err != nil {
			t.Fatal(err)
		}
		repair, err := NewService(states, sources, sources, store, clock)
		if err != nil {
			t.Fatal(err)
		}
		r, err := NewReconciler(repair, DefaultInterval, 2)
		if err != nil {
			t.Fatal(err)
		}
		q := ComposeRequest{AgentID: active.AgentID, AssetID: active.AssetID, HostID: active.HostID, Since: start.Add(DefaultInterval), Until: start.Add(2 * DefaultInterval)}
		done := make(chan error, 2)
		go func() { _, err := ordinary.Compose(ctx, q); done <- err }()
		<-paused
		failure := coverageObservation("failure", start, detection.StateFailed, "offline")
		if err := states.AppendSensorState(ctx, failure); err != nil {
			t.Fatal(err)
		}
		go func() {
			done <- r.ReconcileCoverage(ctx, ports.CoverageReconcileRequest{AgentID: q.AgentID, AssetID: q.AssetID, HostID: q.HostID, SensorReportID: failure.ReportID, Since: start, Until: start})
		}()
		synctest.Wait()
		close(release)
		for range 2 {
			if err := <-done; err != nil {
				t.Fatal(err)
			}
		}
		rows, err := store.ListCoverageWindows(ctx, ports.CoverageWindowQuery{Since: q.Since, Until: q.Until})
		if err != nil || len(rows) != 2 || rows[0].Vector.Process != 0 || rows[1].Vector.Process != 100 {
			t.Fatalf("stale successor escaped repair: %+v, %v", rows, err)
		}
	})
}
