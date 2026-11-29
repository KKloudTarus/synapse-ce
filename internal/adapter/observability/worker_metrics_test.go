package observability

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/KKloudTarus/synapse-ce/internal/usecase/leaderuc"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/worker"
)

var testKinds = []string{"sca_scan", "recon_run", "notification_delivery"}

func newTestWorkerMetrics(t *testing.T, role string) (*WorkerMetrics, *prometheus.Registry) {
	t.Helper()
	registry := prometheus.NewRegistry()
	m, err := NewWorkerMetrics(registry, role, testKinds)
	if err != nil {
		t.Fatal(err)
	}
	return m, registry
}

// allowedWorkerLabels is the complete label vocabulary of the worker series. A value outside it is
// an unbounded label and fails the test.
func allowedWorkerLabels() map[string][]string {
	var claims, phases, results, transitions, ends []string
	for _, v := range worker.ClaimOutcomes() {
		claims = append(claims, string(v))
	}
	for _, v := range worker.RunPhases() {
		phases = append(phases, string(v))
	}
	for _, v := range worker.RunResults() {
		results = append(results, string(v))
	}
	for _, v := range worker.Transitions() {
		transitions = append(transitions, string(v))
	}
	for _, v := range leaderuc.TaskEnds() {
		ends = append(ends, string(v))
	}
	outcomes := append(append(claims, ends...), "")
	return map[string][]string{
		"role":       WorkerRoles(),
		"kind":       append(slices.Clone(testKinds), OtherKind),
		"outcome":    outcomes,
		"phase":      phases,
		"result":     results,
		"transition": transitions,
		"check":      append(LaunchGateChecks(), OtherValue),
		"status":     append(LaunchGateStatuses(), OtherValue),
	}
}

func assertBoundedWorkerLabels(t *testing.T, registry *prometheus.Registry) int {
	t.Helper()
	families, err := registry.Gather()
	if err != nil {
		t.Fatal(err)
	}
	allowed := allowedWorkerLabels()
	series := 0
	for _, family := range families {
		if !strings.HasPrefix(family.GetName(), "synapse_worker_") {
			continue
		}
		for _, metric := range family.GetMetric() {
			series++
			for _, label := range metric.GetLabel() {
				values, known := allowed[label.GetName()]
				if !known {
					t.Fatalf("%s has label %q outside the fixed label names", family.GetName(), label.GetName())
				}
				if !slices.Contains(values, label.GetValue()) {
					t.Fatalf("%s{%s=%q} is outside the fixed set %v", family.GetName(), label.GetName(), label.GetValue(), values)
				}
			}
		}
	}
	return series
}

// TestWorkerMetricLabelsStayBounded drives every observer method with hostile kinds, check names and
// statuses, then checks that every exported label value is in its fixed set.
func TestWorkerMetricLabelsStayBounded(t *testing.T) {
	for _, role := range WorkerRoles() {
		t.Run(role, func(t *testing.T) {
			m, registry := newTestWorkerMetrics(t, role)
			obs := m.ClaimObserver(append(slices.Clone(testKinds), "unregistered_handler"))
			hostile := []string{"sca_scan", "tenant-42/../../etc", "", strings.Repeat("x", 4096), "recon_run\n", "other"}
			for _, kind := range hostile {
				for _, outcome := range append(worker.ClaimOutcomes(), "bogus") {
					obs.ObserveClaim(outcome, kind, time.Millisecond)
				}
				obs.ObserveRunPhase(kind, worker.PhaseNone, worker.PhaseRunning)
				obs.ObserveRunPhase(kind, worker.PhaseRunning, "bogus")
				obs.ObserveRunPhase(kind, "bogus", worker.PhaseNone)
				for _, result := range append(worker.RunResults(), "bogus") {
					obs.ObserveRunResult(kind, result, time.Second)
				}
				for _, transition := range append(worker.Transitions(), "bogus") {
					obs.ObserveTransitionError(kind, transition)
				}
				m.ObserveLaunchGateCheck(kind, kind)
			}
			for _, check := range LaunchGateChecks() {
				m.ObserveLaunchGateCheck(check, "fail")
			}
			m.ObserveSingletonLeader(true)
			m.ObserveSingletonGroup(true)
			for _, end := range append(leaderuc.TaskEnds(), "bogus") {
				m.ObserveSingletonTaskEnd(end)
			}
			m.SetReady(true)
			m.MarkStopping()
			series := assertBoundedWorkerLabels(t, registry)
			// The ceiling for this kind set: per kind 1 claimed + 1 in-flight + 1 histogram + 9 results
			// + 7 transitions, for 3 kinds and other, plus fixed families.
			if limit := 200; series > limit {
				t.Fatalf("%d worker series, want at most %d", series, limit)
			}
		})
	}
}

func TestNewWorkerMetricsRejectsUnboundedInput(t *testing.T) {
	for _, tc := range []struct {
		name  string
		role  string
		kinds []string
	}{
		{"unknown role", "tenant-a", testKinds},
		{"empty role", "", testKinds},
		{"empty kind", "execution", []string{""}},
		{"reserved kind", "execution", []string{OtherKind}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := NewWorkerMetrics(prometheus.NewRegistry(), tc.role, tc.kinds); err == nil {
				t.Fatal("want an error")
			}
		})
	}
	if _, err := NewWorkerMetrics(nil, "execution", testKinds); err == nil {
		t.Fatal("nil registry accepted")
	}
}

func gaugeValue(t *testing.T, registry *prometheus.Registry, name string, labels map[string]string) float64 {
	t.Helper()
	families, err := registry.Gather()
	if err != nil {
		t.Fatal(err)
	}
	for _, family := range families {
		if family.GetName() != name {
			continue
		}
		for _, metric := range family.GetMetric() {
			matched := 0
			for _, label := range metric.GetLabel() {
				if want, ok := labels[label.GetName()]; ok && want == label.GetValue() {
					matched++
				}
			}
			if matched == len(labels) {
				if metric.GetGauge() != nil {
					return metric.GetGauge().GetValue()
				}
				return metric.GetCounter().GetValue()
			}
		}
	}
	t.Fatalf("%s%v not found", name, labels)
	return 0
}

// TestWorkerMetricsTrackPhasesAndResults: in-flight and phase gauges return to zero when a run ends,
// and the last launch gate status per check is the only one set.
func TestWorkerMetricsTrackPhasesAndResults(t *testing.T) {
	m, registry := newTestWorkerMetrics(t, "execution")
	obs := m.ClaimObserver([]string{"sca_scan"})
	obs.ObserveClaim(worker.ClaimJob, "sca_scan", time.Millisecond)
	obs.ObserveRunPhase("sca_scan", worker.PhaseNone, worker.PhaseRunning)
	obs.ObserveRunPhase("sca_scan", worker.PhaseRunning, worker.PhaseDraining)
	if got := gaugeValue(t, registry, "synapse_worker_runs_in_flight", map[string]string{"kind": "sca_scan"}); got != 1 {
		t.Fatalf("in flight = %v, want 1", got)
	}
	if got := gaugeValue(t, registry, "synapse_worker_runs_by_phase", map[string]string{"phase": "draining"}); got != 1 {
		t.Fatalf("draining = %v, want 1", got)
	}
	obs.ObserveRunPhase("sca_scan", worker.PhaseDraining, worker.PhaseNone)
	obs.ObserveRunResult("sca_scan", worker.ResultReleased, time.Second)
	for _, phase := range worker.RunPhases() {
		if got := gaugeValue(t, registry, "synapse_worker_runs_by_phase", map[string]string{"phase": string(phase)}); got != 0 {
			t.Fatalf("%s = %v after the run ended, want 0", phase, got)
		}
	}
	if got := gaugeValue(t, registry, "synapse_worker_runs_in_flight", map[string]string{"kind": "sca_scan"}); got != 0 {
		t.Fatalf("in flight = %v after the run ended, want 0", got)
	}
	if got := gaugeValue(t, registry, "synapse_worker_runs_total", map[string]string{"kind": "sca_scan", "result": "released"}); got != 1 {
		t.Fatalf("released = %v, want 1", got)
	}
	if got := gaugeValue(t, registry, "synapse_worker_jobs_claimed_total", map[string]string{"kind": "sca_scan", "role": "execution"}); got != 1 {
		t.Fatalf("claimed = %v, want 1", got)
	}
	m.ObserveLaunchGateCheck("broker", "fail")
	m.ObserveLaunchGateCheck("broker", "pass")
	if gaugeValue(t, registry, "synapse_worker_launch_gate_check", map[string]string{"check": "broker", "status": "pass"}) != 1 ||
		gaugeValue(t, registry, "synapse_worker_launch_gate_check", map[string]string{"check": "broker", "status": "fail"}) != 0 {
		t.Fatal("launch gate gauge keeps a stale status")
	}
	m.SetReady(true)
	m.MarkStopping()
	if gaugeValue(t, registry, "synapse_worker_ready", nil) != 0 || gaugeValue(t, registry, "synapse_worker_stopping", nil) != 1 {
		t.Fatal("stopping must clear readiness")
	}
	m.SetReady(true) // the claim loops start after SIGTERM arrived
	if gaugeValue(t, registry, "synapse_worker_ready", nil) != 0 {
		t.Fatal("readiness came back after stopping")
	}
}

// TestClaimObserverDoesNotAllocate: the claim path does no allocation, so the per-job cost is a map
// lookup and a few atomic adds.
func TestClaimObserverDoesNotAllocate(t *testing.T) {
	m, _ := newTestWorkerMetrics(t, "execution")
	obs := m.ClaimObserver(testKinds)
	allocs := testing.AllocsPerRun(1000, func() {
		obs.ObserveClaim(worker.ClaimJob, "sca_scan", time.Millisecond)
		obs.ObserveRunPhase("sca_scan", worker.PhaseNone, worker.PhaseRunning)
		obs.ObserveRunPhase("sca_scan", worker.PhaseRunning, worker.PhaseNone)
		obs.ObserveRunResult("sca_scan", worker.ResultCompleted, time.Second)
		obs.ObserveClaim(worker.ClaimEmpty, "", time.Millisecond)
		obs.ObserveRunResult("unknown", worker.ResultUnsupported, 0)
	})
	if allocs != 0 {
		t.Fatalf("claim path allocates %v times per job, want 0", allocs)
	}
}

func BenchmarkClaimObserverPerJob(b *testing.B) {
	m, err := NewWorkerMetrics(prometheus.NewRegistry(), "execution", testKinds)
	if err != nil {
		b.Fatal(err)
	}
	obs := m.ClaimObserver(testKinds)
	b.ReportAllocs()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			obs.ObserveClaim(worker.ClaimJob, "sca_scan", time.Millisecond)
			obs.ObserveRunPhase("sca_scan", worker.PhaseNone, worker.PhaseRunning)
			obs.ObserveRunPhase("sca_scan", worker.PhaseRunning, worker.PhaseNone)
			obs.ObserveRunResult("sca_scan", worker.ResultCompleted, time.Second)
		}
	})
}
