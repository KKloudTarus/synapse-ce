package observability

import (
	"errors"
	"fmt"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/KKloudTarus/synapse-ce/internal/usecase/leaderuc"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/worker"
)

// OtherKind is the kind label of any job kind outside the registered set. A kind comes from a queue
// row, so it never becomes a label value on its own.
const OtherKind = "other"

// OtherValue is the label value of a launch gate check name or status outside its fixed set.
const OtherValue = "other"

// workerRoles is the fixed role label set: the worker profiles synapse-worker accepts.
var workerRoles = []string{"control", "execution", "all", "integrations", "lifecycle", "notifications"}

// launchGateChecks and launchGateStatuses are the fixed launch gate label sets.
var (
	launchGateChecks   = []string{"units", "broker", "dependencies", "sandbox"}
	launchGateStatuses = []string{"pass", "fail", "skip"}
)

// WorkerRoles returns the role label values a worker metric can carry.
func WorkerRoles() []string { return slices.Clone(workerRoles) }

// LaunchGateChecks returns the launch gate check names the gate metric carries; any other is OtherValue.
func LaunchGateChecks() []string { return slices.Clone(launchGateChecks) }

// LaunchGateStatuses returns the launch gate statuses the gate metric carries; any other is OtherValue.
func LaunchGateStatuses() []string { return slices.Clone(launchGateStatuses) }

var (
	claimDurationBuckets = []float64{0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5}
	runDurationBuckets   = []float64{0.1, 0.5, 1, 5, 15, 30, 60, 120, 300, 600, 1800, 3600, 7200}
)

// WorkerMetrics are the claim-loop, readiness, drain, launch gate and singleton series of one
// synapse-worker process. Every series carries the process's role as a constant label. Kind labels
// come only from the registered kind set given to NewWorkerMetrics, plus OtherKind.
type WorkerMetrics struct {
	role       string
	registered map[string]bool
	// stopped is set once claims stopped; readiness cannot come back after it. readyMu orders the
	// stopped check and the ready write against MarkStopping.
	stopped atomic.Bool
	readyMu sync.Mutex

	claimDuration *prometheus.HistogramVec
	claimed       *prometheus.CounterVec
	runs          *prometheus.CounterVec
	runDuration   *prometheus.HistogramVec
	inFlight      *prometheus.GaugeVec
	phases        *prometheus.GaugeVec
	transitions   *prometheus.CounterVec
	ready         prometheus.Gauge
	stopping      prometheus.Gauge
	gate          *prometheus.GaugeVec
	leader        prometheus.Gauge
	group         prometheus.Gauge
	taskEnds      *prometheus.CounterVec
}

// NewWorkerMetrics registers the worker series on registry. role must be one of WorkerRoles. kinds is
// the registered job kind set, fixed in code; a claimed job of any other kind is counted as OtherKind.
func NewWorkerMetrics(registry *prometheus.Registry, role string, kinds []string) (*WorkerMetrics, error) {
	if registry == nil {
		return nil, errors.New("worker metrics registry is required")
	}
	if !slices.Contains(workerRoles, role) {
		return nil, fmt.Errorf("worker metrics role %q is not one of %v", role, workerRoles)
	}
	registered := make(map[string]bool, len(kinds))
	for _, kind := range kinds {
		if kind == "" || kind == OtherKind {
			return nil, fmt.Errorf("worker metrics kind %q is reserved", kind)
		}
		registered[kind] = true
	}
	constant := prometheus.Labels{"role": role}
	const ns, sub = "synapse", "worker"
	m := &WorkerMetrics{
		role:       role,
		registered: registered,
		claimDuration: prometheus.NewHistogramVec(prometheus.HistogramOpts{
			Namespace: ns, Subsystem: sub, Name: "claim_duration_seconds", ConstLabels: constant,
			Help:    "Duration of one queue claim call by outcome (claimed, empty, error).",
			Buckets: claimDurationBuckets,
		}, []string{"outcome"}),
		claimed: prometheus.NewCounterVec(prometheus.CounterOpts{
			Namespace: ns, Subsystem: sub, Name: "jobs_claimed_total", ConstLabels: constant,
			Help: "Jobs this process claimed, by registered job kind.",
		}, []string{"kind"}),
		runs: prometheus.NewCounterVec(prometheus.CounterOpts{
			Namespace: ns, Subsystem: sub, Name: "runs_total", ConstLabels: constant,
			Help: "Claimed jobs by kind and the outcome this process recorded.",
		}, []string{"kind", "result"}),
		runDuration: prometheus.NewHistogramVec(prometheus.HistogramOpts{
			Namespace: ns, Subsystem: sub, Name: "run_duration_seconds", ConstLabels: constant,
			Help:    "Handler wall time of a claimed job, by kind.",
			Buckets: runDurationBuckets,
		}, []string{"kind"}),
		inFlight: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Namespace: ns, Subsystem: sub, Name: "runs_in_flight", ConstLabels: constant,
			Help: "Claimed jobs whose handler is running in this process, by kind.",
		}, []string{"kind"}),
		phases: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Namespace: ns, Subsystem: sub, Name: "runs_by_phase", ConstLabels: constant,
			Help: "In-flight runs by phase: running, draining after claims stopped, cleanup after cancellation.",
		}, []string{"phase"}),
		transitions: prometheus.NewCounterVec(prometheus.CounterOpts{
			Namespace: ns, Subsystem: sub, Name: "transition_errors_total", ConstLabels: constant,
			Help: "Queue publication and recovery calls that failed for a reason other than a lost claim.",
		}, []string{"kind", "transition"}),
		ready: prometheus.NewGauge(prometheus.GaugeOpts{
			Namespace: ns, Subsystem: sub, Name: "ready", ConstLabels: constant,
			Help: "1 once composition and the launch gate ran (passed, or failed in report mode) and the claim loops started; 0 before and from stop.",
		}),
		stopping: prometheus.NewGauge(prometheus.GaugeOpts{
			Namespace: ns, Subsystem: sub, Name: "stopping", ConstLabels: constant,
			Help: "1 once claims stopped for shutdown.",
		}),
		gate: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Namespace: ns, Subsystem: sub, Name: "launch_gate_check", ConstLabels: constant,
			Help: "1 for each launch gate check's last status in this process, 0 for the other statuses.",
		}, []string{"check", "status"}),
		leader: prometheus.NewGauge(prometheus.GaugeOpts{
			Namespace: ns, Subsystem: sub, Name: "singleton_leader", ConstLabels: constant,
			Help: "1 while this process holds its singleton maintenance lease.",
		}),
		group: prometheus.NewGauge(prometheus.GaugeOpts{
			Namespace: ns, Subsystem: sub, Name: "singleton_group_running", ConstLabels: constant,
			Help: "1 while this process runs its singleton group.",
		}),
		taskEnds: prometheus.NewCounterVec(prometheus.CounterOpts{
			Namespace: ns, Subsystem: sub, Name: "singleton_task_ends_total", ConstLabels: constant,
			Help: "Singleton tasks that ended while leading, by what the supervisor did next.",
		}, []string{"outcome"}),
	}
	if err := registerAll(registry, m.claimDuration, m.claimed, m.runs, m.runDuration, m.inFlight, m.phases, m.transitions,
		m.ready, m.stopping, m.gate, m.leader, m.group, m.taskEnds); err != nil {
		return nil, err
	}
	for _, outcome := range worker.ClaimOutcomes() {
		m.claimDuration.WithLabelValues(string(outcome))
	}
	for _, phase := range worker.RunPhases() {
		m.phases.WithLabelValues(string(phase)).Set(0)
	}
	for _, outcome := range leaderuc.TaskEnds() {
		m.taskEnds.WithLabelValues(string(outcome)).Add(0)
	}
	return m, nil
}

func registerAll(registry *prometheus.Registry, collectors ...prometheus.Collector) error {
	for _, collector := range collectors {
		if err := registry.Register(collector); err != nil {
			return fmt.Errorf("register worker metric: %w", err)
		}
	}
	return nil
}

// Role is the role label of every series.
func (m *WorkerMetrics) Role() string { return m.role }

// SetReady records whether the claim loops run. Once MarkStopping ran, readiness stays 0.
func (m *WorkerMetrics) SetReady(ready bool) {
	if m == nil {
		return
	}
	m.readyMu.Lock()
	defer m.readyMu.Unlock()
	if ready && m.stopped.Load() {
		return
	}
	m.ready.Set(boolGauge(ready))
}

// MarkStopping records that claims stopped for shutdown. Readiness drops at the same time and for good.
func (m *WorkerMetrics) MarkStopping() {
	if m == nil {
		return
	}
	m.readyMu.Lock()
	defer m.readyMu.Unlock()
	m.stopped.Store(true)
	m.stopping.Set(1)
	m.ready.Set(0)
}

// ObserveLaunchGateCheck records one check's status. Names and statuses outside the fixed sets become
// OtherValue, so a new check cannot add an unbounded series.
func (m *WorkerMetrics) ObserveLaunchGateCheck(check, status string) {
	if m == nil {
		return
	}
	if !slices.Contains(launchGateChecks, check) {
		check = OtherValue
	}
	if !slices.Contains(launchGateStatuses, status) {
		status = OtherValue
	}
	for _, candidate := range append(slices.Clone(launchGateStatuses), OtherValue) {
		if candidate == status {
			m.gate.WithLabelValues(check, candidate).Set(1)
			continue
		}
		m.gate.WithLabelValues(check, candidate).Set(0)
	}
}

// ObserveSingletonLeader implements leaderuc.Observer.
func (m *WorkerMetrics) ObserveSingletonLeader(leader bool) { m.leader.Set(boolGauge(leader)) }

// ObserveSingletonGroup implements leaderuc.Observer.
func (m *WorkerMetrics) ObserveSingletonGroup(running bool) { m.group.Set(boolGauge(running)) }

// ObserveSingletonTaskEnd implements leaderuc.Observer.
func (m *WorkerMetrics) ObserveSingletonTaskEnd(outcome leaderuc.TaskEnd) {
	if !slices.Contains(leaderuc.TaskEnds(), outcome) {
		return
	}
	m.taskEnds.WithLabelValues(string(outcome)).Inc()
}

// ClaimObserver returns the claim-loop observer for a handler set. The series of every handler kind
// in the registered set, and of OtherKind, are resolved here once, so the claim path does a map
// lookup and atomic adds only. A handler kind outside the registered set is counted as OtherKind.
func (m *WorkerMetrics) ClaimObserver(handlerKinds []string) worker.Observer {
	o := &claimObserver{
		claimDuration: map[worker.ClaimOutcome]prometheus.Observer{},
		phases:        map[worker.RunPhase]prometheus.Gauge{},
		kinds:         map[string]*kindSeries{},
	}
	for _, outcome := range worker.ClaimOutcomes() {
		o.claimDuration[outcome] = m.claimDuration.WithLabelValues(string(outcome))
	}
	for _, phase := range worker.RunPhases() {
		o.phases[phase] = m.phases.WithLabelValues(string(phase))
	}
	o.other = m.kindSeries(OtherKind)
	for _, kind := range handlerKinds {
		if m.registered[kind] {
			o.kinds[kind] = m.kindSeries(kind)
		}
	}
	return o
}

func (m *WorkerMetrics) kindSeries(kind string) *kindSeries {
	s := &kindSeries{
		claimed:     m.claimed.WithLabelValues(kind),
		inFlight:    m.inFlight.WithLabelValues(kind),
		duration:    m.runDuration.WithLabelValues(kind),
		results:     map[worker.RunResult]prometheus.Counter{},
		transitions: map[worker.Transition]prometheus.Counter{},
	}
	for _, result := range worker.RunResults() {
		s.results[result] = m.runs.WithLabelValues(kind, string(result))
	}
	for _, transition := range worker.Transitions() {
		s.transitions[transition] = m.transitions.WithLabelValues(kind, string(transition))
	}
	return s
}

type kindSeries struct {
	claimed     prometheus.Counter
	inFlight    prometheus.Gauge
	duration    prometheus.Observer
	results     map[worker.RunResult]prometheus.Counter
	transitions map[worker.Transition]prometheus.Counter
}

// claimObserver is read-only after ClaimObserver returns, so concurrent claim loops share it without
// a lock; the Prometheus series are atomic.
type claimObserver struct {
	claimDuration map[worker.ClaimOutcome]prometheus.Observer
	phases        map[worker.RunPhase]prometheus.Gauge
	kinds         map[string]*kindSeries
	other         *kindSeries
}

func (o *claimObserver) series(kind string) *kindSeries {
	if s, ok := o.kinds[kind]; ok {
		return s
	}
	return o.other
}

func (o *claimObserver) ObserveClaim(outcome worker.ClaimOutcome, kind string, elapsed time.Duration) {
	if observer, ok := o.claimDuration[outcome]; ok {
		observer.Observe(elapsed.Seconds())
	}
	if outcome == worker.ClaimJob {
		o.series(kind).claimed.Inc()
	}
}

func (o *claimObserver) ObserveRunPhase(kind string, from, to worker.RunPhase) {
	if gauge, ok := o.phases[from]; ok {
		gauge.Dec()
	}
	if gauge, ok := o.phases[to]; ok {
		gauge.Inc()
	}
	switch {
	case from == worker.PhaseNone && to != worker.PhaseNone:
		o.series(kind).inFlight.Inc()
	case from != worker.PhaseNone && to == worker.PhaseNone:
		o.series(kind).inFlight.Dec()
	}
}

func (o *claimObserver) ObserveRunResult(kind string, result worker.RunResult, elapsed time.Duration) {
	s := o.series(kind)
	if counter, ok := s.results[result]; ok {
		counter.Inc()
	}
	if elapsed > 0 {
		s.duration.Observe(elapsed.Seconds())
	}
}

func (o *claimObserver) ObserveTransitionError(kind string, transition worker.Transition) {
	if counter, ok := o.series(kind).transitions[transition]; ok {
		counter.Inc()
	}
}

func boolGauge(v bool) float64 {
	if v {
		return 1
	}
	return 0
}

var (
	_ worker.Observer   = (*claimObserver)(nil)
	_ leaderuc.Observer = (*WorkerMetrics)(nil)
)
