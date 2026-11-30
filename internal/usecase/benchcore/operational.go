package benchcore

import (
	"fmt"
	"sort"
	"strings"

	"github.com/KKloudTarus/synapse-ce/internal/usecase/benchmark"
)

// Measured metrics. Every value is a non-negative integer the operator's runner recorded for one run.
const (
	MetricWallMillis   = "wall_ms"
	MetricCPUMillis    = "cpu_ms"
	MetricPeakRSSBytes = "peak_rss_bytes"
	MetricReadBytes    = "read_bytes"
	MetricWrittenBytes = "written_bytes"
	MetricStorageBytes = "storage_bytes"
	MetricSetupMillis  = "setup_ms"
)

// Cache states a condition may declare.
const (
	CacheCold = "cold"
	CacheWarm = "warm"
)

// Bounds on a protocol, so a schedule stays small enough to check and summarize in full.
const (
	MinimumRepetitions      = 3
	MaximumRepetitions      = 100
	MaximumConditions       = 8
	MaximumConcurrency      = 64
	MaximumOrderEffectLimit = 10
)

// Order designs. Fixed runs every repetition's conditions in declared order; crossover reverses the
// declared order on every second repetition; randomized permutes every run with the protocol's seed.
const (
	OrderFixed      = "fixed"
	OrderCrossover  = "crossover"
	OrderRandomized = "randomized"
)

// Setup treatments. Excluded: setup and data updates happen before the run and are not timed. Separate:
// each run records setup_ms beside its own wall time. Included: setup happens inside the timed run.
const (
	SetupExcluded = "excluded"
	SetupSeparate = "separate"
	SetupIncluded = "included"
)

// Statistics an operational criterion may hold a metric to. Percentiles are nearest-rank.
const (
	StatisticMedian  = "median"
	StatisticP90     = "p90"
	StatisticP95     = "p95"
	StatisticP99     = "p99"
	StatisticMaximum = "maximum"
)

var knownMetrics = map[string]bool{
	MetricWallMillis: true, MetricCPUMillis: true, MetricPeakRSSBytes: true, MetricReadBytes: true,
	MetricWrittenBytes: true, MetricStorageBytes: true, MetricSetupMillis: true,
}

// statisticPercent is the nearest-rank percentile each statistic names; the median is computed apart.
var statisticPercent = map[string]int{StatisticMedian: 50, StatisticP90: 90, StatisticP95: 95, StatisticP99: 99, StatisticMaximum: 100}

// OperationalProtocol is a profile's measurement protocol, published in the manifest before any run. It
// binds the workload, the assets a run must load, the runner class, the conditions, the repetitions, the
// order design, the per-run resource budget and the criteria. A profile without one is not measured; a
// protocol without criteria or budget is measured and graded no_criteria_published.
type OperationalProtocol struct {
	// Workload names what every run executes: the subjects, data and configuration, by digest.
	Workload Identity `json:"workload"`
	// Assets are the inputs every run must report loading, by id and digest. A missing, extra or
	// different asset fails the measurement set closed.
	Assets      []Identity  `json:"assets,omitempty"`
	RunnerClass RunnerClass `json:"runner_class"`
	// Conditions keep their declared order; the fixed and crossover designs run them in it.
	Conditions []Condition `json:"conditions"`
	// Repetitions is how many runs each condition gets.
	Repetitions int         `json:"repetitions"`
	Order       OrderPolicy `json:"order"`
	Setup       string      `json:"setup"`
	// Metrics are the metrics every completed run must record. A run may record no other.
	Metrics []string `json:"metrics"`
	// Budget is the per-run ceiling of each budgeted metric. A run over it, or a run that did not
	// complete, breaches it. Empty means no budget is published.
	Budget   map[string]int64       `json:"budget,omitempty"`
	Criteria []OperationalCriterion `json:"criteria,omitempty"`
	Analysis OperationalAnalysis    `json:"analysis"`
	// OrderEffectTolerance is the largest relative difference between a condition's first run and the
	// median of its later runs that the protocol accepts. Zero publishes no tolerance: the difference is
	// reported and nothing is decided on it.
	OrderEffectTolerance float64 `json:"order_effect_tolerance,omitempty"`
	Rationale            string  `json:"rationale"`
}

// RunnerClass constrains the host a run may execute on. An empty field is unconstrained; every run still
// records its full runner identity, and the runs of one measurement set must share it.
type RunnerClass struct {
	HostClass   string `json:"host_class,omitempty"`
	CPUModel    string `json:"cpu_model,omitempty"`
	Cores       int    `json:"cores,omitempty"`
	MemoryBytes int64  `json:"memory_bytes,omitempty"`
	OS          string `json:"os,omitempty"`
}

// Condition is one measured state of the workload: a cache state and a concurrency, with the operator's
// definition of how the runner establishes it.
type Condition struct {
	ID          string `json:"id"`
	Cache       string `json:"cache"`
	Concurrency int    `json:"concurrency"`
	Definition  string `json:"definition"`
}

// OrderPolicy is the preregistered run order.
type OrderPolicy struct {
	Design string `json:"design"`
	Seed   uint64 `json:"seed"`
}

// OperationalCriterion holds one statistic of one metric under one condition to a ceiling.
type OperationalCriterion struct {
	Condition string  `json:"condition"`
	Metric    string  `json:"metric"`
	Statistic string  `json:"statistic"`
	Maximum   float64 `json:"maximum"`
}

// OperationalAnalysis fixes the median interval's bootstrap before any run.
type OperationalAnalysis struct {
	Confidence float64 `json:"confidence"`
	Resamples  int     `json:"resamples"`
	Seed       uint64  `json:"seed"`
}

// CriteriaPublished reports whether the protocol publishes anything to grade against: a criterion or a
// budget.
func (p OperationalProtocol) CriteriaPublished() bool {
	return len(p.Criteria) > 0 || len(p.Budget) > 0
}

func (p OperationalProtocol) validate() []string {
	var problems []string
	if p.Workload.ID == "" || p.Workload.Digest == "" {
		problems = append(problems, "workload needs an id and a digest")
	}
	assets := map[string]bool{}
	for _, a := range p.Assets {
		if a.ID == "" || a.Digest == "" {
			problems = append(problems, "an asset needs an id and a digest")
		}
		if assets[a.ID] {
			problems = append(problems, "asset "+a.ID+" is listed twice")
		}
		assets[a.ID] = true
	}
	if p.RunnerClass.Cores < 0 || p.RunnerClass.MemoryBytes < 0 {
		problems = append(problems, "runner_class cores and memory_bytes may not be negative")
	}
	if len(p.Conditions) == 0 || len(p.Conditions) > MaximumConditions {
		problems = append(problems, fmt.Sprintf("needs between 1 and %d conditions", MaximumConditions))
	}
	conditions := map[string]bool{}
	for _, c := range p.Conditions {
		if !canonicalKind(c.ID) {
			problems = append(problems, "condition id "+c.ID+" is not lower-case and trimmed")
		}
		if conditions[c.ID] {
			problems = append(problems, "condition "+c.ID+" is listed twice")
		}
		conditions[c.ID] = true
		if c.Cache != CacheCold && c.Cache != CacheWarm {
			problems = append(problems, "condition "+c.ID+" cache must be cold or warm")
		}
		if c.Concurrency < 1 || c.Concurrency > MaximumConcurrency {
			problems = append(problems, fmt.Sprintf("condition %s concurrency must lie in [1, %d]", c.ID, MaximumConcurrency))
		}
		if strings.TrimSpace(c.Definition) == "" {
			problems = append(problems, "condition "+c.ID+" needs a definition of how the runner establishes it")
		}
	}
	if p.Repetitions < MinimumRepetitions || p.Repetitions > MaximumRepetitions {
		problems = append(problems, fmt.Sprintf("repetitions must lie in [%d, %d]", MinimumRepetitions, MaximumRepetitions))
	}
	switch p.Order.Design {
	case OrderFixed, OrderRandomized:
	case OrderCrossover:
		// AB/BA alternation balances position only for two conditions over an even number of
		// repetitions; three or more conditions need a Latin square, which is not offered.
		if len(p.Conditions) != 2 || p.Repetitions%2 != 0 {
			problems = append(problems, "a crossover order needs exactly two conditions and an even number of repetitions")
		}
	default:
		problems = append(problems, "order design "+p.Order.Design+" is not fixed, crossover or randomized")
	}
	if p.Setup != SetupExcluded && p.Setup != SetupSeparate && p.Setup != SetupIncluded {
		problems = append(problems, "setup "+p.Setup+" is not excluded, separate or included")
	}
	metrics := map[string]bool{}
	for _, metric := range p.Metrics {
		if !knownMetrics[metric] {
			problems = append(problems, "metric "+metric+" is unknown")
		}
		if metrics[metric] {
			problems = append(problems, "metric "+metric+" is listed twice")
		}
		metrics[metric] = true
	}
	if len(p.Metrics) == 0 {
		problems = append(problems, "names no metric")
	}
	if (p.Setup == SetupSeparate) != metrics[MetricSetupMillis] {
		problems = append(problems, "setup_ms is recorded exactly when setup is separate")
	}
	for metric, ceiling := range p.Budget {
		if !metrics[metric] {
			problems = append(problems, "budget metric "+metric+" is not a recorded metric")
		}
		if ceiling <= 0 || ceiling > MaximumMetricValue {
			problems = append(problems, "budget for "+metric+" must lie in (0, 2^52]")
		}
	}
	criteria := map[string]bool{}
	for _, c := range p.Criteria {
		key := c.Condition + "/" + c.Metric + "/" + c.Statistic
		if criteria[key] {
			problems = append(problems, "criterion "+key+" is listed twice")
		}
		criteria[key] = true
		if !conditions[c.Condition] {
			problems = append(problems, "criterion "+key+" names an unknown condition")
		}
		if !metrics[c.Metric] {
			problems = append(problems, "criterion "+key+" names a metric the protocol does not record")
		}
		if _, ok := statisticPercent[c.Statistic]; !ok {
			problems = append(problems, "criterion "+key+" statistic is not median, p90, p95, p99 or maximum")
		}
		if !(c.Maximum > 0 && c.Maximum <= MaximumMetricValue) {
			problems = append(problems, "criterion "+key+" maximum must lie in (0, 2^52]")
		}
	}
	if !(p.Analysis.Confidence >= 0.8 && p.Analysis.Confidence < 1) {
		problems = append(problems, "analysis confidence must lie in [0.8, 1)")
	}
	if p.Analysis.Resamples < MinimumResamples || p.Analysis.Resamples > MaximumResamples {
		problems = append(problems, fmt.Sprintf("analysis resamples must lie in [%d, %d]", MinimumResamples, MaximumResamples))
	}
	if !(p.OrderEffectTolerance >= 0 && p.OrderEffectTolerance <= MaximumOrderEffectLimit) {
		problems = append(problems, fmt.Sprintf("order_effect_tolerance must lie in [0, %d]", MaximumOrderEffectLimit))
	}
	if strings.TrimSpace(p.Rationale) == "" {
		problems = append(problems, "needs a rationale for its conditions, repetitions, budget and criteria")
	}
	return problems
}

func (p OperationalProtocol) canonical() OperationalProtocol {
	out := p
	out.Assets = append([]Identity(nil), p.Assets...)
	sort.Slice(out.Assets, func(i, j int) bool { return out.Assets[i].ID < out.Assets[j].ID })
	out.Metrics = sortedStrings(p.Metrics)
	out.Criteria = append([]OperationalCriterion(nil), p.Criteria...)
	sort.Slice(out.Criteria, func(i, j int) bool {
		a, b := out.Criteria[i], out.Criteria[j]
		if a.Condition != b.Condition {
			return a.Condition < b.Condition
		}
		if a.Metric != b.Metric {
			return a.Metric < b.Metric
		}
		return a.Statistic < b.Statistic
	})
	out.Conditions = append([]Condition(nil), p.Conditions...)
	return out
}

// DigestProtocol is the protocol's identity. A measurement set and a report carry it.
func DigestProtocol(p OperationalProtocol) (string, error) {
	encoded, err := benchmark.CanonicalJSON(p.canonical())
	if err != nil {
		return "", err
	}
	return benchmark.SHA256Digest(encoded), nil
}

// ScheduledRun is one slot of the preregistered schedule.
type ScheduledRun struct {
	OrderPosition int    `json:"order_position"`
	Condition     string `json:"condition"`
	Repetition    int    `json:"repetition"`
	Cache         string `json:"cache"`
	Concurrency   int    `json:"concurrency"`
}

// Schedule returns every run the protocol requires, in the order the runner must execute them. Slots are
// first listed repetition by repetition, each repetition running the conditions in declared order; the
// crossover design reverses that order on every even repetition. The randomized design then shuffles the
// whole list with Fisher-Yates driven by SplitMix64 from the order seed: for i from n-1 down to 1, swap
// slot i with slot below(i+1). Positions count from 1. It is O(conditions x repetitions).
func (p OperationalProtocol) Schedule() []ScheduledRun {
	var slots []ScheduledRun
	for rep := 1; rep <= p.Repetitions; rep++ {
		order := append([]Condition(nil), p.Conditions...)
		if p.Order.Design == OrderCrossover && rep%2 == 0 {
			for i, j := 0, len(order)-1; i < j; i, j = i+1, j-1 {
				order[i], order[j] = order[j], order[i]
			}
		}
		for _, c := range order {
			slots = append(slots, ScheduledRun{Condition: c.ID, Repetition: rep, Cache: c.Cache, Concurrency: c.Concurrency})
		}
	}
	if p.Order.Design == OrderRandomized {
		rng := splitMix64{state: p.Order.Seed}
		for i := len(slots) - 1; i > 0; i-- {
			j := int(rng.below(uint64(i + 1)))
			slots[i], slots[j] = slots[j], slots[i]
		}
	}
	for i := range slots {
		slots[i].OrderPosition = i + 1
	}
	return slots
}
