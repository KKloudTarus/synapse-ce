package benchcore

import (
	"bytes"
	"errors"
	"math/rand"
	"reflect"
	"sort"
	"strings"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/usecase/benchmark"
)

// The operational fixture measures the evaluation profile under two conditions with five repetitions.
// A run's wall time is wallBase plus its repetition, unless a test changes it.
const (
	wallBase     = 1000
	toolDigest   = "sha256:tool"
	workloadHash = "sha256:workload"
)

func evalProtocol() *OperationalProtocol {
	return &OperationalProtocol{
		Workload: Identity{ID: "eval-workload", Version: "1", Digest: workloadHash},
		Assets:   []Identity{{ID: "corpus", Digest: "sha256:corpus-bytes"}, {ID: "rules", Digest: "sha256:rules"}},
		Conditions: []Condition{
			{ID: "cold", Cache: CacheCold, Concurrency: 1, Definition: "caches dropped"},
			{ID: "warm", Cache: CacheWarm, Concurrency: 1, Definition: "one priming run"},
		},
		Repetitions: 5,
		Order:       OrderPolicy{Design: OrderRandomized, Seed: 7},
		Setup:       SetupExcluded,
		Metrics:     []string{MetricWallMillis, MetricPeakRSSBytes},
		Analysis:    OperationalAnalysis{Confidence: 0.95, Resamples: 2000, Seed: 11},
		Rationale:   "test protocol",
	}
}

func testRunner() RunnerIdentity {
	return RunnerIdentity{HostClass: "c6i.large", CPUModel: "xeon-8375c", Cores: 2, MemoryBytes: 4 << 30, OS: "linux", Kernel: "6.8.0"}
}

// opManifest is the evaluation manifest with the given protocol on its profile.
func opManifest(t *testing.T, protocol *OperationalProtocol, engines ...string) ClosureManifest {
	t.Helper()
	m := evalManifest(t, engines...)
	m.Profiles[0].Operational = protocol
	if err := m.Validate(); err != nil {
		t.Fatal(err)
	}
	return m
}

func opReceipt(t *testing.T, m ClosureManifest, runKey string) RunStartReceipt {
	t.Helper()
	receipt, err := NewRunStartReceipt(m, RunStart{ProfileID: evalProfile, RunKey: runKey, ImplementationCommit: runKey, RunnerIdentity: "test"})
	if err != nil {
		t.Fatal(err)
	}
	return receipt
}

// opRuns returns one completed run per scheduled slot, in schedule order.
func opRuns(t *testing.T, m ClosureManifest, receipt RunStartReceipt, engine string) []RunMeasurement {
	t.Helper()
	digest, err := DigestReceipt(receipt)
	if err != nil {
		t.Fatal(err)
	}
	protocol := *m.Profiles[0].Operational
	var out []RunMeasurement
	for _, s := range protocol.Schedule() {
		r := RunMeasurement{SchemaVersion: RunMeasurementSchemaVersion, RunStartReceiptDigest: digest, ProfileID: evalProfile,
			Engine:            MeasuredEngine{EngineID: engine, AdapterID: engine + "-adapter", ScoredComponentID: engine + "-component"},
			ToolVersionDigest: toolDigest, WorkloadDigest: protocol.Workload.Digest,
			Condition: s.Condition, Repetition: s.Repetition, OrderPosition: s.OrderPosition, Concurrency: s.Concurrency,
			Runner: testRunner(), Outcome: RunCompleted, Metrics: map[string]int64{}}
		for _, a := range protocol.Assets {
			r.Assets = append(r.Assets, AssetRef{ID: a.ID, Digest: a.Digest})
		}
		for _, metric := range protocol.Metrics {
			r.Metrics[metric] = int64(wallBase + s.Repetition)
		}
		out = append(out, r)
	}
	return out
}

func opSet(t *testing.T, m ClosureManifest, receipt RunStartReceipt, runs []RunMeasurement) MeasurementSet {
	t.Helper()
	set, err := NewMeasurementSet(m, receipt, runs)
	if err != nil {
		t.Fatal(err)
	}
	return set
}

// opReport builds alpha's report on a perfect engine with the given measurement set.
func opReport(t *testing.T, m ClosureManifest, receipt RunStartReceipt, set *MeasurementSet) (Report, error) {
	t.Helper()
	obs := measuredObservations("alpha")
	return BuildReport(m, receipt, Binding{Engine: obs[0].Engine, Truth: evalTruth(), Observations: obs, Measurements: set})
}

// measuredObservations are a perfect engine's observations naming the measured tool as their binary.
func measuredObservations(engine string) []Observation {
	obs := evalObservations(engine, perfect())
	for i := range obs {
		obs[i].Engine.BinaryDigest = toolDigest
	}
	return obs
}

func TestProtocolValidation(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*OperationalProtocol)
		want   string
	}{
		{"valid", func(*OperationalProtocol) {}, ""},
		{"no workload digest", func(p *OperationalProtocol) { p.Workload.Digest = "" }, "workload needs an id and a digest"},
		{"duplicate asset", func(p *OperationalProtocol) { p.Assets = append(p.Assets, p.Assets[0]) }, "asset corpus is listed twice"},
		{"no condition", func(p *OperationalProtocol) { p.Conditions = nil }, "conditions"},
		{"bad cache", func(p *OperationalProtocol) { p.Conditions[0].Cache = "lukewarm" }, "cache must be cold or warm"},
		{"zero concurrency", func(p *OperationalProtocol) { p.Conditions[0].Concurrency = 0 }, "concurrency must lie in"},
		{"undefined condition", func(p *OperationalProtocol) { p.Conditions[1].Definition = " " }, "needs a definition"},
		{"duplicate condition", func(p *OperationalProtocol) { p.Conditions[1].ID = "cold" }, "condition cold is listed twice"},
		{"two repetitions", func(p *OperationalProtocol) { p.Repetitions = 2 }, "repetitions must lie in"},
		{"crossover over one condition", func(p *OperationalProtocol) { p.Order.Design = OrderCrossover; p.Conditions = p.Conditions[:1] }, "crossover order needs exactly two conditions"},
		{"crossover over odd repetitions", func(p *OperationalProtocol) { p.Order.Design = OrderCrossover }, "an even number of repetitions"},
		{"crossover over three conditions", func(p *OperationalProtocol) {
			p.Order.Design, p.Repetitions = OrderCrossover, 4
			p.Conditions = append(p.Conditions, Condition{ID: "warm4", Cache: CacheWarm, Concurrency: 4, Definition: "four at once"})
		}, "exactly two conditions"},
		{"unknown design", func(p *OperationalProtocol) { p.Order.Design = "shuffled" }, "order design shuffled"},
		{"unknown metric", func(p *OperationalProtocol) { p.Metrics = append(p.Metrics, "energy_j") }, "metric energy_j is unknown"},
		{"separate setup without setup_ms", func(p *OperationalProtocol) { p.Setup = SetupSeparate }, "setup_ms is recorded exactly when setup is separate"},
		{"setup_ms with setup excluded", func(p *OperationalProtocol) { p.Metrics = append(p.Metrics, MetricSetupMillis) }, "setup_ms is recorded exactly when setup is separate"},
		{"budget on an unrecorded metric", func(p *OperationalProtocol) { p.Budget = map[string]int64{MetricCPUMillis: 5} }, "budget metric cpu_ms is not a recorded metric"},
		{"zero budget", func(p *OperationalProtocol) { p.Budget = map[string]int64{MetricWallMillis: 0} }, "budget for wall_ms must lie in (0, 2^52]"},
		{"criterion on an unknown condition", func(p *OperationalProtocol) {
			p.Criteria = []OperationalCriterion{{Condition: "hot", Metric: MetricWallMillis, Statistic: StatisticMedian, Maximum: 1}}
		}, "names an unknown condition"},
		{"criterion with an unknown statistic", func(p *OperationalProtocol) {
			p.Criteria = []OperationalCriterion{{Condition: "cold", Metric: MetricWallMillis, Statistic: "mean", Maximum: 1}}
		}, "statistic is not median"},
		{"criterion with no ceiling", func(p *OperationalProtocol) {
			p.Criteria = []OperationalCriterion{{Condition: "cold", Metric: MetricWallMillis, Statistic: StatisticP95}}
		}, "maximum must lie in (0, 2^52]"},
		{"criterion above 2^52", func(p *OperationalProtocol) {
			p.Criteria = []OperationalCriterion{{Condition: "cold", Metric: MetricWallMillis, Statistic: StatisticP95, Maximum: 1<<52 + 1}}
		}, "maximum must lie in (0, 2^52]"},
		{"too few resamples", func(p *OperationalProtocol) { p.Analysis.Resamples = 10 }, "analysis resamples must lie in"},
		{"low confidence", func(p *OperationalProtocol) { p.Analysis.Confidence = 0.5 }, "analysis confidence must lie in"},
		{"negative tolerance", func(p *OperationalProtocol) { p.OrderEffectTolerance = -0.1 }, "order_effect_tolerance must lie in"},
		{"no rationale", func(p *OperationalProtocol) { p.Rationale = "" }, "needs a rationale"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := evalProtocol()
			tc.mutate(p)
			m := evalManifest(t, "alpha")
			m.Profiles[0].Operational = p
			err := m.Validate()
			switch {
			case tc.want == "" && err != nil:
				t.Fatalf("a valid protocol was refused: %v", err)
			case tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)):
				t.Fatalf("got %v, want an error containing %q", err, tc.want)
			}
		})
	}
}

// TestManifestDigestWithoutProtocolIsUnchanged: a profile without a protocol encodes exactly as before
// the field existed, so revisions published before it keep their digests.
func TestManifestDigestWithoutProtocolIsUnchanged(t *testing.T) {
	m := evalManifest(t, "alpha")
	encoded, err := benchmark.CanonicalJSON(m.Canonical())
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(encoded, []byte("operational")) {
		t.Fatal("a profile without a protocol must not encode an operational field")
	}
}

func TestScheduleDesigns(t *testing.T) {
	order := func(runs []ScheduledRun) []string {
		var out []string
		for _, r := range runs {
			out = append(out, r.Condition+string(rune('0'+r.Repetition)))
		}
		return out
	}
	p := evalProtocol()
	p.Repetitions = 3
	p.Order.Design = OrderFixed
	if got, want := order(p.Schedule()), []string{"cold1", "warm1", "cold2", "warm2", "cold3", "warm3"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("fixed order %v, want %v", got, want)
	}
	p.Order.Design, p.Repetitions = OrderCrossover, 4
	if got, want := order(p.Schedule()), []string{"cold1", "warm1", "warm2", "cold2", "cold3", "warm3", "warm4", "cold4"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("crossover order %v, want %v", got, want)
	}
	p.Repetitions = 3
	p.Order.Design = OrderRandomized
	first := p.Schedule()
	if !reflect.DeepEqual(first, p.Schedule()) {
		t.Fatal("a randomized schedule must be a function of its seed")
	}
	// Pinned: Fisher-Yates over the fixed list with SplitMix64 seeded 7, matching an independent Python
	// implementation of the same generator and shuffle.
	if got, want := order(first), []string{"warm1", "warm3", "cold1", "cold2", "cold3", "warm2"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("randomized order %v, want %v", got, want)
	}
	slots := map[string]bool{}
	for i, r := range first {
		if r.OrderPosition != i+1 {
			t.Fatalf("position %d at index %d", r.OrderPosition, i)
		}
		slots[order([]ScheduledRun{r})[0]] = true
	}
	if len(slots) != 6 {
		t.Fatalf("a randomized schedule must be a permutation of every slot: %v", slots)
	}
	p.Order.Seed = 8
	if reflect.DeepEqual(order(first), order(p.Schedule())) {
		t.Fatal("another seed should give another order for this protocol")
	}
}

// TestMeasurementSetFailsClosed: every way a run can disagree with the protocol, the receipt or the
// schedule refuses the whole set and names the problem.
func TestMeasurementSetFailsClosed(t *testing.T) {
	cases := []struct {
		name   string
		mutate func([]RunMeasurement) []RunMeasurement
		want   string
	}{
		{"complete schedule", func(r []RunMeasurement) []RunMeasurement { return r }, ""},
		{"missing repetition", func(r []RunMeasurement) []RunMeasurement { return r[1:] }, "is missing"},
		{"no runs", func([]RunMeasurement) []RunMeasurement { return nil }, "no run measurements"},
		{"duplicated run", func(r []RunMeasurement) []RunMeasurement { return append(r, r[0]) }, "fills a slot another run already filled"},
		{"unscheduled repetition", func(r []RunMeasurement) []RunMeasurement { r[0].Repetition = 6; return r }, "is not a scheduled run"},
		{"unknown condition", func(r []RunMeasurement) []RunMeasurement { r[0].Condition = "hot"; return r }, "is not a scheduled run"},
		{"swapped order", func(r []RunMeasurement) []RunMeasurement {
			r[0].OrderPosition, r[1].OrderPosition = r[1].OrderPosition, r[0].OrderPosition
			return r
		}, "the preregistered randomized order puts it at"},
		{"wrong concurrency", func(r []RunMeasurement) []RunMeasurement { r[2].Concurrency = 4; return r }, "ran at concurrency 4"},
		{"another receipt", func(r []RunMeasurement) []RunMeasurement { r[3].RunStartReceiptDigest = "sha256:other"; return r }, "is bound to receipt sha256:other"},
		{"another profile", func(r []RunMeasurement) []RunMeasurement { r[3].ProfileID = "other"; return r }, "is for profile other"},
		{"another engine", func(r []RunMeasurement) []RunMeasurement { r[3].Engine.EngineID = "beta"; return r }, "a set measures one engine"},
		{"unenrolled engine", func(r []RunMeasurement) []RunMeasurement {
			for i := range r {
				r[i].Engine.AdapterID = "forged"
			}
			return r
		}, "is not enrolled"},
		{"another tool", func(r []RunMeasurement) []RunMeasurement { r[4].ToolVersionDigest = "sha256:other"; return r }, "tool_version_digest"},
		{"empty tool", func(r []RunMeasurement) []RunMeasurement {
			for i := range r {
				r[i].ToolVersionDigest = ""
			}
			return r
		}, "tool_version_digest"},
		{"another workload", func(r []RunMeasurement) []RunMeasurement { r[4].WorkloadDigest = "sha256:x"; return r }, "is not the protocol's"},
		{"missing asset", func(r []RunMeasurement) []RunMeasurement { r[5].Assets = r[5].Assets[:1]; return r }, "declared asset rules is missing"},
		{"changed asset", func(r []RunMeasurement) []RunMeasurement {
			r[5].Assets = []AssetRef{r[5].Assets[0], {ID: "rules", Digest: "sha256:edited"}}
			return r
		}, "asset rules has digest sha256:edited"},
		{"undeclared asset", func(r []RunMeasurement) []RunMeasurement {
			r[5].Assets = append(r[5].Assets, AssetRef{ID: "extra", Digest: "sha256:e"})
			return r
		}, "which the protocol does not declare"},
		{"another runner", func(r []RunMeasurement) []RunMeasurement { r[6].Runner.Kernel = "6.9.0"; return r }, "one set is one runner"},
		{"incomplete runner identity", func(r []RunMeasurement) []RunMeasurement {
			for i := range r {
				r[i].Runner.CPUModel = ""
			}
			return r
		}, "runner needs host_class"},
		{"missing metric on a completed run", func(r []RunMeasurement) []RunMeasurement { delete(r[7].Metrics, MetricPeakRSSBytes); return r }, "records no peak_rss_bytes"},
		{"undeclared metric", func(r []RunMeasurement) []RunMeasurement { r[7].Metrics[MetricCPUMillis] = 5; return r }, "records cpu_ms, which the protocol does not declare"},
		{"negative metric", func(r []RunMeasurement) []RunMeasurement { r[7].Metrics[MetricWallMillis] = -1; return r }, "wall_ms lies outside [0, 2^52]"},
		{"metric above 2^52", func(r []RunMeasurement) []RunMeasurement { r[7].Metrics[MetricWallMillis] = 1<<52 + 1; return r }, "wall_ms lies outside [0, 2^52]"},
		{"failure without a reason", func(r []RunMeasurement) []RunMeasurement { r[8].Outcome = RunFailed; return r }, "names its failure"},
		{"unknown outcome", func(r []RunMeasurement) []RunMeasurement { r[8].Outcome = "skipped"; return r }, "is not completed, failed or timed_out"},
		{"wrong schema", func(r []RunMeasurement) []RunMeasurement { r[9].SchemaVersion = "v0"; return r }, "schema_version"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			m := opManifest(t, evalProtocol(), "alpha", "beta")
			receipt := opReceipt(t, m, "op")
			_, err := NewMeasurementSet(m, receipt, tc.mutate(opRuns(t, m, receipt, "alpha")))
			switch {
			case tc.want == "" && err != nil:
				t.Fatalf("a complete schedule was refused: %v", err)
			case tc.want != "" && (!errors.Is(err, ErrInvalidMeasurement) || !strings.Contains(err.Error(), tc.want)):
				t.Fatalf("got %v, want an error containing %q", err, tc.want)
			}
		})
	}
}

func TestMeasurementSetRefusesAProfileWithoutProtocolAndAForeignReceipt(t *testing.T) {
	withProtocol := opManifest(t, evalProtocol(), "alpha")
	receipt := opReceipt(t, withProtocol, "op")
	runs := opRuns(t, withProtocol, receipt, "alpha")

	without := evalManifest(t, "alpha")
	if _, err := NewMeasurementSet(without, opReceipt(t, without, "op"), runs); err == nil || !strings.Contains(err.Error(), "publishes no operational protocol") {
		t.Fatalf("a profile without a protocol accepted measurements: %v", err)
	}
	if _, err := NewMeasurementSet(without, receipt, runs); err == nil || !strings.Contains(err.Error(), "not this manifest") {
		t.Fatalf("a receipt of another manifest was accepted: %v", err)
	}
}

// TestMeasurementSetIsOrderFree: the set is the same whatever order the run files arrive in.
func TestMeasurementSetIsOrderFree(t *testing.T) {
	m := opManifest(t, evalProtocol(), "alpha")
	receipt := opReceipt(t, m, "op")
	runs := opRuns(t, m, receipt, "alpha")
	want := opSet(t, m, receipt, runs)
	rng := rand.New(rand.NewSource(3))
	for range 5 {
		shuffled := append([]RunMeasurement(nil), runs...)
		rng.Shuffle(len(shuffled), func(i, j int) { shuffled[i], shuffled[j] = shuffled[j], shuffled[i] })
		for i := range shuffled {
			shuffled[i].Assets = append([]AssetRef(nil), shuffled[i].Assets...)
			sort.Slice(shuffled[i].Assets, func(a, b int) bool { return shuffled[i].Assets[a].ID > shuffled[i].Assets[b].ID })
		}
		if got := opSet(t, m, receipt, shuffled); !reflect.DeepEqual(got, want) {
			t.Fatal("the measurement set depends on run file order")
		}
	}
}

func TestQuantiles(t *testing.T) {
	cases := []struct {
		values                         []int64
		min, lower, median, upper, max float64
		p90, p95, maximum              float64
	}{
		{[]int64{5}, 5, 5, 5, 5, 5, 5, 5, 5},
		{[]int64{4, 1}, 1, 1, 2.5, 4, 4, 4, 4, 4},
		{[]int64{3, 1, 2}, 1, 1.5, 2, 2.5, 3, 3, 3, 3},
		{[]int64{1, 2, 3, 4}, 1, 1.5, 2.5, 3.5, 4, 4, 4, 4},
		{[]int64{9, 1, 7, 3, 5}, 1, 3, 5, 7, 9, 9, 9, 9},
		{[]int64{10, 20, 30, 40, 50, 60, 70, 80, 90, 100}, 10, 30, 55, 80, 100, 90, 100, 100},
		{[]int64{1 << 53, 1<<53 + 2}, 1 << 53, 1 << 53, 1<<53 + 1, 1<<53 + 2, 1<<53 + 2, 1<<53 + 2, 1<<53 + 2, 1<<53 + 2},
	}
	for _, tc := range cases {
		s := summarize(MetricWallMillis, tc.values, OperationalAnalysis{Confidence: 0.95, Resamples: 1000, Seed: 1})
		got := []float64{*s.Minimum, *s.LowerHinge, *s.Median, *s.UpperHinge, *s.Maximum}
		if want := []float64{tc.min, tc.lower, tc.median, tc.upper, tc.max}; !reflect.DeepEqual(got, want) {
			t.Fatalf("%v: summary %v, want %v", tc.values, got, want)
		}
		for name, want := range map[string]float64{StatisticP90: tc.p90, StatisticP95: tc.p95, StatisticMaximum: tc.maximum, StatisticMedian: tc.median} {
			if v, _ := statistic(name, tc.values); v != want {
				t.Fatalf("%v: %s %v, want %v", tc.values, name, v, want)
			}
		}
	}
	if _, ok := statistic(StatisticMedian, nil); ok {
		t.Fatal("a statistic of no values must be undefined")
	}
}

// TestWeightedMedianMatchesTheExpandedSample: the O(n) resample median equals the median of the
// resample written out and sorted.
func TestWeightedMedianMatchesTheExpandedSample(t *testing.T) {
	rng := rand.New(rand.NewSource(5))
	for range 2000 {
		n := 1 + rng.Intn(12)
		sorted := make([]int64, n)
		for i := range sorted {
			sorted[i] = int64(rng.Intn(50))
		}
		sorted = sortedInt64(sorted)
		counts := make([]int, n)
		var expanded []int64
		for range n {
			i := rng.Intn(n)
			counts[i]++
		}
		for i, c := range counts {
			for range c {
				expanded = append(expanded, sorted[i])
			}
		}
		if got, want := weightedMedian(sorted, counts), medianOfSorted(sortedInt64(expanded)); got != want {
			t.Fatalf("values %v counts %v: weighted median %v, want %v", sorted, counts, got, want)
		}
	}
}

// TestBootstrapMedianIsPinnedToItsSeed: the intervals of the median with seed 1640, 2000 resamples and
// 95% match an independent Python implementation of the same generator, resampling and percentile cut.
// Five runs give the sample range: the median of five draws lands on the smallest value more often
// than the 2.5% tail.
func TestBootstrapMedianIsPinnedToItsSeed(t *testing.T) {
	analysis := OperationalAnalysis{Confidence: 0.95, Resamples: 2000, Seed: 1640}
	for _, tc := range []struct {
		values       []int64
		lower, upper float64
	}{
		{[]int64{10, 20, 30, 40, 50}, 10, 50},
		{[]int64{120, 10, 20, 30, 40, 50, 60, 70, 80, 90, 100, 110}, 35, 95},
	} {
		lower, upper, ok := bootstrapMedian(sortedInt64(tc.values), analysis)
		if !ok || lower != tc.lower || upper != tc.upper {
			t.Fatalf("%v: interval [%v, %v] ok %t, want [%v, %v]", tc.values, lower, upper, ok, tc.lower, tc.upper)
		}
	}
	if _, _, ok := bootstrapMedian([]int64{1, 2, 3}, OperationalAnalysis{Confidence: 0.999, Resamples: 1000, Seed: 1}); ok {
		t.Fatal("an interval with fewer than 10 resamples in each tail must be withheld")
	}
}

// TestPerformanceSectionGradesApartFromValidity covers the grade paths.
func TestPerformanceSectionGradesApartFromValidity(t *testing.T) {
	cases := []struct {
		name     string
		protocol func(*OperationalProtocol)
		runs     func([]RunMeasurement)
		grade    string
		validity string
	}{
		{"no criteria and no budget", nil, nil, GradeNoCriteria, "valid"},
		{"criteria met", func(p *OperationalProtocol) {
			p.Criteria = []OperationalCriterion{{Condition: "cold", Metric: MetricWallMillis, Statistic: StatisticP95, Maximum: wallBase + 5}}
		}, nil, GradePass, "valid"},
		{"criterion missed", func(p *OperationalProtocol) {
			p.Criteria = []OperationalCriterion{{Condition: "warm", Metric: MetricWallMillis, Statistic: StatisticMedian, Maximum: wallBase + 2}}
		}, nil, GradeFail, "valid"},
		{"budget breached by one run", func(p *OperationalProtocol) { p.Budget = map[string]int64{MetricPeakRSSBytes: wallBase + 4} }, nil, GradeFail, "valid"},
		{"budget met", func(p *OperationalProtocol) { p.Budget = map[string]int64{MetricPeakRSSBytes: wallBase + 5} }, nil, GradePass, "valid"},
		{"every run timed out without criteria", nil, func(r []RunMeasurement) {
			for i := range r {
				r[i].Outcome, r[i].Failure, r[i].Metrics = RunTimedOut, "killed", nil
			}
		}, GradeFail, "valid"},
		{"a budget breach on a confounded first run still fails", func(p *OperationalProtocol) {
			p.OrderEffectTolerance = 0.5
			p.Budget = map[string]int64{MetricWallMillis: 2000}
		}, func(r []RunMeasurement) { firstOf(r, "cold").Metrics[MetricWallMillis] = 60000 }, GradeFail, "invalid"},
		{"a timed-out run breaches the budget", func(p *OperationalProtocol) { p.Budget = map[string]int64{MetricWallMillis: 1 << 40} }, func(r []RunMeasurement) {
			r[0].Outcome, r[0].Failure = RunTimedOut, "killed at the ceiling"
		}, GradeFail, "valid"},
		{"a failed run fails published criteria", func(p *OperationalProtocol) {
			p.Criteria = []OperationalCriterion{{Condition: "cold", Metric: MetricWallMillis, Statistic: StatisticMaximum, Maximum: 1 << 40}}
		}, func(r []RunMeasurement) { r[0].Outcome, r[0].Failure = RunFailed, "exit 2" }, GradeFail, "valid"},
		{"order effect within tolerance", func(p *OperationalProtocol) { p.OrderEffectTolerance = 0.5 }, nil, GradeNoCriteria, "valid"},
		{"order effect beyond tolerance is invalid and ungraded", func(p *OperationalProtocol) {
			p.OrderEffectTolerance = 0.5
			p.Budget = map[string]int64{MetricWallMillis: 1 << 40}
		}, func(r []RunMeasurement) { firstOf(r, "cold").Metrics[MetricWallMillis] = 5 * wallBase }, GradeUngraded, "invalid"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			protocol := evalProtocol()
			if tc.protocol != nil {
				tc.protocol(protocol)
			}
			m := opManifest(t, protocol, "alpha")
			receipt := opReceipt(t, m, "op")
			runs := opRuns(t, m, receipt, "alpha")
			if tc.runs != nil {
				tc.runs(runs)
			}
			set := opSet(t, m, receipt, runs)
			r, err := opReport(t, m, receipt, &set)
			if err != nil {
				t.Fatal(err)
			}
			p := r.Performance
			if p.Status != PerformanceMeasured || p.Grade != tc.grade || p.Validity.Status != tc.validity {
				t.Fatalf("performance %s grade %s validity %+v, want %s %s", p.Status, p.Grade, p.Validity, tc.grade, tc.validity)
			}
			if r.Scorecard.Validity.Status != "valid" || r.Assessment.Grade != GradePass {
				t.Fatalf("performance must not change the accuracy result: %s %s", r.Scorecard.Validity.Status, r.Assessment.Grade)
			}
			if err := ValidateReport(m, r); err != nil {
				t.Fatalf("a built report must validate: %v", err)
			}
		})
	}
}

func firstOf(runs []RunMeasurement, condition string) *RunMeasurement {
	best := -1
	for i, r := range runs {
		if r.Condition == condition && (best < 0 || r.OrderPosition < runs[best].OrderPosition) {
			best = i
		}
	}
	return &runs[best]
}

// TestBudgetBreachIsReportedRunByRun: a breach names the run, its metric, its value and the ceiling.
func TestBudgetBreachIsReportedRunByRun(t *testing.T) {
	protocol := evalProtocol()
	protocol.Budget = map[string]int64{MetricWallMillis: wallBase + 4}
	m := opManifest(t, protocol, "alpha")
	receipt := opReceipt(t, m, "op")
	runs := opRuns(t, m, receipt, "alpha")
	var failed *RunMeasurement
	for i := range runs {
		if runs[i].Condition == "warm" && runs[i].Repetition == 2 {
			failed = &runs[i]
		}
	}
	failed.Outcome, failed.Failure = RunFailed, "exit 3"
	delete(failed.Metrics, MetricWallMillis)
	set := opSet(t, m, receipt, runs)
	r, err := opReport(t, m, receipt, &set)
	if err != nil {
		t.Fatal(err)
	}
	b := r.Performance.Budget
	if len(b) != 1 || b[0].Within != 7 || b[0].Over != 2 || b[0].NotCompleted != 1 || b[0].Met {
		t.Fatalf("budget compliance %+v", b)
	}
	if len(r.Performance.BudgetBreaches) != 3 {
		t.Fatalf("breaches %+v", r.Performance.BudgetBreaches)
	}
	for _, br := range r.Performance.BudgetBreaches {
		switch {
		case br.Outcome == RunFailed:
			if br.Condition != "warm" || br.Repetition != 2 || br.Observed != nil {
				t.Fatalf("a failed run's breach %+v", br)
			}
		case br.Repetition != 5 || br.Observed == nil || *br.Observed != wallBase+5 || br.Ceiling != wallBase+4:
			t.Fatalf("an over-budget breach %+v", br)
		}
	}
	for _, c := range r.Performance.Conditions {
		if c.Condition == "warm" && (c.Completed != 4 || c.Failed != 1 || c.Metrics[0].N != 4) {
			t.Fatalf("a failed run must be counted and left out of the summary: %+v", c)
		}
	}
}

// TestOrderEffectIsReported: the first run in execution order is compared with the later median and the
// difference is published even when no tolerance decides anything on it.
func TestOrderEffectIsReported(t *testing.T) {
	m := opManifest(t, evalProtocol(), "alpha")
	receipt := opReceipt(t, m, "op")
	runs := opRuns(t, m, receipt, "alpha")
	first := firstOf(runs, "cold")
	first.Metrics[MetricWallMillis] = 2 * wallBase
	set := opSet(t, m, receipt, runs)
	r, err := opReport(t, m, receipt, &set)
	if err != nil {
		t.Fatal(err)
	}
	var later []int64
	for _, run := range runs {
		if run.Condition == "cold" && run.OrderPosition != first.OrderPosition {
			later = append(later, run.Metrics[MetricWallMillis])
		}
	}
	laterMedian := medianOfSorted(sortedInt64(later))
	for _, e := range r.Performance.OrderEffects {
		if e.Condition != "cold" || e.Metric != MetricWallMillis {
			continue
		}
		if e.FirstPosition != first.OrderPosition || *e.First != 2*wallBase || *e.LaterMedian != laterMedian || e.LaterRuns != 4 {
			t.Fatalf("order effect %+v", e)
		}
		if *e.Difference != 2*wallBase-laterMedian || *e.Relative != round6((2*wallBase-laterMedian)/laterMedian) || e.Exceeds {
			t.Fatalf("order effect %+v", e)
		}
		return
	}
	t.Fatal("no order effect for cold wall time")
}

// TestReportWithoutMeasurementsIsNotMeasured: observations of the existing schema still build a valid
// report, and its performance says why it was not measured.
func TestReportWithoutMeasurementsIsNotMeasured(t *testing.T) {
	for _, tc := range []struct {
		protocol *OperationalProtocol
		reason   string
	}{{nil, reasonNoProtocol}, {evalProtocol(), reasonNoMeasurement}} {
		m := opManifest(t, tc.protocol, "alpha")
		r, err := opReport(t, m, opReceipt(t, m, "op"), nil)
		if err != nil {
			t.Fatal(err)
		}
		if r.Performance.Status != PerformanceNotMeasured || r.Performance.Reason != tc.reason || r.Performance.Grade != "" || r.Measurements != nil {
			t.Fatalf("performance %+v", r.Performance)
		}
		if err := ValidateReport(m, r); err != nil {
			t.Fatal(err)
		}
	}
}

// TestReportRefusesForeignOrEditedMeasurements: a set of another engine, tool or receipt is refused at
// build time, and a report whose embedded set or performance section was edited does not validate.
func TestReportRefusesForeignOrEditedMeasurements(t *testing.T) {
	m := opManifest(t, evalProtocol(), "alpha", "beta")
	receipt := opReceipt(t, m, "op")
	betaSet := opSet(t, m, receipt, opRuns(t, m, receipt, "beta"))
	if _, err := opReport(t, m, receipt, &betaSet); err == nil || !strings.Contains(err.Error(), "not the scored engine") {
		t.Fatalf("another engine's measurements were accepted: %v", err)
	}
	other := opReceipt(t, m, "other-run")
	if _, err := opReport(t, m, other, &betaSet); err == nil || !errors.Is(err, ErrInvalidMeasurement) {
		t.Fatalf("measurements bound to another receipt were accepted: %v", err)
	}
	set := opSet(t, m, receipt, opRuns(t, m, receipt, "alpha"))
	for _, binary := range []string{"sha256:another-binary", ""} {
		obs := measuredObservations("alpha")
		engine := obs[0].Engine
		engine.BinaryDigest = binary
		for i := range obs {
			obs[i].Engine = engine
		}
		if _, err := BuildReport(m, receipt, Binding{Engine: engine, Truth: evalTruth(), Observations: obs, Measurements: &set}); err == nil || !strings.Contains(err.Error(), "is not the binary") {
			t.Fatalf("binary %q: a measured tool the observations do not name was accepted: %v", binary, err)
		}
	}
	r, err := opReport(t, m, receipt, &set)
	if err != nil {
		t.Fatal(err)
	}
	edits := map[string]func(*Report){
		"faster run": func(r *Report) {
			runs := append([]RunMeasurement(nil), r.Measurements.Runs...)
			runs[0].Metrics = map[string]int64{MetricWallMillis: 1, MetricPeakRSSBytes: 1}
			s := *r.Measurements
			s.Runs = runs
			r.Measurements = &s
		},
		"dropped set":     func(r *Report) { r.Measurements = nil },
		"graded pass":     func(r *Report) { r.Performance.Grade = GradePass },
		"hidden breaches": func(r *Report) { r.Performance.BudgetBreaches = nil; r.Performance.OrderEffects = nil },
	}
	for name, edit := range edits {
		edited := r
		edit(&edited)
		edited.ID, _ = digestReport(edited)
		if err := ValidateReport(m, edited); err == nil {
			t.Fatalf("%s: an edited report validated", name)
		}
	}
}

// TestPerformanceReportIsByteDeterministic: the same runs in any order give the same report bytes.
func TestPerformanceReportIsByteDeterministic(t *testing.T) {
	protocol := evalProtocol()
	protocol.Budget = map[string]int64{MetricWallMillis: wallBase + 3, MetricPeakRSSBytes: wallBase + 4}
	protocol.Criteria = []OperationalCriterion{{Condition: "warm", Metric: MetricWallMillis, Statistic: StatisticP90, Maximum: wallBase + 5}}
	m := opManifest(t, protocol, "alpha")
	receipt := opReceipt(t, m, "op")
	runs := opRuns(t, m, receipt, "alpha")
	var want []byte
	rng := rand.New(rand.NewSource(9))
	for i := range 4 {
		shuffled := append([]RunMeasurement(nil), runs...)
		rng.Shuffle(len(shuffled), func(a, b int) { shuffled[a], shuffled[b] = shuffled[b], shuffled[a] })
		set := opSet(t, m, receipt, shuffled)
		r, err := opReport(t, m, receipt, &set)
		if err != nil {
			t.Fatal(err)
		}
		got, err := benchmark.CanonicalJSON(r)
		if err != nil {
			t.Fatal(err)
		}
		if i == 0 {
			want = got
		} else if !bytes.Equal(got, want) {
			t.Fatal("report bytes depend on run order")
		}
	}
}

// TestCompareChecksRunnerClassAndBudget: measured participants on different runner classes, or one
// measured and one not, make the comparison incomparable; the same class keeps it complete.
func TestCompareChecksRunnerClassAndBudget(t *testing.T) {
	m := opManifest(t, evalProtocol(), "alpha", "beta")
	report := func(engine string, runner func(*RunnerIdentity), measured bool) Report {
		receipt := opReceipt(t, m, "run-"+engine)
		var set *MeasurementSet
		if measured {
			runs := opRuns(t, m, receipt, engine)
			for i := range runs {
				if runner != nil {
					runner(&runs[i].Runner)
				}
			}
			s := opSet(t, m, receipt, runs)
			set = &s
		}
		obs := measuredObservations(engine)
		r, err := BuildReport(m, receipt, Binding{Engine: obs[0].Engine, Truth: evalTruth(), Observations: obs, Measurements: set})
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	cases := []struct {
		name   string
		alpha  Report
		beta   Report
		status string
		reason string
	}{
		{"same class", report("alpha", nil, true), report("beta", nil, true), ComparisonComplete, ""},
		{"neither measured", report("alpha", nil, false), report("beta", nil, false), ComparisonComplete, ""},
		{"different cores", report("alpha", nil, true), report("beta", func(r *RunnerIdentity) { r.Cores = 8 }, true), ComparisonIncomparable, "different runner classes"},
		{"different kernel", report("alpha", nil, true), report("beta", func(r *RunnerIdentity) { r.Kernel = "5.15" }, true), ComparisonIncomparable, "different runner classes"},
		{"one unmeasured", report("alpha", nil, true), report("beta", nil, false), ComparisonIncomparable, "participant beta carries no measurement set"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := compareOK(t, m, ComparisonRequest{Mode: ModeMultiEngine, ProfileID: evalProfile, Engines: []string{"alpha", "beta"}, Reports: []Report{tc.alpha, tc.beta}, Truth: evalTruth()})
			if c.Status != tc.status || (tc.reason != "" && !strings.Contains(strings.Join(c.Reasons, "; "), tc.reason)) {
				t.Fatalf("status %s reasons %v, want %s %q", c.Status, c.Reasons, tc.status, tc.reason)
			}
			if tc.status == ComparisonIncomparable {
				for _, d := range c.Differences {
					if d.Decision != DecisionWithheld {
						t.Fatalf("an incomparable comparison made a decision: %+v", d)
					}
				}
			}
		})
	}
	// Budgets come from one manifest's protocol, so they can only differ when a report is forged; the
	// forged report is rejected and the comparison is incomplete.
	beta := report("beta", nil, true)
	beta.Performance.Budget = []BudgetCompliance{{Metric: MetricWallMillis, Ceiling: 1, Met: true}}
	beta.ID, _ = digestReport(beta)
	c := compareOK(t, m, ComparisonRequest{Mode: ModeMultiEngine, ProfileID: evalProfile, Engines: []string{"alpha", "beta"}, Reports: []Report{report("alpha", nil, true), beta}, Truth: evalTruth()})
	if c.Status == ComparisonComplete {
		t.Fatal("a report with a forged budget was compared")
	}
	if got := budgetKey(Performance{ProtocolDigest: "p", Budget: []BudgetCompliance{{Metric: MetricWallMillis, Ceiling: 5}}}); got != "protocol p wall_ms<=5" {
		t.Fatalf("budget key %q", got)
	}
	if _, reasons := operationalComparability([]string{"a", "b"}, map[string]*Report{
		"a": {Performance: Performance{Status: PerformanceMeasured, Runner: &RunnerIdentity{}, ProtocolDigest: "p1"}},
		"b": {Performance: Performance{Status: PerformanceMeasured, Runner: &RunnerIdentity{}, ProtocolDigest: "p2"}},
	}); len(reasons) != 1 || !strings.Contains(reasons[0], "different protocols or budgets") {
		t.Fatalf("different protocols: %v", reasons)
	}
}

// TestSuccessionDisclosesAProtocolChange: removing or loosening a published protocol needs a disclosed
// change; adding one does not.
func TestSuccessionDisclosesAProtocolChange(t *testing.T) {
	prev := opManifest(t, evalProtocol(), "alpha")
	prevDigest, err := DigestManifest(prev)
	if err != nil {
		t.Fatal(err)
	}
	next := func(protocol *OperationalProtocol, changes ...string) ClosureManifest {
		n := opManifest(t, protocol, "alpha")
		n.Revision = 2
		n.Supersedes = &Succession{Revision: 1, Digest: prevDigest, ScopeChangeRationale: "r", Changes: changes}
		return n
	}
	loosened := evalProtocol()
	loosened.Repetitions = 3
	if err := ValidateSuccession(prev, next(nil)); err == nil || !strings.Contains(err.Error(), "operational protocol") {
		t.Fatalf("an undisclosed removal was accepted: %v", err)
	}
	if err := ValidateSuccession(prev, next(loosened)); err == nil {
		t.Fatal("an undisclosed change was accepted")
	}
	if err := ValidateSuccession(prev, next(loosened, "profile "+evalProfile+" scorer 1 -> 2")); err == nil {
		t.Fatal("a change line about the scorer disclosed a protocol change")
	}
	if err := ValidateSuccession(prev, next(loosened, "profile "+evalProfile+" operational protocol runs 3 repetitions")); err != nil {
		t.Fatalf("a disclosed change was refused: %v", err)
	}
	if err := ValidateSuccession(prev, next(evalProtocol())); err != nil {
		t.Fatalf("an unchanged protocol was refused: %v", err)
	}
	without := evalManifest(t, "alpha")
	withoutDigest, _ := DigestManifest(without)
	added := opManifest(t, evalProtocol(), "alpha")
	added.Revision = 2
	added.Supersedes = &Succession{Revision: 1, Digest: withoutDigest, ScopeChangeRationale: "r"}
	if err := ValidateSuccession(without, added); err != nil {
		t.Fatalf("adding a protocol was refused: %v", err)
	}
}
