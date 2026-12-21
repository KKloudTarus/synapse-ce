package benchcore

import (
	"fmt"
	"sort"
	"strconv"
)

// Performance statuses.
const (
	PerformanceNotMeasured = "not_measured"
	PerformanceMeasured    = "measured"
)

// Performance is the report's operational section. Not measured means no measurement set was supplied;
// the reason says whether the profile published a protocol. A measured section carries its own validity
// and grade, apart from the accuracy grade: a slow engine's valid measurement fails, and a confounded
// measurement grades nothing.
type Performance struct {
	Status               string             `json:"status"`
	Reason               string             `json:"reason,omitempty"`
	Grade                string             `json:"grade,omitempty"`
	Validity             *Validity          `json:"validity,omitempty"`
	ProtocolDigest       string             `json:"protocol_digest,omitempty"`
	MeasurementSetDigest string             `json:"measurement_set_digest,omitempty"`
	Runner               *RunnerIdentity    `json:"runner,omitempty"`
	ToolVersionDigest    string             `json:"tool_version_digest,omitempty"`
	OrderDesign          string             `json:"order_design,omitempty"`
	Setup                string             `json:"setup,omitempty"`
	Method               *PerformanceMethod `json:"method,omitempty"`
	Conditions           []ConditionSummary `json:"conditions,omitempty"`
	Criteria             []OperationalCheck `json:"criteria,omitempty"`
	Budget               []BudgetCompliance `json:"budget,omitempty"`
	BudgetBreaches       []BudgetBreach     `json:"budget_breaches,omitempty"`
	OrderEffects         []OrderEffect      `json:"order_effects,omitempty"`
	Limitations          []string           `json:"limitations,omitempty"`
}

// PerformanceMethod records how the summaries were computed, with everything needed to reproduce them.
type PerformanceMethod struct {
	Quantiles  string  `json:"quantiles"`
	Interval   string  `json:"interval"`
	Generator  string  `json:"generator"`
	Seed       uint64  `json:"seed"`
	Resamples  int     `json:"resamples"`
	Confidence float64 `json:"confidence"`
}

// ConditionSummary is one condition's runs and the summary of each declared metric over its completed
// runs.
type ConditionSummary struct {
	Condition   string          `json:"condition"`
	Cache       string          `json:"cache"`
	Concurrency int             `json:"concurrency"`
	Runs        int             `json:"runs"`
	Completed   int             `json:"completed"`
	Failed      int             `json:"failed"`
	TimedOut    int             `json:"timed_out"`
	Metrics     []MetricSummary `json:"metrics"`
}

// MetricSummary summarizes one metric over a condition's completed runs. Hinges are Tukey's: the medians
// of the lower and upper halves, each half including the median when the count is odd. The median
// interval is a percentile bootstrap over runs; it is absent when fewer than two runs completed or the
// resamples leave too few in each tail.
type MetricSummary struct {
	Metric      string   `json:"metric"`
	N           int      `json:"n"`
	Minimum     *float64 `json:"minimum"`
	LowerHinge  *float64 `json:"lower_hinge"`
	Median      *float64 `json:"median"`
	UpperHinge  *float64 `json:"upper_hinge"`
	Maximum     *float64 `json:"maximum"`
	MedianLower *float64 `json:"median_lower,omitempty"`
	MedianUpper *float64 `json:"median_upper,omitempty"`
	Note        string   `json:"note,omitempty"`
}

// OperationalCheck is one published criterion applied to the observed statistic.
type OperationalCheck struct {
	Condition string   `json:"condition"`
	Metric    string   `json:"metric"`
	Statistic string   `json:"statistic"`
	Maximum   float64  `json:"maximum"`
	Observed  *float64 `json:"observed"`
	Met       bool     `json:"met"`
}

// BudgetCompliance counts, for one budgeted metric, the runs within the per-run ceiling, over it, and
// those that did not complete, which breach it.
type BudgetCompliance struct {
	Metric       string `json:"metric"`
	Ceiling      int64  `json:"ceiling"`
	Within       int    `json:"within"`
	Over         int    `json:"over"`
	NotCompleted int    `json:"not_completed"`
	Met          bool   `json:"met"`
}

// BudgetBreach is one run over one budget, or one run that did not complete under a budget.
type BudgetBreach struct {
	OrderPosition int    `json:"order_position"`
	Condition     string `json:"condition"`
	Repetition    int    `json:"repetition"`
	Metric        string `json:"metric"`
	Ceiling       int64  `json:"ceiling"`
	Observed      *int64 `json:"observed"`
	Outcome       string `json:"outcome"`
}

// OrderEffect compares a condition's first run in execution order with the median of its later runs, for
// one metric. Relative is the difference over that median, absent when the median is zero. Exceeds is
// set only when the protocol publishes a tolerance.
type OrderEffect struct {
	Condition     string   `json:"condition"`
	Metric        string   `json:"metric"`
	FirstPosition int      `json:"first_position"`
	First         *float64 `json:"first"`
	LaterMedian   *float64 `json:"later_median"`
	LaterRuns     int      `json:"later_runs"`
	Difference    *float64 `json:"difference"`
	Relative      *float64 `json:"relative"`
	Tolerance     float64  `json:"tolerance"`
	Exceeds       bool     `json:"exceeds"`
	Note          string   `json:"note,omitempty"`
}

const (
	reasonNoProtocol    = "the profile publishes no operational protocol, so performance is not measured"
	reasonNoMeasurement = "the profile publishes an operational protocol, but no measurement set was supplied"
)

// performance derives the report's operational section. set is nil when no measurement set was
// supplied. It assumes the set was checked against the protocol and the receipt. Its cost is
// O(C x M x (B x R)) for C conditions, M metrics, B resamples and R repetitions.
func performance(profile Profile, set *MeasurementSet) (Performance, error) {
	if set == nil {
		if profile.Operational == nil {
			return Performance{Status: PerformanceNotMeasured, Reason: reasonNoProtocol}, nil
		}
		return Performance{Status: PerformanceNotMeasured, Reason: reasonNoMeasurement}, nil
	}
	if profile.Operational == nil {
		return Performance{}, fmt.Errorf("%w: profile %s publishes no operational protocol", ErrInvalidMeasurement, profile.ID)
	}
	protocol := profile.Operational.canonical()
	setDigest, err := DigestMeasurementSet(*set)
	if err != nil {
		return Performance{}, err
	}
	runner := set.Runner
	p := Performance{
		Status:               PerformanceMeasured,
		ProtocolDigest:       set.ProtocolDigest,
		MeasurementSetDigest: setDigest,
		Runner:               &runner,
		ToolVersionDigest:    set.ToolVersionDigest,
		OrderDesign:          protocol.Order.Design,
		Setup:                protocol.Setup,
		Method: &PerformanceMethod{
			Quantiles:  "median and Tukey hinges; criterion percentiles are nearest-rank",
			Interval:   "percentile bootstrap of the median over completed runs",
			Generator:  "splitmix64",
			Seed:       protocol.Analysis.Seed,
			Resamples:  protocol.Analysis.Resamples,
			Confidence: protocol.Analysis.Confidence,
		},
	}
	byCondition := map[string][]RunMeasurement{}
	for _, r := range set.Runs {
		byCondition[r.Condition] = append(byCondition[r.Condition], r)
	}
	completedValues := map[[2]string][]int64{}
	anyNotCompleted := false
	thinConditions := 0
	for _, c := range protocol.Conditions {
		runs := byCondition[c.ID] // sorted by order position, as the set is
		s := ConditionSummary{Condition: c.ID, Cache: c.Cache, Concurrency: c.Concurrency, Runs: len(runs)}
		for _, r := range runs {
			switch r.Outcome {
			case RunCompleted:
				s.Completed++
			case RunFailed:
				s.Failed++
			case RunTimedOut:
				s.TimedOut++
			}
		}
		anyNotCompleted = anyNotCompleted || s.Completed < s.Runs
		if s.Completed < 10 {
			thinConditions++
		}
		for _, metric := range protocol.Metrics {
			var values []int64
			for _, r := range runs {
				if r.Outcome == RunCompleted {
					values = append(values, r.Metrics[metric])
				}
			}
			completedValues[[2]string{c.ID, metric}] = values
			s.Metrics = append(s.Metrics, summarize(metric, values, protocol.Analysis))
			p.OrderEffects = append(p.OrderEffects, orderEffect(c.ID, metric, runs, protocol.OrderEffectTolerance))
		}
		p.Conditions = append(p.Conditions, s)
	}
	for _, c := range protocol.Criteria {
		check := OperationalCheck{Condition: c.Condition, Metric: c.Metric, Statistic: c.Statistic, Maximum: c.Maximum}
		if v, ok := statistic(c.Statistic, completedValues[[2]string{c.Condition, c.Metric}]); ok {
			check.Observed = &v
			check.Met = v <= c.Maximum
		}
		p.Criteria = append(p.Criteria, check)
	}
	for _, metric := range sortedStrings(keysOf(protocol.Budget)) {
		ceiling := protocol.Budget[metric]
		b := BudgetCompliance{Metric: metric, Ceiling: ceiling}
		for _, r := range set.Runs {
			breach := BudgetBreach{OrderPosition: r.OrderPosition, Condition: r.Condition, Repetition: r.Repetition, Metric: metric, Ceiling: ceiling, Outcome: r.Outcome}
			if v, ok := r.Metrics[metric]; ok {
				breach.Observed = &v
			}
			switch {
			case r.Outcome != RunCompleted:
				b.NotCompleted++
				p.BudgetBreaches = append(p.BudgetBreaches, breach)
			case r.Metrics[metric] > ceiling:
				b.Over++
				p.BudgetBreaches = append(p.BudgetBreaches, breach)
			default:
				b.Within++
			}
		}
		b.Met = b.Over == 0 && b.NotCompleted == 0
		p.Budget = append(p.Budget, b)
	}
	sort.SliceStable(p.BudgetBreaches, func(i, j int) bool {
		if p.BudgetBreaches[i].OrderPosition != p.BudgetBreaches[j].OrderPosition {
			return p.BudgetBreaches[i].OrderPosition < p.BudgetBreaches[j].OrderPosition
		}
		return p.BudgetBreaches[i].Metric < p.BudgetBreaches[j].Metric
	})

	validity := Validity{Status: "valid"}
	for _, e := range p.OrderEffects {
		if e.Exceeds {
			validity.Reasons = append(validity.Reasons, "condition "+e.Condition+" "+e.Metric+": the first run differs from the later median by more than the published order-effect tolerance "+formatFloat(e.Tolerance))
		}
	}
	if len(validity.Reasons) > 0 {
		validity.Status = "invalid"
	}
	p.Validity = &validity

	// A run that did not complete and a run over its budget are observed per run; no order effect can
	// explain them away, so they fail the grade even when the statistics are confounded or no criteria
	// are published. Criteria hold statistics, which an order effect confounds.
	runFailures := anyNotCompleted
	for _, b := range p.Budget {
		runFailures = runFailures || !b.Met
	}
	criteriaMet := true
	for _, c := range p.Criteria {
		criteriaMet = criteriaMet && c.Met
	}
	switch {
	case runFailures:
		p.Grade = GradeFail
	case validity.Status != "valid":
		p.Grade = GradeUngraded
	case !protocol.CriteriaPublished():
		p.Grade = GradeNoCriteria
	case !criteriaMet:
		p.Grade = GradeFail
	default:
		p.Grade = GradePass
	}
	p.Limitations = performanceLimitations(protocol, thinConditions)
	return p, nil
}

func performanceLimitations(protocol OperationalProtocol, thinConditions int) []string {
	out := []string{
		"every value is observed on the recorded runner for the declared workload; no cost, price, capacity or other deployment is assumed or extrapolated",
		"criteria hold the point statistic to its ceiling; the median interval is reported beside it and is not part of the decision",
		"a run that did not complete is excluded from the summaries, counted per condition, breaches every published budget and fails the grade",
		"measurement sets are content-addressed, not signed: nothing stops an operator from measuring under one receipt twice and publishing the faster set",
	}
	if thinConditions > 0 {
		out = append(out, strconv.Itoa(thinConditions)+" condition(s) have fewer than 10 completed runs; a bootstrap interval of a median over so few runs undercovers")
	}
	if protocol.OrderEffectTolerance == 0 {
		out = append(out, "the protocol publishes no order-effect tolerance; first-run differences are reported and decide nothing")
	} else {
		out = append(out, "the order-effect check compares one first run per condition and metric with a fixed ratio bound, once per condition and metric with no multiplicity adjustment; a noisy workload can exceed it by chance")
	}
	if protocol.Order.Design == OrderFixed {
		out = append(out, "a fixed order confounds drift over time with condition and repetition")
	}
	return out
}

// sortedInt64 returns a sorted copy.
func sortedInt64(values []int64) []int64 {
	out := append([]int64(nil), values...)
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}

// medianOfSorted is the middle value, or the mean of the two middle values. The sum of two int64 is
// formed in float64 halves, so it cannot overflow, and the result is exact for values below 2^52.
func medianOfSorted(sorted []int64) float64 {
	n := len(sorted)
	if n%2 == 1 {
		return float64(sorted[n/2])
	}
	return float64(sorted[n/2-1])/2 + float64(sorted[n/2])/2
}

// nearestRank is the smallest value with at least pct percent of the values at or below it.
func nearestRank(sorted []int64, pct int) float64 {
	n := len(sorted)
	rank := (pct*n + 99) / 100 // ceil(pct * n / 100), in integers
	if rank < 1 {
		rank = 1
	}
	return float64(sorted[rank-1])
}

// statistic computes a criterion's statistic, false when there are no values.
func statistic(name string, values []int64) (float64, bool) {
	if len(values) == 0 {
		return 0, false
	}
	sorted := sortedInt64(values)
	if name == StatisticMedian {
		return medianOfSorted(sorted), true
	}
	return nearestRank(sorted, statisticPercent[name]), true
}

func ptr(v float64) *float64 { return &v }

func summarize(metric string, values []int64, analysis OperationalAnalysis) MetricSummary {
	s := MetricSummary{Metric: metric, N: len(values)}
	if len(values) == 0 {
		s.Note = "no run of this condition completed"
		return s
	}
	sorted := sortedInt64(values)
	n := len(sorted)
	half := (n + 1) / 2
	s.Minimum, s.Maximum = ptr(float64(sorted[0])), ptr(float64(sorted[n-1]))
	s.Median = ptr(medianOfSorted(sorted))
	s.LowerHinge = ptr(medianOfSorted(sorted[:half]))
	s.UpperHinge = ptr(medianOfSorted(sorted[n-half:]))
	if n < 2 {
		s.Note = "one completed run has no interval"
		return s
	}
	lower, upper, ok := bootstrapMedian(sorted, analysis)
	if !ok {
		s.Note = "the resamples leave fewer than " + strconv.Itoa(MinimumTailResamples) + " in each tail at the protocol's confidence"
		return s
	}
	s.MedianLower, s.MedianUpper = &lower, &upper
	return s
}

// bootstrapMedian resamples the runs with replacement B times and returns the percentile interval of the
// resampled medians. Each resample draws n counts over the sorted values from the recorded seed and
// reads its median by walking the cumulative counts, so a resample costs O(n) and needs no sort.
func bootstrapMedian(sorted []int64, analysis OperationalAnalysis) (float64, float64, bool) {
	if tailCut(analysis.Resamples, analysis.Confidence) < MinimumTailResamples {
		return 0, 0, false
	}
	n := len(sorted)
	rng := splitMix64{state: analysis.Seed}
	counts := make([]int, n)
	medians := make([]float64, 0, analysis.Resamples)
	for range analysis.Resamples {
		clear(counts)
		for range n {
			counts[rng.below(uint64(n))]++
		}
		medians = append(medians, weightedMedian(sorted, counts))
	}
	sort.Float64s(medians)
	lower, upper, ok := percentileBounds(medians, analysis.Confidence)
	if !ok {
		return 0, 0, false
	}
	// The bounds are resampled medians: integers or halves below 2^52, exact without rounding.
	return lower, upper, true
}

// weightedMedian is the median of the multiset that holds sorted[i] counts[i] times.
func weightedMedian(sorted []int64, counts []int) float64 {
	total := 0
	for _, c := range counts {
		total += c
	}
	// kth returns the k-th smallest element (1-based) of the multiset.
	kth := func(k int) int64 {
		seen := 0
		for i, c := range counts {
			seen += c
			if seen >= k {
				return sorted[i]
			}
		}
		return sorted[len(sorted)-1]
	}
	if total%2 == 1 {
		return float64(kth(total/2 + 1))
	}
	return float64(kth(total/2))/2 + float64(kth(total/2+1))/2
}

// orderEffect compares the condition's first run in execution order with the median of its later
// completed runs. runs are sorted by order position.
func orderEffect(condition, metric string, runs []RunMeasurement, tolerance float64) OrderEffect {
	e := OrderEffect{Condition: condition, Metric: metric, Tolerance: tolerance}
	if len(runs) == 0 {
		e.Note = "the condition has no runs"
		return e
	}
	// The first completed run is compared: when the first run in execution order did not complete, the
	// next one is the one that met the cold or unprimed state, and skipping it would hide its effect.
	firstIndex := -1
	var first RunMeasurement
	for i, r := range runs {
		if r.Outcome == RunCompleted {
			firstIndex, first = i, r
			break
		}
	}
	if firstIndex < 0 {
		e.FirstPosition = runs[0].OrderPosition
		e.Note = "no run of the condition completed"
		return e
	}
	e.FirstPosition = first.OrderPosition
	if firstIndex > 0 {
		e.Note = "the first run in execution order did not complete; the first completed run is compared"
	}
	var later []int64
	for _, r := range runs[firstIndex+1:] {
		if r.Outcome == RunCompleted {
			later = append(later, r.Metrics[metric])
		}
	}
	e.LaterRuns = len(later)
	e.First = ptr(float64(first.Metrics[metric]))
	if len(later) == 0 {
		e.Note = "no later run completed"
		return e
	}
	median := medianOfSorted(sortedInt64(later))
	e.LaterMedian = ptr(median)
	diff := *e.First - median // exact: both are integers or halves below 2^52
	e.Difference = ptr(diff)
	if median > 0 {
		e.Relative = ptr(round6(diff / median))
	}
	if tolerance > 0 {
		// The tolerance bounds the ratio both ways: the first run must lie within
		// [later median / (1 + tolerance), later median x (1 + tolerance)], so a fast first run is held to
		// the same bound as a slow one. The products are converted explicitly so no platform fuses them.
		factor := 1 + tolerance
		e.Exceeds = *e.First > float64(median*factor) || float64(*e.First*factor) < median
	}
	return e
}

func formatFloat(v float64) string { return strconv.FormatFloat(v, 'f', -1, 64) }
