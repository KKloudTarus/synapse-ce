package deliverytrial

import (
	"fmt"
	"slices"
	"sort"
	"time"
)

// PairedClient holds one client's evidence in one matched pair.
type PairedClient struct {
	Client    string
	Dedicated ClientResult
	Shared    ClientResult
	// TimelyFractionDiff is shared minus dedicated.
	TimelyFractionDiff float64
	// P95Diff is shared minus dedicated acknowledgement latency at the 95th percentile. It is
	// only meaningful when P95Comparable is true.
	P95Diff time.Duration
	// P95Comparable is true when both arms recorded at least one acknowledgement for this
	// client. A side with none has no latency, and its zero P95 is not a fast result.
	P95Comparable bool
}

// MatchedPair is one dedicated trial and one shared trial of the same workload.
type MatchedPair struct {
	Pair      int
	Workload  string
	Dedicated TrialResult
	Shared    TrialResult
	Clients   []PairedClient
	// Aggregate compares the trial totals. It is reported beside the clients, never in place of them.
	Aggregate PairedClient
}

// Spread is the median and range of one quantity across pairs.
type Spread[T float64 | time.Duration] struct {
	Median T
	Min    T
	Max    T
}

// ClientSummary is one client's evidence across every matched pair.
type ClientSummary struct {
	Client string
	Pairs  int

	DedicatedTimelyFraction Spread[float64]
	SharedTimelyFraction    Spread[float64]
	TimelyFractionDiff      Spread[float64]

	// The latency spreads use only the pairs whose arm recorded an acknowledgement, and
	// P95Diff only the pairs where both arms did. The counts say how many pairs each used.
	DedicatedP95      Spread[time.Duration]
	SharedP95         Spread[time.Duration]
	P95Diff           Spread[time.Duration]
	DedicatedP95Pairs int
	SharedP95Pairs    int
	P95DiffPairs      int

	// Unresolved counts events still unresolved or acknowledged but not stored after drain,
	// per arm, summed over pairs.
	DedicatedUnresolved int
	SharedUnresolved    int
	// Failures lists recorded failure evidence from the trials this client ran in, in run order.
	Failures []string
}

// Comparison is the paired evidence for one workload.
type Comparison struct {
	Workload string
	// RunOrder lists every trial id in the original run order.
	RunOrder  []string
	Pairs     []MatchedPair
	Clients   []ClientSummary
	Aggregate ClientSummary
}

// Compare pairs reduced trials by Pair. Each pair must hold exactly one dedicated and one shared
// trial of the same workload, and every trial must drive the same clients offering the same number
// of events at the same scheduled rate. Any other shape is refused with ErrUnmatched instead of
// being combined.
func Compare(results []TrialResult) (Comparison, error) {
	if len(results) == 0 {
		return Comparison{}, fmt.Errorf("%w: no trials", ErrUnmatched)
	}
	ordered := slices.Clone(results)
	sort.SliceStable(ordered, func(i, j int) bool { return ordered[i].Order < ordered[j].Order })

	cmp := Comparison{Workload: ordered[0].Workload}
	byPair := map[int][]TrialResult{}
	var pairIDs []int
	for _, r := range ordered {
		if r.Workload != cmp.Workload {
			return Comparison{}, fmt.Errorf("%w: trial %s runs workload %q, not %q", ErrUnmatched, r.TrialID, r.Workload, cmp.Workload)
		}
		if _, seen := byPair[r.Pair]; !seen {
			pairIDs = append(pairIDs, r.Pair)
		}
		byPair[r.Pair] = append(byPair[r.Pair], r)
		cmp.RunOrder = append(cmp.RunOrder, r.TrialID)
	}
	sort.Ints(pairIDs)
	for _, id := range pairIDs {
		mp, err := matchPair(id, byPair[id])
		if err != nil {
			return Comparison{}, err
		}
		cmp.Pairs = append(cmp.Pairs, mp)
	}
	ref := cmp.Pairs[0].Clients
	clients := make([]string, 0, len(ref))
	for _, pc := range ref {
		clients = append(clients, pc.Client)
	}
	for _, mp := range cmp.Pairs[1:] {
		if !sameClients(ref, mp.Clients) {
			return Comparison{}, fmt.Errorf("%w: pair %d has a different client set or offered load", ErrUnmatched, mp.Pair)
		}
	}
	for i, c := range clients {
		pcs := make([]PairedClient, len(cmp.Pairs))
		for j, mp := range cmp.Pairs {
			pcs[j] = mp.Clients[i]
		}
		cmp.Clients = append(cmp.Clients, summarizeClient(c, pcs, cmp.Pairs))
	}
	agg := make([]PairedClient, len(cmp.Pairs))
	for j, mp := range cmp.Pairs {
		agg[j] = mp.Aggregate
	}
	cmp.Aggregate = summarizeClient("", agg, cmp.Pairs)
	return cmp, nil
}

func matchPair(id int, trials []TrialResult) (MatchedPair, error) {
	if len(trials) != 2 {
		return MatchedPair{}, fmt.Errorf("%w: pair %d has %d trials, want one per arm", ErrUnmatched, id, len(trials))
	}
	var mp MatchedPair
	mp.Pair = id
	for _, t := range trials {
		switch t.Arm {
		case ArmDedicated:
			mp.Dedicated = t
		case ArmShared:
			mp.Shared = t
		}
	}
	if mp.Dedicated.TrialID == "" || mp.Shared.TrialID == "" {
		return MatchedPair{}, fmt.Errorf("%w: pair %d does not hold one dedicated and one shared trial", ErrUnmatched, id)
	}
	mp.Workload = mp.Dedicated.Workload
	if len(mp.Dedicated.Clients) != len(mp.Shared.Clients) {
		return MatchedPair{}, fmt.Errorf("%w: pair %d arms have different clients", ErrUnmatched, id)
	}
	for i, d := range mp.Dedicated.Clients {
		s := mp.Shared.Clients[i]
		if d.Client != s.Client || d.Offered != s.Offered || d.ScheduledRate != s.ScheduledRate {
			return MatchedPair{}, fmt.Errorf("%w: pair %d: client %s offers %d at %g/s dedicated and %s offers %d at %g/s shared", ErrUnmatched, id, d.Client, d.Offered, d.ScheduledRate, s.Client, s.Offered, s.ScheduledRate)
		}
		mp.Clients = append(mp.Clients, paired(d.Client, d, s))
	}
	mp.Aggregate = paired("", mp.Dedicated.Aggregate, mp.Shared.Aggregate)
	return mp, nil
}

func paired(client string, d, s ClientResult) PairedClient {
	pc := PairedClient{
		Client: client, Dedicated: d, Shared: s,
		TimelyFractionDiff: s.TimelyFraction - d.TimelyFraction,
		P95Comparable:      d.Latency.Samples > 0 && s.Latency.Samples > 0,
	}
	if pc.P95Comparable {
		pc.P95Diff = s.Latency.P95 - d.Latency.P95
	}
	return pc
}

// sameClients reports whether a pair drives the same clients at the same offered load as the
// reference pair. Within a pair both arms already match, so the dedicated side stands for both.
func sameClients(want, got []PairedClient) bool {
	if len(want) != len(got) {
		return false
	}
	for i, w := range want {
		g := got[i]
		if g.Client != w.Client || g.Dedicated.Offered != w.Dedicated.Offered || g.Dedicated.ScheduledRate != w.Dedicated.ScheduledRate {
			return false
		}
	}
	return true
}

func summarizeClient(client string, pcs []PairedClient, pairs []MatchedPair) ClientSummary {
	cs := ClientSummary{Client: client, Pairs: len(pcs)}
	var dFrac, sFrac, diffFrac []float64
	var dP95, sP95, diffP95 []time.Duration
	for _, pc := range pcs {
		dFrac = append(dFrac, pc.Dedicated.TimelyFraction)
		sFrac = append(sFrac, pc.Shared.TimelyFraction)
		diffFrac = append(diffFrac, pc.TimelyFractionDiff)
		if pc.Dedicated.Latency.Samples > 0 {
			dP95 = append(dP95, pc.Dedicated.Latency.P95)
		}
		if pc.Shared.Latency.Samples > 0 {
			sP95 = append(sP95, pc.Shared.Latency.P95)
		}
		if pc.P95Comparable {
			diffP95 = append(diffP95, pc.P95Diff)
		}
		cs.DedicatedUnresolved += unresolved(pc.Dedicated)
		cs.SharedUnresolved += unresolved(pc.Shared)
	}
	cs.DedicatedTimelyFraction = spread(dFrac)
	cs.SharedTimelyFraction = spread(sFrac)
	cs.TimelyFractionDiff = spread(diffFrac)
	cs.DedicatedP95, cs.DedicatedP95Pairs = spread(dP95), len(dP95)
	cs.SharedP95, cs.SharedP95Pairs = spread(sP95), len(sP95)
	cs.P95Diff, cs.P95DiffPairs = spread(diffP95), len(diffP95)
	for _, mp := range pairs {
		for _, t := range runOrder(mp) {
			if t.Failure != "" {
				cs.Failures = append(cs.Failures, t.TrialID+": "+t.Failure)
			}
		}
	}
	return cs
}

func runOrder(mp MatchedPair) []TrialResult {
	if mp.Shared.Order < mp.Dedicated.Order {
		return []TrialResult{mp.Shared, mp.Dedicated}
	}
	return []TrialResult{mp.Dedicated, mp.Shared}
}

func unresolved(c ClientResult) int {
	return c.Final[StatusUnresolved] + c.Final[StatusAcknowledgedNotStored]
}

func spread[T float64 | time.Duration](values []T) Spread[T] {
	if len(values) == 0 {
		return Spread[T]{}
	}
	sorted := slices.Clone(values)
	slices.Sort(sorted)
	n := len(sorted)
	median := sorted[n/2]
	if n%2 == 0 {
		median = (sorted[n/2-1] + sorted[n/2]) / 2
	}
	return Spread[T]{Median: median, Min: sorted[0], Max: sorted[n-1]}
}

// Verdict is the outcome of evaluating preregistered criteria for one client under one arm.
type Verdict string

const (
	VerdictMet          Verdict = "met"
	VerdictNotMet       Verdict = "not_met"
	VerdictInconclusive Verdict = "inconclusive"
)

// Criteria are the per-client acceptance criteria frozen before the trials ran.
type Criteria struct {
	// MinTimelyFraction is the lowest acceptable median timely fraction.
	MinTimelyFraction float64
	// MaxP95 is the highest acceptable median acknowledgement latency at the 95th percentile.
	MaxP95 time.Duration
	// MinPairs is the fewest matched pairs that can support a verdict.
	MinPairs int
}

// Evaluation is the criteria outcome for one client and arm.
type Evaluation struct {
	Client  string
	Arm     Arm
	Verdict Verdict
	// Conditions lists every reason the verdict is not met or is inconclusive.
	Conditions []string
}

// Evaluate applies frozen criteria to every client under both arms. A verdict is inconclusive,
// not met, when the evidence cannot support it: too few pairs, events still unresolved after
// drain, recorded failure evidence, or no acknowledgement to measure latency from.
func Evaluate(cmp Comparison, c Criteria) []Evaluation {
	var out []Evaluation
	for _, cs := range cmp.Clients {
		out = append(out,
			evaluateArm(cs, ArmDedicated, cs.DedicatedTimelyFraction.Median, cs.DedicatedP95.Median, cs.DedicatedUnresolved, latencySamples(cmp, cs.Client, ArmDedicated), c),
			evaluateArm(cs, ArmShared, cs.SharedTimelyFraction.Median, cs.SharedP95.Median, cs.SharedUnresolved, latencySamples(cmp, cs.Client, ArmShared), c),
		)
	}
	return out
}

func latencySamples(cmp Comparison, client string, arm Arm) int {
	n := 0
	for _, mp := range cmp.Pairs {
		for _, pc := range mp.Clients {
			if pc.Client != client {
				continue
			}
			if arm == ArmDedicated {
				n += pc.Dedicated.Latency.Samples
			} else {
				n += pc.Shared.Latency.Samples
			}
		}
	}
	return n
}

func evaluateArm(cs ClientSummary, arm Arm, frac float64, p95 time.Duration, unresolvedEvents, samples int, c Criteria) Evaluation {
	ev := Evaluation{Client: cs.Client, Arm: arm}
	var inconclusive, failed []string
	if cs.Pairs < c.MinPairs {
		inconclusive = append(inconclusive, fmt.Sprintf("%d matched pairs, criteria require %d", cs.Pairs, c.MinPairs))
	}
	if unresolvedEvents > 0 {
		inconclusive = append(inconclusive, fmt.Sprintf("%d events unresolved or acknowledged but not stored after drain", unresolvedEvents))
	}
	if len(cs.Failures) > 0 {
		inconclusive = append(inconclusive, fmt.Sprintf("%d trials carry failure evidence", len(cs.Failures)))
	}
	if samples == 0 {
		inconclusive = append(inconclusive, "no acknowledgement to measure latency from")
	}
	if frac < c.MinTimelyFraction {
		failed = append(failed, fmt.Sprintf("median timely fraction %.4f below %.4f", frac, c.MinTimelyFraction))
	}
	if samples > 0 && c.MaxP95 > 0 && p95 > c.MaxP95 {
		failed = append(failed, fmt.Sprintf("median p95 acknowledgement latency %s above %s", p95, c.MaxP95))
	}
	switch {
	case len(inconclusive) > 0:
		ev.Verdict = VerdictInconclusive
	case len(failed) > 0:
		ev.Verdict = VerdictNotMet
	default:
		ev.Verdict = VerdictMet
	}
	ev.Conditions = append(failed, inconclusive...)
	return ev
}
