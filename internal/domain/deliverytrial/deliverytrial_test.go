package deliverytrial

import (
	"errors"
	"reflect"
	"testing"
	"time"
)

var t0 = time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)

func at(d time.Duration) time.Time { return t0.Add(d) }

const ms = time.Millisecond

// offered lists the known dataset's event identities per client. The same offer is used in both
// arms, so the workloads match.
var offered = []OfferedEvent{
	{Client: "agent-control", EventID: "c1", ScheduledAt: at(0)},
	{Client: "agent-control", EventID: "c2", ScheduledAt: at(0)},
	{Client: "agent-delayed", EventID: "d1", ScheduledAt: at(0)},
	{Client: "agent-delayed", EventID: "d2", ScheduledAt: at(0)},
	{Client: "agent-repeat", EventID: "r1", ScheduledAt: at(0)},
	{Client: "agent-unresolved", EventID: "u1", ScheduledAt: at(0)},
	{Client: "agent-unresolved", EventID: "u2", ScheduledAt: at(0)},
	{Client: "agent-unresolved", EventID: "u3", ScheduledAt: at(0)},
}

// knownTrial is the acceptance dataset: one delayed client, a repeated acknowledgement, an
// unresolved event and a fully delivered control. Attempts are listed out of time order on purpose.
func knownTrial(id string, order, pair int) Trial {
	return Trial{
		ID: id, Order: order, Pair: pair, Arm: ArmShared, Workload: "w-8x4",
		Start: at(0), ObservationEnd: at(10 * time.Second), DrainDeadline: at(30 * time.Second),
		Offered: offered,
		Attempts: []Attempt{
			// The delayed client is refused once, waits, and is acknowledged after the interval.
			{Client: "agent-delayed", EventIDs: []string{"d1", "d2"}, SentAt: at(11 * time.Second), RespondedAt: at(11200 * ms), Outcome: OutcomeAccepted, RetryWait: 10 * time.Second},
			{Client: "agent-delayed", EventIDs: []string{"d1", "d2"}, SentAt: at(100 * ms), RespondedAt: at(150 * ms), Outcome: OutcomeRateLimited},
			{Client: "agent-control", EventIDs: []string{"c1", "c2"}, SentAt: at(100 * ms), RespondedAt: at(200 * ms), Outcome: OutcomeAccepted},
			// The repeat client resends an event that was already acknowledged.
			{Client: "agent-repeat", EventIDs: []string{"r1"}, SentAt: at(100 * ms), RespondedAt: at(300 * ms), Outcome: OutcomeAccepted},
			{Client: "agent-repeat", EventIDs: []string{"r1"}, SentAt: at(500 * ms), RespondedAt: at(600 * ms), Outcome: OutcomeAccepted},
			// u2 is acknowledged but never stored by drain; u3 is never sent.
			{Client: "agent-unresolved", EventIDs: []string{"u1", "u2"}, SentAt: at(100 * ms), RespondedAt: at(200 * ms), Outcome: OutcomeAccepted},
		},
		Stored: []StoredEvent{
			{Client: "agent-control", EventID: "c1", StoredAt: at(300 * ms)},
			{Client: "agent-control", EventID: "c2", StoredAt: at(300 * ms)},
			{Client: "agent-control", EventID: "c2", StoredAt: at(300 * ms)}, // a duplicate row counts once
			{Client: "agent-delayed", EventID: "d1", StoredAt: at(11300 * ms)},
			{Client: "agent-delayed", EventID: "d2", StoredAt: at(11300 * ms)},
			{Client: "agent-repeat", EventID: "r1", StoredAt: at(400 * ms)},
			{Client: "agent-unresolved", EventID: "u1", StoredAt: at(300 * ms)},
			{Client: "agent-unresolved", EventID: "u2", StoredAt: at(31 * time.Second)}, // after drain
		},
	}
}

// cleanTrial delivers every offered event once, inside the interval.
func cleanTrial(id string, order, pair int) Trial {
	tr := Trial{
		ID: id, Order: order, Pair: pair, Arm: ArmDedicated, Workload: "w-8x4",
		Start: at(0), ObservationEnd: at(10 * time.Second), DrainDeadline: at(30 * time.Second),
		Offered: offered,
	}
	for _, o := range offered {
		tr.Attempts = append(tr.Attempts, Attempt{Client: o.Client, EventIDs: []string{o.EventID}, SentAt: at(100 * ms), RespondedAt: at(200 * ms), Outcome: OutcomeAccepted})
		tr.Stored = append(tr.Stored, StoredEvent{Client: o.Client, EventID: o.EventID, StoredAt: at(300 * ms)})
	}
	return tr
}

func final(timely, late, ackNotStored, unresolved int) map[EventStatus]int {
	return map[EventStatus]int{StatusTimely: timely, StatusLate: late, StatusAcknowledgedNotStored: ackNotStored, StatusUnresolved: unresolved}
}

func TestReduceKnownDataset(t *testing.T) {
	res, err := Reduce(knownTrial("shared-1", 2, 1))
	if err != nil {
		t.Fatal(err)
	}
	want := []ClientResult{
		{Client: "agent-control", Offered: 2, ScheduledRate: 0.2, AchievedRate: 0.2, TimelyAcks: 2, TimelyFraction: 1,
			Latency: Latency{Samples: 2, P50: 200 * ms, P95: 200 * ms, P99: 200 * ms}, Final: final(2, 0, 0, 0)},
		{Client: "agent-delayed", Offered: 2, ScheduledRate: 0.2, AchievedRate: 0, TimelyAcks: 0, TimelyFraction: 0,
			Refused: 1, Retries: 1, RetryWait: 10 * time.Second,
			Latency: Latency{Samples: 2, P50: 11200 * ms, P95: 11200 * ms, P99: 11200 * ms}, Final: final(0, 2, 0, 0)},
		{Client: "agent-repeat", Offered: 1, ScheduledRate: 0.1, AchievedRate: 0.1, TimelyAcks: 1, TimelyFraction: 1,
			RepeatedAcks: 1, Retries: 1,
			Latency: Latency{Samples: 1, P50: 300 * ms, P95: 300 * ms, P99: 300 * ms}, Final: final(1, 0, 0, 0)},
		{Client: "agent-unresolved", Offered: 3, ScheduledRate: 0.3, AchievedRate: 0.2, TimelyAcks: 2, TimelyFraction: 2.0 / 3.0,
			Latency: Latency{Samples: 2, P50: 200 * ms, P95: 200 * ms, P99: 200 * ms}, Final: final(1, 0, 1, 1)},
	}
	if !reflect.DeepEqual(res.Clients, want) {
		t.Fatalf("clients:\n got %+v\nwant %+v", res.Clients, want)
	}

	wantStatus := map[string]EventStatus{
		"c1": StatusTimely, "c2": StatusTimely,
		"d1": StatusLate, "d2": StatusLate,
		"r1": StatusTimely,
		"u1": StatusTimely, "u2": StatusAcknowledgedNotStored, "u3": StatusUnresolved,
	}
	if !reflect.DeepEqual(res.Statuses, wantStatus) {
		t.Fatalf("statuses = %v, want %v", res.Statuses, wantStatus)
	}

	agg := res.Aggregate
	if agg.Client != "" || agg.Offered != 8 || agg.TimelyAcks != 5 || agg.RepeatedAcks != 1 || agg.Refused != 1 || agg.Retries != 2 {
		t.Fatalf("aggregate counts = %+v", agg)
	}
	if !reflect.DeepEqual(agg.Final, final(4, 2, 1, 1)) {
		t.Fatalf("aggregate final = %v", agg.Final)
	}
	if agg.TimelyFraction != 5.0/8.0 || agg.Latency.Samples != 7 || agg.Latency.P50 != 200*ms || agg.Latency.P95 != 11200*ms {
		t.Fatalf("aggregate fraction and latency = %v %+v", agg.TimelyFraction, agg.Latency)
	}
	// Every offered event has exactly one final status.
	total := 0
	for _, n := range agg.Final {
		total += n
	}
	if total != agg.Offered {
		t.Fatalf("final statuses cover %d of %d offered events", total, agg.Offered)
	}
}

func TestReduceIsDeterministic(t *testing.T) {
	a, err := Reduce(knownTrial("shared-1", 2, 1))
	if err != nil {
		t.Fatal(err)
	}
	tr := knownTrial("shared-1", 2, 1)
	for i, j := 0, len(tr.Attempts)-1; i < j; i, j = i+1, j-1 {
		tr.Attempts[i], tr.Attempts[j] = tr.Attempts[j], tr.Attempts[i]
	}
	b, err := Reduce(tr)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(a, b) {
		t.Fatal("attempt order changed the reduction")
	}
}

func TestReduceRefusesInconsistentRecords(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*Trial)
	}{
		{"empty id", func(tr *Trial) { tr.ID = "" }},
		{"unknown arm", func(tr *Trial) { tr.Arm = "proxy" }},
		{"drain before observation end", func(tr *Trial) { tr.DrainDeadline = at(5 * time.Second) }},
		{"duplicate offer", func(tr *Trial) {
			tr.Offered = append(append([]OfferedEvent{}, tr.Offered...), OfferedEvent{Client: "agent-control", EventID: "c1", ScheduledAt: at(0)})
		}},
		{"attempt for unoffered event", func(tr *Trial) {
			tr.Attempts = append(tr.Attempts, Attempt{Client: "agent-control", EventIDs: []string{"zz"}, SentAt: at(ms), Outcome: OutcomeAccepted})
		}},
		{"attempt by another client", func(tr *Trial) {
			tr.Attempts = append(tr.Attempts, Attempt{Client: "agent-control", EventIDs: []string{"d1"}, SentAt: at(ms), Outcome: OutcomeAccepted})
		}},
		{"stored row for unoffered event", func(tr *Trial) {
			tr.Stored = append(tr.Stored, StoredEvent{Client: "agent-control", EventID: "zz", StoredAt: at(ms)})
		}},
		{"stored row under another client", func(tr *Trial) {
			tr.Stored = append(tr.Stored, StoredEvent{Client: "agent-repeat", EventID: "c1", StoredAt: at(ms)})
		}},
		{"attempt without client", func(tr *Trial) {
			tr.Attempts = append(tr.Attempts, Attempt{EventIDs: []string{"c1"}, SentAt: at(ms), RespondedAt: at(2 * ms), Outcome: OutcomeFailed})
		}},
		{"attempt without events", func(tr *Trial) {
			tr.Attempts = append(tr.Attempts, Attempt{Client: "agent-control", SentAt: at(ms), RespondedAt: at(2 * ms), Outcome: OutcomeFailed})
		}},
		{"event listed twice in one attempt", func(tr *Trial) {
			tr.Attempts = append(tr.Attempts, Attempt{Client: "agent-control", EventIDs: []string{"c1", "c1"}, SentAt: at(ms), RespondedAt: at(2 * ms), Outcome: OutcomeAccepted})
		}},
		{"unknown outcome", func(tr *Trial) {
			tr.Attempts = append(tr.Attempts, Attempt{Client: "agent-control", EventIDs: []string{"c1"}, SentAt: at(ms), RespondedAt: at(2 * ms), Outcome: "timeout"})
		}},
		{"accepted attempt without response time", func(tr *Trial) {
			tr.Attempts = append(tr.Attempts, Attempt{Client: "agent-control", EventIDs: []string{"c1"}, SentAt: at(ms), Outcome: OutcomeAccepted})
		}},
		{"response before send", func(tr *Trial) {
			tr.Attempts = append(tr.Attempts, Attempt{Client: "agent-control", EventIDs: []string{"c1"}, SentAt: at(5 * ms), RespondedAt: at(ms), Outcome: OutcomeRateLimited})
		}},
		{"send before the schedule", func(tr *Trial) {
			tr.Offered = append([]OfferedEvent{}, tr.Offered...)
			tr.Offered[0].ScheduledAt = at(time.Second) // c1 is sent at 100 ms
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tr := knownTrial("shared-1", 2, 1)
			tc.mutate(&tr)
			if _, err := Reduce(tr); !errors.Is(err, ErrInvalidTrial) {
				t.Fatalf("err = %v, want ErrInvalidTrial", err)
			}
		})
	}
}

func reducedPairs(t *testing.T, n int) []TrialResult {
	t.Helper()
	var out []TrialResult
	for p := 1; p <= n; p++ {
		// Alternate which arm runs first, as a paired order would.
		dOrder, sOrder := 2*p-1, 2*p
		if p%2 == 0 {
			dOrder, sOrder = sOrder, dOrder
		}
		for _, tr := range []Trial{cleanTrial("dedicated-"+string(rune('0'+p)), dOrder, p), knownTrial("shared-"+string(rune('0'+p)), sOrder, p)} {
			r, err := Reduce(tr)
			if err != nil {
				t.Fatal(err)
			}
			out = append(out, r)
		}
	}
	return out
}

func TestComparePairsByClientAndKeepsAggregateSeparate(t *testing.T) {
	cmp, err := Compare(reducedPairs(t, 3))
	if err != nil {
		t.Fatal(err)
	}
	wantOrder := []string{"dedicated-1", "shared-1", "shared-2", "dedicated-2", "dedicated-3", "shared-3"}
	if !reflect.DeepEqual(cmp.RunOrder, wantOrder) {
		t.Fatalf("run order = %v, want %v", cmp.RunOrder, wantOrder)
	}
	if len(cmp.Pairs) != 3 || len(cmp.Clients) != 4 {
		t.Fatalf("pairs=%d clients=%d", len(cmp.Pairs), len(cmp.Clients))
	}
	byClient := map[string]ClientSummary{}
	for _, cs := range cmp.Clients {
		byClient[cs.Client] = cs
	}
	delayed := byClient["agent-delayed"]
	if delayed.TimelyFractionDiff != (Spread[float64]{Median: -1, Min: -1, Max: -1}) {
		t.Fatalf("delayed timely diff = %+v", delayed.TimelyFractionDiff)
	}
	if delayed.P95Diff != (Spread[time.Duration]{Median: 11 * time.Second, Min: 11 * time.Second, Max: 11 * time.Second}) {
		t.Fatalf("delayed p95 diff = %+v", delayed.P95Diff)
	}
	control := byClient["agent-control"]
	if control.TimelyFractionDiff.Median != 0 || control.P95Diff.Median != 0 {
		t.Fatalf("control diffs = %+v %+v", control.TimelyFractionDiff, control.P95Diff)
	}
	if u := byClient["agent-unresolved"]; u.SharedUnresolved != 6 || u.DedicatedUnresolved != 0 {
		t.Fatalf("unresolved counts = shared %d dedicated %d", u.SharedUnresolved, u.DedicatedUnresolved)
	}
	// The aggregate is its own summary: 5 of 8 timely in shared against 8 of 8 dedicated.
	if cmp.Aggregate.Client != "" || cmp.Aggregate.TimelyFractionDiff.Median != 5.0/8.0-1 {
		t.Fatalf("aggregate diff = %+v", cmp.Aggregate.TimelyFractionDiff)
	}
}

func TestSpreadReportsMedianAndRange(t *testing.T) {
	got := spread([]float64{0.9, 0.5, 0.7, 1.0})
	want := Spread[float64]{Median: 0.8, Min: 0.5, Max: 1.0}
	if got != want {
		t.Fatalf("spread = %+v, want %+v", got, want)
	}
	d := spread([]time.Duration{3 * ms, 1 * ms, 2 * ms})
	if d != (Spread[time.Duration]{Median: 2 * ms, Min: 1 * ms, Max: 3 * ms}) {
		t.Fatalf("duration spread = %+v", d)
	}
}

func TestCompareRefusesUnmatchedTrials(t *testing.T) {
	cases := []struct {
		name   string
		mutate func([]TrialResult) []TrialResult
	}{
		{"different workload", func(rs []TrialResult) []TrialResult { rs[3].Workload = "w-16x4"; return rs }},
		{"two dedicated trials in one pair", func(rs []TrialResult) []TrialResult { rs[1].Arm = ArmDedicated; return rs }},
		{"missing arm", func(rs []TrialResult) []TrialResult { return rs[1:] }},
		{"different offered count", func(rs []TrialResult) []TrialResult {
			rs[1].Clients[0].Offered++
			return rs
		}},
		{"different offered count in another pair", func(rs []TrialResult) []TrialResult {
			rs[2].Clients[0].Offered++
			rs[3].Clients[0].Offered++
			return rs
		}},
		{"different scheduled rate", func(rs []TrialResult) []TrialResult {
			// The same events offered over a longer observation interval are a lighter load.
			rs[1].Clients[0].ScheduledRate /= 2
			return rs
		}},
		{"different scheduled rate in another pair", func(rs []TrialResult) []TrialResult {
			rs[4].Clients[0].ScheduledRate /= 2
			rs[5].Clients[0].ScheduledRate /= 2
			return rs
		}},
		{"no trials", func([]TrialResult) []TrialResult { return nil }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rs := tc.mutate(reducedPairs(t, 3))
			if _, err := Compare(rs); !errors.Is(err, ErrUnmatched) {
				t.Fatalf("err = %v, want ErrUnmatched", err)
			}
		})
	}
}

func TestEvaluateAppliesFrozenCriteria(t *testing.T) {
	criteria := Criteria{MinTimelyFraction: 0.95, MaxP95: 2 * time.Second, MinPairs: 3}
	cmp, err := Compare(reducedPairs(t, 3))
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]Verdict{}
	for _, ev := range Evaluate(cmp, criteria) {
		got[ev.Client+"/"+string(ev.Arm)] = ev.Verdict
		if ev.Verdict != VerdictMet && len(ev.Conditions) == 0 {
			t.Fatalf("%s/%s is %s without a recorded condition", ev.Client, ev.Arm, ev.Verdict)
		}
	}
	want := map[string]Verdict{
		"agent-control/dedicated": VerdictMet, "agent-control/shared": VerdictMet,
		"agent-delayed/dedicated": VerdictMet, "agent-delayed/shared": VerdictNotMet,
		"agent-repeat/dedicated": VerdictMet, "agent-repeat/shared": VerdictMet,
		"agent-unresolved/dedicated": VerdictMet, "agent-unresolved/shared": VerdictInconclusive,
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("verdicts = %v, want %v", got, want)
	}

	// Two pairs cannot support the frozen criteria, so every verdict is inconclusive.
	short, err := Compare(reducedPairs(t, 2))
	if err != nil {
		t.Fatal(err)
	}
	for _, ev := range Evaluate(short, criteria) {
		if ev.Verdict != VerdictInconclusive {
			t.Fatalf("%s/%s with 2 pairs = %s, want inconclusive", ev.Client, ev.Arm, ev.Verdict)
		}
	}
}

func TestEvaluateTreatsFailureEvidenceAsInconclusive(t *testing.T) {
	rs := reducedPairs(t, 3)
	rs[0].Failure = "driver exited 2 before drain"
	cmp, err := Compare(rs)
	if err != nil {
		t.Fatal(err)
	}
	for _, ev := range Evaluate(cmp, Criteria{MinTimelyFraction: 0.5, MinPairs: 3}) {
		if ev.Verdict != VerdictInconclusive {
			t.Fatalf("%s/%s = %s, want inconclusive with failure evidence", ev.Client, ev.Arm, ev.Verdict)
		}
	}
	if len(cmp.Aggregate.Failures) != 1 || cmp.Aggregate.Failures[0] != "dedicated-1: driver exited 2 before drain" {
		t.Fatalf("failures = %v", cmp.Aggregate.Failures)
	}
}

// A retry sent later can be answered before an earlier, slower send. The event's first
// acknowledgement is the earliest response, so its latency and timeliness follow that one.
func TestReduceTakesTheEarliestResponseAsTheFirstAcknowledgement(t *testing.T) {
	tr := Trial{
		ID: "shared-x", Order: 1, Pair: 1, Arm: ArmShared, Workload: "w-1",
		Start: at(0), ObservationEnd: at(10 * time.Second), DrainDeadline: at(30 * time.Second),
		Offered: []OfferedEvent{{Client: "agent-a", EventID: "e1", ScheduledAt: at(0)}},
		Attempts: []Attempt{
			{Client: "agent-a", EventIDs: []string{"e1"}, SentAt: at(100 * ms), RespondedAt: at(12 * time.Second), Outcome: OutcomeAccepted},
			{Client: "agent-a", EventIDs: []string{"e1"}, SentAt: at(200 * ms), RespondedAt: at(300 * ms), Outcome: OutcomeAccepted},
		},
		Stored: []StoredEvent{{Client: "agent-a", EventID: "e1", StoredAt: at(400 * ms)}},
	}
	res, err := Reduce(tr)
	if err != nil {
		t.Fatal(err)
	}
	c := res.Clients[0]
	if c.Latency.P50 != 300*ms || c.TimelyAcks != 1 || c.RepeatedAcks != 1 || res.Statuses["e1"] != StatusTimely {
		t.Fatalf("latency=%v timely=%d repeated=%d status=%s, want 300ms, 1, 1, timely", c.Latency.P50, c.TimelyAcks, c.RepeatedAcks, res.Statuses["e1"])
	}
}

// A client with no acknowledgement in one arm has no latency there. Its zero P95 must not
// enter the spreads or the paired difference as if it were the fastest result.
func TestCompareLeavesOutLatencyFromArmsWithoutAcknowledgements(t *testing.T) {
	rs := reducedPairs(t, 3)
	silent := func(r *TrialResult, client string) {
		for i := range r.Clients {
			if r.Clients[i].Client == client {
				r.Clients[i].Latency = Latency{}
			}
		}
	}
	// In pair 2 the shared arm of the control client recorded no acknowledgement.
	for i := range rs {
		if rs[i].Pair == 2 && rs[i].Arm == ArmShared {
			silent(&rs[i], "agent-control")
		}
	}
	cmp, err := Compare(rs)
	if err != nil {
		t.Fatal(err)
	}
	for _, mp := range cmp.Pairs {
		for _, pc := range mp.Clients {
			if pc.Client == "agent-control" && mp.Pair == 2 && (pc.P95Comparable || pc.P95Diff != 0) {
				t.Fatalf("pair 2 control: comparable=%t diff=%v, want not comparable", pc.P95Comparable, pc.P95Diff)
			}
		}
	}
	var control ClientSummary
	for _, cs := range cmp.Clients {
		if cs.Client == "agent-control" {
			control = cs
		}
	}
	if control.SharedP95Pairs != 2 || control.DedicatedP95Pairs != 3 || control.P95DiffPairs != 2 {
		t.Fatalf("latency pairs shared=%d dedicated=%d diff=%d, want 2, 3, 2", control.SharedP95Pairs, control.DedicatedP95Pairs, control.P95DiffPairs)
	}
	if control.SharedP95.Min != 200*ms {
		t.Fatalf("shared p95 min = %v, want 200ms with the silent arm left out", control.SharedP95.Min)
	}
}

// A rerun of the same protocol offers the same identities, so a shared store can still hold rows
// from the earlier run. A row written before this trial started is not this trial's delivery.
func TestReduceIgnoresRowsStoredBeforeTheTrialStarted(t *testing.T) {
	tr := knownTrial("shared-1", 2, 1)
	tr.Stored = append(append([]StoredEvent{}, tr.Stored...), StoredEvent{Client: "agent-unresolved", EventID: "u3", StoredAt: at(-time.Minute)})
	res, err := Reduce(tr)
	if err != nil {
		t.Fatal(err)
	}
	if res.Statuses["u3"] != StatusUnresolved {
		t.Fatalf("u3 = %s, want unresolved: its only row predates the trial", res.Statuses["u3"])
	}
}
