package deliverybench

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/deliverytrial"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

var epoch = time.Date(2026, 12, 21, 9, 0, 0, 0, time.UTC)

// virtualClock jumps to every requested time, so a trial replays the same way every run.
type virtualClock struct{ now time.Time }

func (c *virtualClock) Now() time.Time { return c.now }

func (c *virtualClock) WaitUntil(ctx context.Context, t time.Time) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if t.After(c.now) {
		c.now = t
	}
	return nil
}

// bucket is a token bucket refilled continuously on the virtual clock.
type bucket struct {
	tokens float64
	last   time.Time
}

// fakeIngress models the fleet entry throttle, which limits requests per client address before
// any other work. A dedicated arm gives each peer its own address and therefore its own bucket;
// a shared arm puts every peer behind one proxy address and one bucket. Accepted events land in
// the shared backend store at the clock's current time.
type fakeIngress struct {
	clock    *virtualClock
	burst    float64
	perSec   float64
	retryHdr time.Duration
	store    *fakeStore

	openErr  map[int]error // keyed by the 1-based Open call
	opened   int
	arm      deliverytrial.Arm
	buckets  map[string]*bucket
	closeErr error
	// storeLag stamps stored rows this far behind the runner's clock, as a store whose clock runs
	// slightly behind would.
	storeLag time.Duration
}

func (f *fakeIngress) Open(_ context.Context, arm deliverytrial.Arm, _ []string) (ports.DeliverySender, error) {
	f.opened++
	if err := f.openErr[f.opened]; err != nil {
		return nil, err
	}
	f.arm = arm
	f.buckets = map[string]*bucket{}
	return f, nil
}

func (f *fakeIngress) Close(context.Context) error { return f.closeErr }

func (f *fakeIngress) Send(_ context.Context, client string, ids []string) (ports.DeliverySendResult, error) {
	key := client
	if f.arm == deliverytrial.ArmShared {
		key = "proxy"
	}
	now := f.clock.Now()
	b, ok := f.buckets[key]
	if !ok {
		b = &bucket{tokens: f.burst, last: now}
		f.buckets[key] = b
	}
	b.tokens = min(f.burst, b.tokens+now.Sub(b.last).Seconds()*f.perSec)
	b.last = now
	if b.tokens < 1 {
		return ports.DeliverySendResult{Outcome: deliverytrial.OutcomeRateLimited, RetryAfter: f.retryHdr}, nil
	}
	b.tokens--
	for _, id := range ids {
		if f.store.unique && f.store.has(id) {
			continue // ON CONFLICT (event_id) DO NOTHING
		}
		f.store.rows = append(f.store.rows, deliverytrial.StoredEvent{Client: client, EventID: id, StoredAt: now.Add(-f.storeLag)})
	}
	return ports.DeliverySendResult{Outcome: deliverytrial.OutcomeAccepted}, nil
}

type fakeStore struct {
	rows []deliverytrial.StoredEvent
	err  error
	// unique keeps the first row per event identity, as an idempotent insert does.
	unique bool
}

func (s *fakeStore) has(id string) bool {
	for _, r := range s.rows {
		if r.EventID == id {
			return true
		}
	}
	return false
}

func (s *fakeStore) StoredEvents(context.Context, []string) ([]deliverytrial.StoredEvent, error) {
	if s.err != nil {
		return nil, s.err
	}
	return append([]deliverytrial.StoredEvent(nil), s.rows...), nil
}

func baseProtocol() Protocol {
	clients := make([]ClientPlan, 4)
	for i, name := range []string{"peer-a", "peer-b", "peer-c", "peer-d"} {
		clients[i] = ClientPlan{Client: name, Events: 40, Interval: 250 * time.Millisecond, BatchSize: 4}
	}
	return Protocol{
		Workload:    "ordinary-4x40",
		Clients:     clients,
		Retry:       RetryPolicy{Backoff: time.Second, HonorRetryAfter: true, MaxAttempts: 8},
		Warmup:      2 * time.Second,
		Observation: 20 * time.Second,
		Drain:       30 * time.Second,
		Pairs:       3,
		Criteria:    deliverytrial.Criteria{MinTimelyFraction: 0.95, MaxP95: 5 * time.Second, MinPairs: 3},
	}
}

func newFixture(burst, perSec float64) (*Runner, *fakeIngress, *fakeStore, *virtualClock) {
	clock := &virtualClock{now: epoch}
	store := &fakeStore{}
	ing := &fakeIngress{clock: clock, burst: burst, perSec: perSec, retryHdr: time.Second, store: store, openErr: map[int]error{}}
	r, err := NewRunner(ing, store, clock)
	if err != nil {
		panic(err)
	}
	return r, ing, store, clock
}

func TestProtocolValidate(t *testing.T) {
	mutate := func(f func(*Protocol)) Protocol {
		p := baseProtocol()
		f(&p)
		return p
	}
	cases := []struct {
		name string
		p    Protocol
		want string
	}{
		{"valid", baseProtocol(), ""},
		{"no workload", mutate(func(p *Protocol) { p.Workload = "" }), "workload is empty"},
		{"no clients", mutate(func(p *Protocol) { p.Clients = nil }), "no clients"},
		{"two pairs", mutate(func(p *Protocol) { p.Pairs = 2 }), "need at least 3"},
		{"criteria above pairs", mutate(func(p *Protocol) { p.Criteria.MinPairs = 4 }), "criteria need 4 pairs"},
		{"zero drain", mutate(func(p *Protocol) { p.Drain = 0 }), "observation and drain"},
		{"zero backoff", mutate(func(p *Protocol) { p.Retry.Backoff = 0 }), "retry backoff"},
		{"duplicate client", mutate(func(p *Protocol) { p.Clients[1].Client = "peer-a" }), "listed twice"},
		{"zero batch", mutate(func(p *Protocol) { p.Clients[0].BatchSize = 0 }), "batch size"},
		{"schedule past observation", mutate(func(p *Protocol) { p.Clients[2].Events = 200 }), "after the"},
		{"unknown calibration", mutate(func(p *Protocol) { p.Calibration = "peer-z" }), "calibration client"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.p.Validate()
			if tc.want == "" {
				if err != nil {
					t.Fatalf("Validate() = %v, want nil", err)
				}
				return
			}
			if !errors.Is(err, ErrInvalidProtocol) || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("Validate() = %v, want ErrInvalidProtocol containing %q", err, tc.want)
			}
		})
	}
}

func TestPlanCounterbalancesArmsAndMatchesClients(t *testing.T) {
	p := baseProtocol()
	p.Pairs = 4
	specs := p.Plan()
	want := []struct {
		pair int
		arm  deliverytrial.Arm
	}{
		{1, deliverytrial.ArmDedicated}, {1, deliverytrial.ArmShared},
		{2, deliverytrial.ArmShared}, {2, deliverytrial.ArmDedicated},
		{3, deliverytrial.ArmDedicated}, {3, deliverytrial.ArmShared},
		{4, deliverytrial.ArmShared}, {4, deliverytrial.ArmDedicated},
	}
	if len(specs) != len(want) {
		t.Fatalf("Plan() has %d trials, want %d", len(specs), len(want))
	}
	ids := map[string]bool{}
	for i, s := range specs {
		if s.Order != i+1 || s.Pair != want[i].pair || s.Arm != want[i].arm {
			t.Fatalf("trial %d = order %d pair %d arm %s, want order %d pair %d arm %s", i, s.Order, s.Pair, s.Arm, i+1, want[i].pair, want[i].arm)
		}
		if !reflect.DeepEqual(s.Clients, p.Clients) {
			t.Fatalf("trial %s drives %v, want the protocol's clients", s.ID, s.Clients)
		}
		if ids[s.ID] {
			t.Fatalf("trial id %s repeats", s.ID)
		}
		ids[s.ID] = true
	}
}

func TestRunRecordsMatchedArmsAndReconciles(t *testing.T) {
	// Each peer offers 10 batches over 10 s. Its own bucket (burst 3, 2 per second) keeps up;
	// one shared bucket for four peers does not, so the shared arm refuses and retries.
	r, _, _, _ := newFixture(3, 2)
	p := baseProtocol()
	rec, err := r.Run(context.Background(), p)
	if err != nil {
		t.Fatalf("Run() = %v", err)
	}
	if rec.Calibration != nil {
		t.Fatalf("calibration recorded without one configured")
	}
	if len(rec.Trials) != 2*p.Pairs {
		t.Fatalf("recorded %d trials, want %d", len(rec.Trials), 2*p.Pairs)
	}

	refused := map[deliverytrial.Arm]int{}
	for _, tr := range rec.Trials {
		if tr.Failure != "" {
			t.Fatalf("trial %s failed: %s", tr.ID, tr.Failure)
		}
		perClient := map[string]int{}
		for _, o := range tr.Offered {
			perClient[o.Client]++
		}
		for _, c := range p.Clients {
			if perClient[c.Client] != c.Events {
				t.Fatalf("trial %s offers %d events for %s, want %d", tr.ID, perClient[c.Client], c.Client, c.Events)
			}
		}
		for _, a := range tr.Attempts {
			if a.Outcome == deliverytrial.OutcomeRateLimited {
				refused[tr.Arm]++
			}
		}
	}
	if refused[deliverytrial.ArmDedicated] != 0 {
		t.Fatalf("dedicated arm refused %d attempts, want 0", refused[deliverytrial.ArmDedicated])
	}
	if refused[deliverytrial.ArmShared] == 0 {
		t.Fatalf("shared arm refused no attempts; the fixture should overload one shared bucket")
	}

	cmp, evals, err := Summarize(rec)
	if err != nil {
		t.Fatalf("Summarize() = %v", err)
	}
	if len(cmp.Pairs) != p.Pairs || len(cmp.Clients) != len(p.Clients) {
		t.Fatalf("comparison has %d pairs and %d clients, want %d and %d", len(cmp.Pairs), len(cmp.Clients), p.Pairs, len(p.Clients))
	}
	for _, cs := range cmp.Clients {
		if cs.DedicatedTimelyFraction.Median != 1 {
			t.Fatalf("%s dedicated timely fraction %.4f, want 1", cs.Client, cs.DedicatedTimelyFraction.Median)
		}
		if cs.Pairs != p.Pairs {
			t.Fatalf("%s has %d pairs, want %d", cs.Client, cs.Pairs, p.Pairs)
		}
	}
	if len(evals) != 2*len(p.Clients) {
		t.Fatalf("Evaluate returned %d verdicts, want %d", len(evals), 2*len(p.Clients))
	}
	for _, ev := range evals {
		if ev.Arm == deliverytrial.ArmDedicated && ev.Verdict != deliverytrial.VerdictMet {
			t.Fatalf("%s dedicated verdict %s %v, want met", ev.Client, ev.Verdict, ev.Conditions)
		}
	}
}

func TestRunIsDeterministic(t *testing.T) {
	run := func() Record {
		r, _, _, _ := newFixture(3, 2)
		rec, err := r.Run(context.Background(), baseProtocol())
		if err != nil {
			t.Fatalf("Run() = %v", err)
		}
		return rec
	}
	first, second := run(), run()
	if !reflect.DeepEqual(first, second) {
		t.Fatalf("two runs of one protocol recorded different evidence")
	}
}

func TestRetryPolicy(t *testing.T) {
	one := []ClientPlan{{Client: "peer-a", Events: 4, Interval: 100 * time.Millisecond, BatchSize: 1}}
	cases := []struct {
		name      string
		retry     RetryPolicy
		retryHdr  time.Duration
		wantWaits []time.Duration
		wantAcked int
	}{
		{
			name:      "backoff only",
			retry:     RetryPolicy{Backoff: 500 * time.Millisecond, MaxAttempts: 10},
			retryHdr:  2 * time.Second,
			wantWaits: []time.Duration{0, 0, 0, 500 * time.Millisecond, 500 * time.Millisecond, 0, 500 * time.Millisecond, 500 * time.Millisecond},
			wantAcked: 4,
		},
		{
			name:      "honor retry-after",
			retry:     RetryPolicy{Backoff: 500 * time.Millisecond, HonorRetryAfter: true, MaxAttempts: 10},
			retryHdr:  2 * time.Second,
			wantWaits: []time.Duration{0, 0, 0, 2 * time.Second, 0},
			wantAcked: 4,
		},
		{
			name:      "give up after max attempts",
			retry:     RetryPolicy{Backoff: 100 * time.Millisecond, MaxAttempts: 1},
			retryHdr:  time.Second,
			wantWaits: []time.Duration{0, 0, 0, 0},
			wantAcked: 2,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			// Events at 2.0, 2.1, 2.2 and 2.3 s against burst 2, refill 1 per second: the first two
			// pass, the third is refused. RetryWait sits on the resend, not on the refused attempt.
			r, ing, _, _ := newFixture(2, 1)
			ing.retryHdr = tc.retryHdr
			p := baseProtocol()
			p.Clients, p.Retry = one, tc.retry
			tr, err := r.RunTrial(context.Background(), p, TrialSpec{ID: "t1", Order: 1, Pair: 1, Arm: deliverytrial.ArmDedicated, Clients: one})
			if err != nil {
				t.Fatalf("RunTrial() = %v", err)
			}
			var waits []time.Duration
			acked := 0
			for _, a := range tr.Attempts {
				waits = append(waits, a.RetryWait)
				if a.Outcome == deliverytrial.OutcomeAccepted {
					acked += len(a.EventIDs)
				}
			}
			if !reflect.DeepEqual(waits, tc.wantWaits) {
				t.Fatalf("retry waits = %v, want %v", waits, tc.wantWaits)
			}
			if acked != tc.wantAcked {
				t.Fatalf("acknowledged %d events, want %d", acked, tc.wantAcked)
			}
			if _, err := deliverytrial.Reduce(tr); err != nil {
				t.Fatalf("Reduce() = %v", err)
			}
		})
	}
}

func TestFailuresAreRecordedNotDropped(t *testing.T) {
	t.Run("ingress cannot open", func(t *testing.T) {
		r, ing, _, _ := newFixture(100, 100)
		ing.openErr[2] = errors.New("proxy refused the listener")
		rec, err := r.Run(context.Background(), baseProtocol())
		if err != nil {
			t.Fatalf("Run() = %v", err)
		}
		if len(rec.Trials) != 6 {
			t.Fatalf("recorded %d trials, want all 6 including the failed one", len(rec.Trials))
		}
		failed := rec.Trials[1]
		if !strings.Contains(failed.Failure, "proxy refused the listener") || len(failed.Attempts) != 0 {
			t.Fatalf("trial 2 = failure %q with %d attempts, want the open error and no attempts", failed.Failure, len(failed.Attempts))
		}
		_, evals, err := Summarize(rec)
		if err != nil {
			t.Fatalf("Summarize() = %v", err)
		}
		for _, ev := range evals {
			if ev.Verdict != deliverytrial.VerdictInconclusive {
				t.Fatalf("%s %s verdict %s, want inconclusive with failure evidence", ev.Client, ev.Arm, ev.Verdict)
			}
		}
	})
	t.Run("store cannot be read", func(t *testing.T) {
		r, _, store, _ := newFixture(100, 100)
		store.err = errors.New("connection reset")
		p := baseProtocol()
		tr, err := r.RunTrial(context.Background(), p, p.Plan()[0])
		if err != nil {
			t.Fatalf("RunTrial() = %v", err)
		}
		if !strings.Contains(tr.Failure, "read store after drain: connection reset") || len(tr.Stored) != 0 {
			t.Fatalf("failure %q with %d stored rows, want the store error and none", tr.Failure, len(tr.Stored))
		}
	})
	t.Run("cancelled context stops the study", func(t *testing.T) {
		r, _, _, _ := newFixture(100, 100)
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		if _, err := r.Run(ctx, baseProtocol()); !errors.Is(err, context.Canceled) {
			t.Fatalf("Run() = %v, want context.Canceled", err)
		}
	})
}

func TestCalibrationIsRecordedSeparately(t *testing.T) {
	r, _, _, _ := newFixture(3, 2)
	p := baseProtocol()
	p.Calibration = "peer-c"
	rec, err := r.Run(context.Background(), p)
	if err != nil {
		t.Fatalf("Run() = %v", err)
	}
	if rec.Calibration == nil {
		t.Fatalf("calibration trial missing")
	}
	cal := rec.Calibration
	if cal.Pair != 0 || cal.Order != 0 || cal.Arm != deliverytrial.ArmDedicated || len(cal.Offered) != 40 {
		t.Fatalf("calibration = pair %d order %d arm %s offered %d, want pair 0 order 0 dedicated 40", cal.Pair, cal.Order, cal.Arm, len(cal.Offered))
	}
	for _, o := range cal.Offered {
		if o.Client != "peer-c" {
			t.Fatalf("calibration offers an event for %s", o.Client)
		}
	}
	if len(rec.Trials) != 6 {
		t.Fatalf("paired trials = %d, want 6", len(rec.Trials))
	}
	if _, _, err := Summarize(rec); err != nil {
		t.Fatalf("Summarize() with calibration = %v", err)
	}
}

func TestOwnStoredDropsOtherTrialsRows(t *testing.T) {
	offered := []deliverytrial.OfferedEvent{{Client: "peer-a", EventID: "t2/peer-a/000000"}}
	stored := []deliverytrial.StoredEvent{
		{Client: "peer-a", EventID: "t1/peer-a/000000", StoredAt: epoch},
		{Client: "peer-a", EventID: "t2/peer-a/000000", StoredAt: epoch},
	}
	got := ownStored(offered, stored)
	if len(got) != 1 || got[0].EventID != "t2/peer-a/000000" {
		t.Fatalf("ownStored() = %v, want only this trial's row", got)
	}
}

// TestDriveClientRefusesWhatTheDriverCannotRun covers the checks DriveClient makes because a live
// peer calls it without Protocol.Validate: a zero batch size would never advance, and an event of
// another client would be attributed to this one.
func TestDriveClientRefusesWhatTheDriverCannotRun(t *testing.T) {
	clock := &virtualClock{now: epoch}
	ing := &fakeIngress{clock: clock, burst: 10, perSec: 10, store: &fakeStore{}, openErr: map[int]error{}}
	sender, err := ing.Open(context.Background(), deliverytrial.ArmDedicated, []string{"peer-a"})
	if err != nil {
		t.Fatal(err)
	}
	plan := ClientPlan{Client: "peer-a", Events: 2, Interval: time.Second, BatchSize: 1}
	events := offered("t1", epoch, 0, plan)
	retry := RetryPolicy{Backoff: time.Second, MaxAttempts: 2}
	deadline := epoch.Add(time.Minute)

	foreign := append([]deliverytrial.OfferedEvent(nil), events...)
	foreign[1].Client = "peer-b"
	tests := []struct {
		name   string
		plan   ClientPlan
		events []deliverytrial.OfferedEvent
		retry  RetryPolicy
	}{
		{"zero batch size", ClientPlan{Client: "peer-a", Events: 2, Interval: time.Second}, events, retry},
		{"no client name", ClientPlan{Events: 2, Interval: time.Second, BatchSize: 1}, events, retry},
		{"no retry bound", plan, events, RetryPolicy{Backoff: time.Second}},
		{"no backoff", plan, events, RetryPolicy{MaxAttempts: 2}},
		{"event of another client", plan, foreign, retry},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			done := make(chan error, 1)
			go func() {
				_, err := DriveClient(context.Background(), tt.plan, tt.events, tt.retry, deadline, sender, clock)
				done <- err
			}()
			select {
			case err := <-done:
				if !errors.Is(err, ErrInvalidProtocol) {
					t.Fatalf("err = %v, want ErrInvalidProtocol", err)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("DriveClient did not return")
			}
		})
	}

	attempts, err := DriveClient(context.Background(), plan, events, retry, deadline, sender, clock)
	if err != nil {
		t.Fatal(err)
	}
	if len(attempts) != 2 || attempts[0].Client != "peer-a" || attempts[1].Outcome != deliverytrial.OutcomeAccepted {
		t.Fatalf("attempts = %+v, want two accepted sends by peer-a", attempts)
	}
}

// TestSummarizeLeavesTheCalibrationOut runs a study with a calibration and checks the comparison
// holds only the paired trials, while the calibration still reduces on its own.
func TestSummarizeLeavesTheCalibrationOut(t *testing.T) {
	r, _, _, _ := newFixture(100, 100)
	p := baseProtocol()
	p.Calibration = "peer-a"
	rec, err := r.Run(context.Background(), p)
	if err != nil {
		t.Fatal(err)
	}
	if rec.Calibration == nil {
		t.Fatal("no calibration trial recorded")
	}
	cmp, _, err := Summarize(rec)
	if err != nil {
		t.Fatal(err)
	}
	if len(cmp.Pairs) != p.Pairs {
		t.Fatalf("comparison holds %d pairs, want %d", len(cmp.Pairs), p.Pairs)
	}
	cal, err := deliverytrial.Reduce(*rec.Calibration)
	if err != nil {
		t.Fatalf("calibration does not reduce on its own: %v", err)
	}
	if cal.Pair != 0 {
		t.Fatalf("calibration pair = %d, want 0", cal.Pair)
	}
}

// TestSummarizeRefusesARecordThatLeftItsFrozenProtocol edits a recorded study after the run. Each
// edit would change the comparison or the verdicts, so Summarize must refuse it.
func TestSummarizeRefusesARecordThatLeftItsFrozenProtocol(t *testing.T) {
	r, _, _, _ := newFixture(3, 2)
	p := baseProtocol()
	frozen, err := r.Run(context.Background(), p)
	if err != nil {
		t.Fatal(err)
	}
	want, err := p.Digest()
	if err != nil {
		t.Fatal(err)
	}
	if frozen.ProtocolVersion != ProtocolVersion || frozen.ProtocolDigest != want {
		t.Fatalf("record frozen as %q %q, want %q %q", frozen.ProtocolVersion, frozen.ProtocolDigest, ProtocolVersion, want)
	}
	if _, _, err := Summarize(frozen); err != nil {
		t.Fatalf("Summarize(unchanged record) = %v", err)
	}
	// A record saved and loaded again still matches its protocol.
	raw, err := json.Marshal(frozen)
	if err != nil {
		t.Fatal(err)
	}
	var reloaded Record
	if err := json.Unmarshal(raw, &reloaded); err != nil {
		t.Fatal(err)
	}
	if _, _, err := Summarize(reloaded); err != nil {
		t.Fatalf("Summarize(reloaded record) = %v", err)
	}

	cases := []struct {
		name string
		edit func(*Record)
	}{
		{"criteria loosened", func(rec *Record) { rec.Protocol.Criteria.MinTimelyFraction = 0.5 }},
		{"latency bound raised", func(rec *Record) { rec.Protocol.Criteria.MaxP95 = time.Hour }},
		{"drain lengthened", func(rec *Record) { rec.Protocol.Drain = time.Hour }},
		{"retry policy changed", func(rec *Record) { rec.Protocol.Retry.MaxAttempts = 1 }},
		{"no digest", func(rec *Record) { rec.ProtocolDigest = "" }},
		{"other version", func(rec *Record) { rec.ProtocolVersion = "synapse-delivery-protocol-v0" }},
		{"pair dropped", func(rec *Record) { rec.Trials = rec.Trials[:4] }},
		{"run order rewritten", func(rec *Record) { rec.Trials[0].Order, rec.Trials[1].Order = 2, 1 }},
		{"drain deadline moved", func(rec *Record) { rec.Trials[0].DrainDeadline = rec.Trials[0].DrainDeadline.Add(time.Hour) }},
		{"observation end moved", func(rec *Record) { rec.Trials[3].ObservationEnd = rec.Trials[3].ObservationEnd.Add(time.Second) }},
		{"client dropped from every trial", func(rec *Record) {
			for i := range rec.Trials {
				rec.Trials[i].Offered = without(rec.Trials[i].Offered, func(o deliverytrial.OfferedEvent) bool { return o.Client == "peer-d" })
				rec.Trials[i].Attempts = without(rec.Trials[i].Attempts, func(a deliverytrial.Attempt) bool { return a.Client == "peer-d" })
				rec.Trials[i].Stored = without(rec.Trials[i].Stored, func(s deliverytrial.StoredEvent) bool { return s.Client == "peer-d" })
			}
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rec := frozen
			rec.Protocol.Clients = append([]ClientPlan(nil), frozen.Protocol.Clients...)
			rec.Trials = append([]deliverytrial.Trial(nil), frozen.Trials...)
			tc.edit(&rec)
			if _, _, err := Summarize(rec); !errors.Is(err, ErrProtocolMismatch) {
				t.Fatalf("Summarize() = %v, want ErrProtocolMismatch", err)
			}
		})
	}
}

// TestRerunDoesNotReconcileAnEarlierRunsRows reruns one planned trial against the same store. The
// rerun's ingress refuses everything, so none of the first run's rows may read as its deliveries.
func TestRerunDoesNotReconcileAnEarlierRunsRows(t *testing.T) {
	r, _, store, clock := newFixture(100, 100)
	p := baseProtocol()
	spec := p.Plan()[0]
	if _, err := r.RunTrial(context.Background(), p, spec); err != nil {
		t.Fatal(err)
	}
	if len(store.rows) == 0 {
		t.Fatal("first run stored nothing")
	}

	refusing := &fakeIngress{clock: clock, burst: 0, perSec: 0, store: store, openErr: map[int]error{}}
	rerun, err := NewRunner(refusing, store, clock)
	if err != nil {
		t.Fatal(err)
	}
	tr, err := rerun.RunTrial(context.Background(), p, spec)
	if err != nil {
		t.Fatal(err)
	}
	res, err := deliverytrial.Reduce(tr)
	if err != nil {
		t.Fatal(err)
	}
	if n := res.Aggregate.Final[deliverytrial.StatusUnresolved]; n != res.Aggregate.Offered {
		t.Fatalf("rerun final = %v, want all %d offered events unresolved", res.Aggregate.Final, res.Aggregate.Offered)
	}
}

func without[T any](in []T, drop func(T) bool) []T {
	var out []T
	for _, v := range in {
		if !drop(v) {
			out = append(out, v)
		}
	}
	return out
}

// TestStoreClockSkewKeepsDeliveredRows stamps every stored row 1 ms behind the runner. With no
// warm-up the first events are stored "before" the trial start, and they must still count.
func TestStoreClockSkewKeepsDeliveredRows(t *testing.T) {
	r, ing, _, _ := newFixture(100, 100)
	ing.storeLag = time.Millisecond
	p := baseProtocol()
	p.Warmup = 0
	for i := range p.Clients {
		p.Clients[i].BatchSize = 1
	}
	tr, err := r.RunTrial(context.Background(), p, p.Plan()[0])
	if err != nil {
		t.Fatal(err)
	}
	res, err := deliverytrial.Reduce(tr)
	if err != nil {
		t.Fatal(err)
	}
	if n := res.Aggregate.Final[deliverytrial.StatusTimely]; n != res.Aggregate.Offered {
		t.Fatalf("final = %v, want all %d offered events timely", res.Aggregate.Final, res.Aggregate.Offered)
	}
}

// TestRerunAgainstAnIdempotentStore reruns one planned trial against a store that keeps the first
// row per identity. The rerun's own deliveries must be stored and timely, not lost to the first run.
func TestRerunAgainstAnIdempotentStore(t *testing.T) {
	r, _, store, _ := newFixture(100, 100)
	store.unique = true
	p := baseProtocol()
	spec := p.Plan()[0]
	for run := 1; run <= 2; run++ {
		tr, err := r.RunTrial(context.Background(), p, spec)
		if err != nil {
			t.Fatal(err)
		}
		res, err := deliverytrial.Reduce(tr)
		if err != nil {
			t.Fatal(err)
		}
		if n := res.Aggregate.Final[deliverytrial.StatusTimely]; n != res.Aggregate.Offered {
			t.Fatalf("run %d final = %v, want all %d offered events timely", run, res.Aggregate.Final, res.Aggregate.Offered)
		}
	}
}
