package leaderuc

import (
	"context"
	"io"
	"log/slog"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type fakeLeadership struct {
	leader       atomic.Bool
	relinquished atomic.Int32
	// onRelinquish, when set, runs at the moment Relinquish is called.
	onRelinquish func()
}

func (f *fakeLeadership) IsLeader() bool { return f.leader.Load() }

func (f *fakeLeadership) Relinquish(context.Context, string) {
	if f.onRelinquish != nil {
		f.onRelinquish()
	}
	f.relinquished.Add(1)
	f.leader.Store(false)
}

// probe counts how many tasks run at once and how many runs started.
type probe struct {
	running atomic.Int32
	peak    atomic.Int32
	starts  atomic.Int32
}

func (p *probe) task(name string, body func(ctx context.Context)) Task {
	return Task{Name: name, Run: func(ctx context.Context) {
		p.starts.Add(1)
		now := p.running.Add(1)
		for {
			peak := p.peak.Load()
			if now <= peak || p.peak.CompareAndSwap(peak, now) {
				break
			}
		}
		defer p.running.Add(-1)
		body(ctx)
	}}
}

func untilCancelled(ctx context.Context) { <-ctx.Done() }

func eventually(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func newTestSupervisor(t *testing.T, leadership Leadership, tasks []Task, stuck func(error)) *Supervisor {
	t.Helper()
	if stuck == nil {
		stuck = func(err error) { t.Errorf("unexpected stuck: %v", err) }
	}
	s, err := NewSupervisor(leadership, tasks, 200*time.Millisecond, 5*time.Millisecond, stuck, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	s.backoff = 5 * time.Millisecond
	return s
}

func runSupervisor(t *testing.T, s *Supervisor) (context.CancelFunc, <-chan struct{}) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { s.Run(ctx); close(done) }()
	t.Cleanup(func() {
		cancel()
		<-done
	})
	return cancel, done
}

// TestTheGroupRunsOnlyWhileLeadingAndIsJoinedOnLoss: losing the lease stops every task before the
// supervisor can start another group, so two groups never overlap.
func TestTheGroupRunsOnlyWhileLeadingAndIsJoinedOnLoss(t *testing.T) {
	leadership := &fakeLeadership{}
	p := &probe{}
	s := newTestSupervisor(t, leadership, []Task{p.task("a", untilCancelled), p.task("b", untilCancelled)}, nil)
	runSupervisor(t, s)
	time.Sleep(30 * time.Millisecond)
	if p.starts.Load() != 0 {
		t.Fatal("a follower ran the singleton group")
	}
	for term := 1; term <= 3; term++ {
		leadership.leader.Store(true)
		eventually(t, "the group to start", func() bool { return p.running.Load() == 2 })
		leadership.leader.Store(false)
		eventually(t, "the group to stop", func() bool { return p.running.Load() == 0 })
	}
	if p.peak.Load() != 2 || p.starts.Load() != 6 {
		t.Fatalf("peak=%d starts=%d, want one group of two per term", p.peak.Load(), p.starts.Load())
	}
}

// TestATaskThatEndsIsRestartedAloneThenEscalates: a singleton that returns or panics is restarted on its
// own while the others keep running; once it has failed failureLimit times the whole group stops and
// the lease is relinquished for takeover.
func TestATaskThatEndsIsRestartedAloneThenEscalates(t *testing.T) {
	for name, body := range map[string]func(context.Context){
		"returns": func(context.Context) {},
		"panics":  func(context.Context) { panic("token=secret") },
	} {
		t.Run(name, func(t *testing.T) {
			leadership := &fakeLeadership{}
			p := &probe{}
			var survivorStarts, failingStarts atomic.Int32
			var survivorStopped atomic.Bool
			survivor := p.task("survivor", func(ctx context.Context) {
				survivorStarts.Add(1)
				<-ctx.Done()
				survivorStopped.Store(true)
			})
			failing := p.task("failing", func(ctx context.Context) {
				failingStarts.Add(1)
				body(ctx)
			})
			// What matters is the state at the moment of relinquishing, not after it.
			var stoppedAtRelinquish, runningAtRelinquish atomic.Int32
			leadership.onRelinquish = func() {
				if survivorStopped.Load() {
					stoppedAtRelinquish.Store(1)
				}
				runningAtRelinquish.Store(p.running.Load())
			}
			s := newTestSupervisor(t, leadership, []Task{survivor, failing}, nil)
			runSupervisor(t, s)
			leadership.leader.Store(true)
			eventually(t, "the lease to be relinquished", func() bool { return leadership.relinquished.Load() == 1 })
			if got := failingStarts.Load(); got != failureLimit {
				t.Fatalf("failing task started %d times, want %d before escalating", got, failureLimit)
			}
			if survivorStarts.Load() != 1 {
				t.Fatalf("the survivor was restarted %d times; a failing task must not take it down before escalation", survivorStarts.Load())
			}
			if stoppedAtRelinquish.Load() != 1 || runningAtRelinquish.Load() != 0 {
				t.Fatalf("relinquished before the group stopped: survivorStopped=%d running=%d", stoppedAtRelinquish.Load(), runningAtRelinquish.Load())
			}
		})
	}
}

// TestAPanicValueIsNotLogged: the panic value can carry credentials, so only its type reaches the log.
func TestAPanicValueIsNotLogged(t *testing.T) {
	var logs syncBuffer
	leadership := &fakeLeadership{}
	s, err := NewSupervisor(leadership, []Task{{Name: "p", Run: func(context.Context) { panic("token=secret") }}}, 200*time.Millisecond, 5*time.Millisecond,
		func(error) {}, slog.New(slog.NewTextHandler(&logs, nil)))
	if err != nil {
		t.Fatal(err)
	}
	s.backoff = time.Millisecond
	runSupervisor(t, s)
	leadership.leader.Store(true)
	eventually(t, "the lease to be relinquished", func() bool { return leadership.relinquished.Load() == 1 })
	if out := logs.String(); strings.Contains(out, "token=secret") || !strings.Contains(out, "panic_type=string") {
		t.Fatalf("panic log = %q", out)
	}
}

type syncBuffer struct {
	mu  sync.Mutex
	buf strings.Builder
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// TestAGroupThatIgnoresCancellationIsReportedStuck: a task that outlives the stop bound is not left
// running beside the next leader's group; the supervisor hands the failure to the process.
func TestAGroupThatIgnoresCancellationIsReportedStuck(t *testing.T) {
	leadership := &fakeLeadership{}
	release := make(chan struct{})
	defer close(release)
	var (
		mu    sync.Mutex
		stuck []error
	)
	s := newTestSupervisor(t, leadership, []Task{{Name: "deaf", Run: func(context.Context) { <-release }}}, func(err error) {
		mu.Lock()
		stuck = append(stuck, err)
		mu.Unlock()
	})
	_, done := runSupervisor(t, s)
	leadership.leader.Store(true)
	time.Sleep(30 * time.Millisecond)
	started := time.Now()
	leadership.leader.Store(false)
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the supervisor kept running after its group outlived the bound")
	}
	mu.Lock()
	defer mu.Unlock()
	if len(stuck) != 1 || time.Since(started) < 200*time.Millisecond {
		t.Fatalf("stuck=%v after %s, want one report after the 200ms bound", stuck, time.Since(started))
	}
}

// TestShutdownStopsTheGroup: the supervisor returns only after its tasks have, even a slow one.
func TestShutdownStopsTheGroup(t *testing.T) {
	leadership := &fakeLeadership{}
	p := &probe{}
	slow := p.task("slow", func(ctx context.Context) {
		<-ctx.Done()
		time.Sleep(100 * time.Millisecond)
	})
	s := newTestSupervisor(t, leadership, []Task{slow}, nil)
	cancel, done := runSupervisor(t, s)
	leadership.leader.Store(true)
	eventually(t, "the group to start", func() bool { return p.running.Load() == 1 })
	cancel()
	<-done
	if p.running.Load() != 0 {
		t.Fatal("the supervisor returned with a task still running")
	}
}

func TestNewSupervisorValidates(t *testing.T) {
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	stuck := func(error) {}
	for name, build := range map[string]func() (*Supervisor, error){
		"no leadership": func() (*Supervisor, error) { return NewSupervisor(nil, nil, time.Second, time.Second, stuck, log) },
		"no bound":      func() (*Supervisor, error) { return NewSupervisor(&fakeLeadership{}, nil, 0, time.Second, stuck, log) },
		"unnamed task": func() (*Supervisor, error) {
			return NewSupervisor(&fakeLeadership{}, []Task{{Run: untilCancelled}}, time.Second, time.Second, stuck, log)
		},
	} {
		if _, err := build(); err == nil {
			t.Fatalf("%s: accepted", name)
		}
	}
}

// TestRelinquishLetsAnotherInstanceTakeOver: after relinquishing, this instance does not campaign for
// one term, so a peer acquires the lease even though this one keeps ticking.
func TestRelinquishLetsAnotherInstanceTakeOver(t *testing.T) {
	store := newFakeLeaderStore()
	clock := &fakeClock{t: time.Unix(1000, 0)}
	a, err := NewElector(store, &fakeAudit{}, clock, "res", "a", 15*time.Second, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	b, err := NewElector(store, &fakeAudit{}, clock, "res", "b", 15*time.Second, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if err := a.tick(ctx); err != nil || !a.IsLeader() {
		t.Fatalf("a did not lead: %v", err)
	}
	a.Relinquish(ctx, "test")
	if a.IsLeader() {
		t.Fatal("a still leads after relinquishing")
	}
	_ = a.tick(ctx) // a ticks first and must not take the lease back
	if err := b.tick(ctx); err != nil || !b.IsLeader() || a.IsLeader() {
		t.Fatalf("after relinquish: a=%v b=%v err=%v", a.IsLeader(), b.IsLeader(), err)
	}
	// After the hold-off a campaigns again and follows b, who holds a live lease.
	clock.t = clock.t.Add(16 * time.Second)
	_ = b.tick(ctx)
	_ = a.tick(ctx)
	if a.IsLeader() || !b.IsLeader() {
		t.Fatalf("after the hold-off: a=%v b=%v", a.IsLeader(), b.IsLeader())
	}
}

// blockingStore lets a test hold an Acquire in flight.
type blockingStore struct {
	*fakeLeaderStore
	entered chan struct{}
	release chan struct{}
	fail    atomic.Bool
}

func (s *blockingStore) Acquire(ctx context.Context, resource, holder string, term time.Duration, now time.Time) (bool, int64, error) {
	if s.entered != nil {
		s.entered <- struct{}{}
		<-s.release
	}
	if s.fail.Load() {
		return false, 0, context.DeadlineExceeded
	}
	return s.fakeLeaderStore.Acquire(ctx, resource, holder, term, now)
}

// TestRelinquishDuringARenewalDoesNotKeepTheLease: a renewal already in flight when the supervisor
// relinquishes cannot leave this instance holding, or reporting, the lease it gave up.
func TestRelinquishDuringARenewalDoesNotKeepTheLease(t *testing.T) {
	store := &blockingStore{fakeLeaderStore: newFakeLeaderStore()}
	clock := &fakeClock{t: time.Unix(1000, 0)}
	a, err := NewElector(store, &fakeAudit{}, clock, "res", "a", 15*time.Second, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if err := a.tick(ctx); err != nil || !a.IsLeader() {
		t.Fatalf("a did not lead: %v", err)
	}
	store.entered, store.release = make(chan struct{}), make(chan struct{})
	renewed := make(chan struct{})
	go func() { _ = a.tick(ctx); close(renewed) }()
	<-store.entered // the renewal is inside Acquire
	relinquished := make(chan struct{})
	go func() { a.Relinquish(ctx, "test"); close(relinquished) }()
	// Give Relinquish time to run while the renewal is still inside Acquire; serialized, it waits.
	time.Sleep(50 * time.Millisecond)
	close(store.release)
	<-renewed
	<-relinquished
	if a.IsLeader() {
		t.Fatal("a reports leadership after relinquishing")
	}
	store.entered = nil
	b, err := NewElector(store, &fakeAudit{}, clock, "res", "b", 15*time.Second, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if err := b.tick(ctx); err != nil || !b.IsLeader() {
		t.Fatalf("b could not take the relinquished lease: %v", err)
	}
}

// TestLeadershipEndsBeforeTheLeaseCanLapse: with renewals failing, IsLeader keeps the group running
// while the last renewal still holds and stops reporting leadership a margin before it expires.
func TestLeadershipEndsBeforeTheLeaseCanLapse(t *testing.T) {
	store := &blockingStore{fakeLeaderStore: newFakeLeaderStore()}
	clock := &fakeClock{t: time.Unix(1000, 0)}
	a, err := NewElector(store, &fakeAudit{}, clock, "res", "a", 15*time.Second, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	a.SetSafetyMargin(6 * time.Second)
	ctx := context.Background()
	if err := a.tick(ctx); err != nil || !a.IsLeader() {
		t.Fatalf("a did not lead: %v", err)
	}
	store.fail.Store(true)
	clock.advance(5 * time.Second)
	if err := a.tick(ctx); err == nil || !a.IsLeader() {
		t.Fatalf("a transient renewal error dropped a lease that still holds: err=%v leader=%v", err, a.IsLeader())
	}
	clock.advance(4*time.Second + time.Millisecond) // 9s after the renewal: less than the 6s margin remains
	if a.IsLeader() {
		t.Fatal("leadership reported within the margin before the lease lapses")
	}
}

// TestRepeatedRelinquishesHoldOffLonger: a failure that keeps following the lease is slowed down.
func TestRepeatedRelinquishesHoldOffLonger(t *testing.T) {
	store := newFakeLeaderStore()
	clock := &fakeClock{t: time.Unix(1000, 0)}
	a, err := NewElector(store, &fakeAudit{}, clock, "res", "a", 15*time.Second, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	holdOff := func() time.Duration {
		if err := a.tick(ctx); err != nil || !a.IsLeader() {
			t.Fatalf("a did not lead: %v", err)
		}
		a.Relinquish(ctx, "test")
		start := clock.t
		for a.tick(ctx) == nil && !a.IsLeader() {
			clock.advance(time.Second)
		}
		return clock.t.Sub(start)
	}
	first, second := holdOff(), holdOff()
	if first != 15*time.Second || second != 30*time.Second {
		t.Fatalf("hold-offs = %s then %s, want one term then two", first, second)
	}
}

// TestAnUnsupervisedElectorDropsLeadershipOnAnError: callers that read IsLeader on their own keep the
// original fail-safe.
func TestAnUnsupervisedElectorDropsLeadershipOnAnError(t *testing.T) {
	store := &blockingStore{fakeLeaderStore: newFakeLeaderStore()}
	clock := &fakeClock{t: time.Unix(1000, 0)}
	a, err := NewElector(store, &fakeAudit{}, clock, "res", "a", 15*time.Second, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if err := a.tick(ctx); err != nil || !a.IsLeader() {
		t.Fatalf("a did not lead: %v", err)
	}
	store.fail.Store(true)
	if err := a.tick(ctx); err == nil || a.IsLeader() {
		t.Fatalf("leadership kept after an error without a margin: err=%v", err)
	}
}

// TestATaskThatEscalatesAgainIsQuarantined: a failure that follows the lease is in shared state, so the
// second escalation on an instance quarantines the task and keeps the lease and the other singletons.
func TestATaskThatEscalatesAgainIsQuarantined(t *testing.T) {
	leadership := &fakeLeadership{}
	var failingStarts, survivorStarts atomic.Int32
	survivorRunning := atomic.Bool{}
	tasks := []Task{
		{Name: "survivor", Run: func(ctx context.Context) {
			survivorStarts.Add(1)
			survivorRunning.Store(true)
			<-ctx.Done()
			survivorRunning.Store(false)
		}},
		{Name: "failing", Run: func(context.Context) { failingStarts.Add(1) }},
	}
	s := newTestSupervisor(t, leadership, tasks, nil)
	runSupervisor(t, s)
	leadership.leader.Store(true)
	eventually(t, "the first escalation", func() bool { return leadership.relinquished.Load() == 1 })
	leadership.leader.Store(true) // the lease comes back, as after the hold-off
	eventually(t, "the second run of the failing task to stop", func() bool { return failingStarts.Load() == 2*failureLimit })
	eventually(t, "the survivor to run in the second group", func() bool { return survivorRunning.Load() && survivorStarts.Load() == 2 })
	time.Sleep(50 * time.Millisecond)
	if leadership.relinquished.Load() != 1 || failingStarts.Load() != 2*failureLimit || !survivorRunning.Load() {
		t.Fatalf("relinquished=%d failingStarts=%d survivorRunning=%v, want the task quarantined and the lease kept",
			leadership.relinquished.Load(), failingStarts.Load(), survivorRunning.Load())
	}
}

// TestAFailedRenewalIsRetriedSoon: a leader retries one failed renewal after a fifth of the renew
// interval; a follower keeps the renew interval, so an outage is not hammered by every follower.
func TestAFailedRenewalIsRetriedSoon(t *testing.T) {
	e, err := NewElector(newFakeLeaderStore(), &fakeAudit{}, &fakeClock{t: time.Unix(1000, 0)}, "res", "a", 15*time.Second, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if got := e.interval(context.DeadlineExceeded); got != 5*time.Second {
		t.Fatalf("follower interval after failure = %s, want the renew interval", got)
	}
	if err := e.tick(context.Background()); err != nil || !e.IsLeader() {
		t.Fatalf("did not lead: %v", err)
	}
	if got := e.interval(nil); got != 5*time.Second {
		t.Fatalf("interval after success = %s", got)
	}
	if got := e.interval(context.DeadlineExceeded); got != time.Second {
		t.Fatalf("leader interval after failure = %s, want 1s", got)
	}
}

// TestRunRetriesAFailedRenewalSoon drives Run itself: after one failed renewal the next attempt comes a
// fifth of the renew interval later.
func TestRunRetriesAFailedRenewalSoon(t *testing.T) {
	store := &timedStore{fakeLeaderStore: newFakeLeaderStore(), failCall: 2}
	e, err := NewElector(store, &fakeAudit{}, &fakeClock{t: time.Unix(1000, 0)}, "res", "a", 2*time.Second, 500*time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	e.SetSafetyMargin(100 * time.Millisecond)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { e.Run(ctx); close(done) }()
	eventually(t, "three renewals", func() bool { return store.calls() >= 3 })
	cancel()
	<-done
	at := store.times()
	if gap := at[2].Sub(at[1]); gap > 300*time.Millisecond {
		t.Fatalf("retry after a failed renewal came %s later, want about 100ms", gap)
	}
}

// TestAHungRenewalTimesOut: a renewal that never returns is cut at the acquire timeout.
func TestAHungRenewalTimesOut(t *testing.T) {
	store := &timedStore{fakeLeaderStore: newFakeLeaderStore(), hang: true}
	e, err := NewElector(store, &fakeAudit{}, &fakeClock{t: time.Unix(1000, 0)}, "res", "a", time.Second, 200*time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	started := time.Now()
	if err := e.tick(context.Background()); err == nil {
		t.Fatal("a hung renewal reported success")
	}
	if elapsed := time.Since(started); elapsed > time.Second {
		t.Fatalf("hung renewal returned after %s, want about the 200ms renew interval", elapsed)
	}
}

// timedStore records when Acquire is called, fails the failCall-th call, and hangs until its context
// ends when hang is set.
type timedStore struct {
	*fakeLeaderStore
	failCall int
	hang     bool
	mu       sync.Mutex
	at       []time.Time
}

func (s *timedStore) Acquire(ctx context.Context, resource, holder string, term time.Duration, now time.Time) (bool, int64, error) {
	s.mu.Lock()
	s.at = append(s.at, time.Now())
	n := len(s.at)
	s.mu.Unlock()
	if s.hang {
		<-ctx.Done()
		return false, 0, ctx.Err()
	}
	if n == s.failCall {
		return false, 0, context.DeadlineExceeded
	}
	return s.fakeLeaderStore.Acquire(ctx, resource, holder, term, now)
}

func (s *timedStore) calls() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.at)
}

func (s *timedStore) times() []time.Time {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]time.Time(nil), s.at...)
}

// TestAHungRenewalStillLeavesTimeForItsRetry: with a safety margin, one renewal is bounded so that its
// retry still lands before the last renewal's window closes, and tick really uses that bound.
func TestAHungRenewalStillLeavesTimeForItsRetry(t *testing.T) {
	e, err := NewElector(newFakeLeaderStore(), &fakeAudit{}, &fakeClock{t: time.Unix(1000, 0)}, "res", "a", 15*time.Second, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if got := e.acquireTimeout(); got != 5*time.Second {
		t.Fatalf("unsupervised timeout = %s, want the renew interval", got)
	}
	e.SetSafetyMargin(8 * time.Second)
	// 15 - 8 - 5 - 1 retry leaves 1s: a renewal at +5s hanging 1s, retried at +7s... must end by +7s.
	if got := e.acquireTimeout(); got != time.Second {
		t.Fatalf("supervised timeout = %s, want 1s", got)
	}
	hung := &timedStore{fakeLeaderStore: newFakeLeaderStore(), hang: true}
	fast, err := NewElector(hung, &fakeAudit{}, &fakeClock{t: time.Unix(1000, 0)}, "res", "a", time.Second, 400*time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	fast.SetSafetyMargin(300 * time.Millisecond) // timeout = min(400ms, 1000-300-400-100) = 200ms
	started := time.Now()
	_ = fast.tick(context.Background())
	if elapsed := time.Since(started); elapsed > 350*time.Millisecond {
		t.Fatalf("tick waited %s on a hung renewal, want the 200ms supervised timeout", elapsed)
	}
}

// TestAnEscalationIsForgottenAfterAnHour: a task that escalates again long after its last escalation is a
// new failure and may move the lease again; within the hour it is quarantined.
func TestAnEscalationIsForgottenAfterAnHour(t *testing.T) {
	for name, gap := range map[string]time.Duration{"within the hour": 30 * time.Minute, "after the hour": 2 * time.Hour} {
		t.Run(name, func(t *testing.T) {
			leadership := &fakeLeadership{}
			var clockNs atomic.Int64
			clockNs.Store(time.Unix(1000, 0).UnixNano())
			var starts atomic.Int32
			s := newTestSupervisor(t, leadership, []Task{{Name: "failing", Run: func(context.Context) { starts.Add(1) }}}, nil)
			s.now = func() time.Time { return time.Unix(0, clockNs.Load()) }
			runSupervisor(t, s)
			leadership.leader.Store(true)
			eventually(t, "the first escalation", func() bool { return leadership.relinquished.Load() == 1 })
			clockNs.Add(int64(gap))
			leadership.leader.Store(true)
			eventually(t, "the second run to fail out", func() bool { return starts.Load() == 2*failureLimit })
			time.Sleep(50 * time.Millisecond)
			want := int32(1)
			if gap > escalationMemory {
				want = 2
			}
			if got := leadership.relinquished.Load(); got != want {
				t.Fatalf("relinquishes = %d, want %d", got, want)
			}
		})
	}
}

// TestAYieldIsNotLoggedAsAShutdown: a group stopped because a LeaseGate closed names that reason, and a
// plain cancellation still reads as a shutdown.
func TestAYieldIsNotLoggedAsAShutdown(t *testing.T) {
	for _, tc := range []struct {
		cause error
		want  string
	}{
		{cause: ErrGateClosed, want: `reason="` + ErrGateClosed.Error() + `"`},
		{cause: nil, want: "reason=shutdown"},
	} {
		leadership := &fakeLeadership{}
		leadership.leader.Store(true)
		var out syncBuffer
		var p probe
		s, err := NewSupervisor(leadership, []Task{p.task("a", untilCancelled)}, 200*time.Millisecond, 5*time.Millisecond, func(err error) { t.Errorf("stuck: %v", err) }, slog.New(slog.NewTextHandler(&out, nil)))
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancelCause(context.Background())
		done := make(chan struct{})
		go func() {
			defer close(done)
			s.Run(ctx)
		}()
		eventually(t, "the group to start", func() bool { return p.running.Load() == 1 })
		cancel(tc.cause)
		<-done
		if !strings.Contains(out.String(), "singleton group stopped") || !strings.Contains(out.String(), tc.want) {
			t.Fatalf("cause %v: log %q does not contain %q", tc.cause, out.String(), tc.want)
		}
	}
}
