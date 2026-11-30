package leaderuc

import (
	"context"
	"errors"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

// LeaseHeld makes the single-lease fake a ports.LeaderLeaseReader with the production semantics: a holder
// is set and its term has not expired by now.
func (s *fakeLeaderStore) LeaseHeld(_ context.Context, _ string, now time.Time) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.present && s.holder != "" && s.expires.After(now), nil
}

func nopReport([]string) {}

func newTestGate(t *testing.T, reader ports.LeaderLeaseReader, clock ports.Clock, resources []string, interval time.Duration, waiting, yielded func([]string)) *LeaseGate {
	t.Helper()
	gate, err := NewLeaseGate(reader, clock, resources, interval, waiting, yielded)
	if err != nil {
		t.Fatal(err)
	}
	return gate
}

// takeoverRun replays one control owner handover on a fake clock against the gate of a process that waits
// for the control owner's lease. Two control electors share one lease: the leader renews every renew
// interval until it leaves at leaveAt (resigning, or dying without a resign), and the standby campaigns
// every renew interval from its own phase. The waiting process checks the lease every term from its own
// phase. At equal instants checkFirst orders the gate's check before the electors' ticks. It returns the
// first instant at which the gate was open while a control elector led, or -1.
func takeoverRun(t *testing.T, gatePhase, standbyPhase, leaveAt time.Duration, resign, standby, checkFirst bool) time.Duration {
	t.Helper()
	const (
		term  = 15 * time.Second
		renew = 3 * time.Second
		until = 120 * time.Second
	)
	ctx := context.Background()
	clock := &fakeClock{t: time.Unix(1000, 0)}
	start := clock.t
	store := newFakeLeaderStore()
	leader, err := NewElector(store, &fakeAudit{}, clock, "control-owner", "control-a", term, renew)
	if err != nil {
		t.Fatal(err)
	}
	follower, err := NewElector(store, &fakeAudit{}, clock, "control-owner", "control-b", term, renew)
	if err != nil {
		t.Fatal(err)
	}
	gate := newTestGate(t, store, clock, []string{"control-owner"}, term, nopReport, nopReport)
	due := func(at, phase, every time.Duration) bool { return at >= phase && (at-phase)%every == 0 }
	// next is the first instant after at that one of the schedules is due; nothing changes in between.
	next := func(at time.Duration) time.Duration {
		after := func(phase, every time.Duration) time.Duration {
			if at < phase {
				return phase
			}
			return phase + ((at-phase)/every+1)*every
		}
		n := after(gatePhase, term)
		if at < leaveAt {
			n = min(n, after(renew, renew), leaveAt)
		}
		if standby {
			n = min(n, after(standbyPhase, renew))
		}
		return n
	}
	// The leader holds the lease before the replay starts.
	if err := leader.tick(ctx); err != nil || !leader.IsLeader() {
		t.Fatalf("the control leader did not take the lease: %v", err)
	}
	left := false
	for at := time.Duration(0); at <= until; at = next(at) {
		clock.t = start.Add(at)
		if checkFirst && due(at, gatePhase, term) {
			gate.check(ctx)
		}
		if !left && at >= leaveAt {
			left = true
			if resign {
				leader.resign()
			}
		}
		if !left && due(at, renew, renew) {
			_ = leader.tick(ctx)
		}
		if standby && due(at, standbyPhase, renew) {
			_ = follower.tick(ctx)
		}
		if !checkFirst && due(at, gatePhase, term) {
			gate.check(ctx)
		}
		if gate.IsOpen() && (leader.IsLeader() || follower.IsLeader()) {
			return at
		}
	}
	if !standby && !gate.IsOpen() {
		t.Fatalf("with no standby the gate never opened after the control leader left at %s", leaveAt)
	}
	return -1
}

// TestTheGateNeverOpensInAStandbysTakeoverGap reproduces the takeover gap of #1559: with two control
// replicas the leader resigns (or dies and its term lapses), and the standby takes the lease on its next
// renewal, up to one renew interval later. A process waiting for that lease checks it once per term. A
// wait that opens on the first free check opens whenever a check lands in that gap and then runs beside
// the standby. Every phase of the check, of the standby's renewals and of the leader's departure is
// swept; the gate must never be open while either control elector leads.
func TestTheGateNeverOpensInAStandbysTakeoverGap(t *testing.T) {
	runs := 0
	for _, resign := range []bool{true, false} {
		for _, checkFirst := range []bool{true, false} {
			for gatePhase := time.Duration(0); gatePhase < 15*time.Second; gatePhase += 500 * time.Millisecond {
				for standbyPhase := 50 * time.Millisecond; standbyPhase < 3*time.Second; standbyPhase += 500 * time.Millisecond {
					for leave := 40 * time.Second; leave < 43*time.Second; leave += 500 * time.Millisecond {
						runs++
						if at := takeoverRun(t, gatePhase, standbyPhase, leave, resign, true, checkFirst); at >= 0 {
							t.Fatalf("resign=%v checkFirst=%v gate phase %s, standby phase %s, leader left at %s: the gate was open beside a control leader at %s",
								resign, checkFirst, gatePhase, standbyPhase, leave, at)
						}
					}
				}
			}
		}
	}
	if runs == 0 {
		t.Fatal("no interleaving ran")
	}
}

// TestTheGateOpensOnceTheControlOwnerIsGone: without a standby the lease stays free after the leader
// leaves, and the gate opens; takeoverRun fails the test if it never does.
func TestTheGateOpensOnceTheControlOwnerIsGone(t *testing.T) {
	for _, resign := range []bool{true, false} {
		for gatePhase := time.Duration(0); gatePhase < 15*time.Second; gatePhase += 1500 * time.Millisecond {
			if at := takeoverRun(t, gatePhase, 0, 40*time.Second, resign, false, false); at >= 0 {
				t.Fatalf("resign=%v gate phase %s: open beside the leader at %s", resign, gatePhase, at)
			}
		}
	}
}

// TestTheGateStopsTheWorkWhenTheOtherOwnerReturns: after the gate opened, a check that finds the other
// owner's lease held cancels the held work and reports it once; checks that keep finding it held only
// report the wait. Two free checks open the gate again, and the work runs again.
func TestTheGateStopsTheWorkWhenTheOtherOwnerReturns(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	clock := &fakeClock{t: time.Unix(1000, 0)}
	store := newFakeLeaderStore()
	var (
		mu       sync.Mutex
		yields   [][]string
		waitings int
	)
	gate := newTestGate(t, store, clock, []string{"control-owner"}, time.Hour, func([]string) {
		mu.Lock()
		waitings++
		mu.Unlock()
	}, func(held []string) {
		mu.Lock()
		yields = append(yields, held)
		mu.Unlock()
	})
	var runs, running atomic.Int32
	held := make(chan struct{})
	go func() {
		defer close(held)
		gate.Hold(ctx, func(runCtx context.Context) {
			runs.Add(1)
			running.Store(1)
			<-runCtx.Done()
			running.Store(0)
		})
	}()
	gate.check(ctx)
	if gate.IsOpen() {
		t.Fatal("the gate opened on one free check")
	}
	gate.check(ctx)
	waitFor(t, "the work to start", func() bool { return running.Load() == 1 })
	if _, _, err := store.Acquire(ctx, "control-owner", "control-b", time.Hour, clock.Now()); err != nil {
		t.Fatal(err)
	}
	gate.check(ctx)
	waitFor(t, "the work to stop", func() bool { return running.Load() == 0 })
	gate.check(ctx)
	gate.check(ctx)
	mu.Lock()
	if len(yields) != 1 || !slices.Equal(yields[0], []string{"control-owner"}) || waitings != 2 {
		t.Fatalf("yields = %v, waiting reports = %d; want one yield and two waiting reports", yields, waitings)
	}
	mu.Unlock()
	if err := store.Resign(ctx, "control-owner", "control-b", clock.Now()); err != nil {
		t.Fatal(err)
	}
	gate.check(ctx)
	if gate.IsOpen() || running.Load() != 0 {
		t.Fatal("the gate reopened on one free check")
	}
	gate.check(ctx)
	waitFor(t, "the work to run again", func() bool { return running.Load() == 1 && runs.Load() == 2 })
	cancel()
	<-held
}

type erroringReader struct {
	fail bool
	held bool
}

var _ ports.LeaderLeaseReader = (*blockingReader)(nil)

func (r *erroringReader) LeaseHeld(context.Context, string, time.Time) (bool, error) {
	if r.fail {
		return false, errors.New("store down")
	}
	return r.held, nil
}

// TestTheGateTreatsAReadErrorAsHeld: an unreadable lease never opens the gate and restarts the free count.
// Once open, one failed check leaves the gate open and a successful one resets the count; two failed
// checks in a row close it, and so does one held lease.
func TestTheGateTreatsAReadErrorAsHeld(t *testing.T) {
	ctx := context.Background()
	reader := &erroringReader{}
	var blocked, yielded []string
	gate := newTestGate(t, reader, &fakeClock{t: time.Unix(1000, 0)}, []string{"a"}, time.Hour, func(b []string) { blocked = b }, func(h []string) { yielded = h })
	open := func() {
		t.Helper()
		reader.fail, reader.held = false, false
		gate.check(ctx)
		gate.check(ctx)
		if !gate.IsOpen() {
			t.Fatal("two free checks did not open the gate")
		}
	}
	gate.check(ctx)
	reader.fail = true
	gate.check(ctx)
	if gate.IsOpen() || !slices.Equal(blocked, []string{"a"}) {
		t.Fatalf("open=%v blocked=%v after a free check and a read error", gate.IsOpen(), blocked)
	}
	reader.fail = false
	gate.check(ctx)
	if gate.IsOpen() {
		t.Fatal("a read error did not restart the free count")
	}
	gate.check(ctx)
	if !gate.IsOpen() {
		t.Fatal("two free checks did not open the gate")
	}
	reader.fail = true
	gate.check(ctx)
	reader.fail = false
	gate.check(ctx)
	reader.fail = true
	gate.check(ctx)
	if !gate.IsOpen() {
		t.Fatal("failed checks that were not consecutive closed the gate")
	}
	gate.check(ctx)
	if gate.IsOpen() || !slices.Equal(yielded, []string{"a"}) {
		t.Fatalf("open=%v yielded=%v after two failed checks in a row", gate.IsOpen(), yielded)
	}
	open()
	reader.held = true
	gate.check(ctx)
	if gate.IsOpen() {
		t.Fatal("a held lease left the gate open")
	}
}

// TestTheGateNeedsTwoFreeChecksAfterAYield: a gate that just closed does not reopen on the first free
// check, or the takeover gap would reopen it after every yield.
func TestTheGateNeedsTwoFreeChecksAfterAYield(t *testing.T) {
	ctx := context.Background()
	reader := &erroringReader{}
	gate := newTestGate(t, reader, &fakeClock{t: time.Unix(1000, 0)}, []string{"a"}, time.Hour, nopReport, nopReport)
	gate.check(ctx)
	gate.check(ctx)
	reader.held = true
	gate.check(ctx)
	reader.held = false
	gate.check(ctx)
	if gate.IsOpen() {
		t.Fatal("the gate reopened on the first free check after a yield")
	}
	gate.check(ctx)
	if !gate.IsOpen() {
		t.Fatal("two free checks after a yield did not open the gate")
	}
}

type blockingReader struct{ block atomic.Bool }

func (r *blockingReader) LeaseHeld(ctx context.Context, _ string, _ time.Time) (bool, error) {
	if r.block.Load() {
		<-ctx.Done()
		return false, ctx.Err()
	}
	return false, nil
}

// TestAHungLeaseReadClosesTheGate: each read is bounded by the interval, so a store that stops answering
// closes an open gate after two checks instead of freezing it open.
func TestAHungLeaseReadClosesTheGate(t *testing.T) {
	reader := &blockingReader{}
	gate := newTestGate(t, reader, realTime{}, []string{"a"}, 10*time.Millisecond, nopReport, nopReport)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go gate.Run(ctx)
	waitFor(t, "the gate to open", gate.IsOpen)
	reader.block.Store(true)
	waitFor(t, "the gate to close", func() bool { return !gate.IsOpen() })
}

// TestHoldBoundsTheStopOfYieldedWork: work that ignores its cancellation after a yield reaches the stuck
// handler once the stop bound passes, and its context carries ErrGateClosed as the cause.
func TestHoldBoundsTheStopOfYieldedWork(t *testing.T) {
	ctx := context.Background()
	reader := &erroringReader{}
	gate := newTestGate(t, reader, &fakeClock{t: time.Unix(1000, 0)}, []string{"a"}, time.Hour, nopReport, nopReport)
	if err := gate.SetStopBound(0, func() {}); err == nil {
		t.Fatal("a zero stop bound was accepted")
	}
	if err := gate.SetStopBound(time.Second, nil); err == nil {
		t.Fatal("a stop bound without a stuck handler was accepted")
	}
	var stuck atomic.Int32
	if err := gate.SetStopBound(30*time.Millisecond, func() { stuck.Add(1) }); err != nil {
		t.Fatal(err)
	}
	release := make(chan struct{})
	var cause atomic.Value
	held := make(chan struct{})
	started := make(chan struct{})
	go func() {
		defer close(held)
		gate.Hold(ctx, func(runCtx context.Context) {
			close(started)
			<-runCtx.Done()
			cause.Store(context.Cause(runCtx))
			<-release
		})
	}()
	gate.check(ctx)
	gate.check(ctx)
	<-started
	reader.held = true
	gate.check(ctx)
	waitFor(t, "the stuck handler", func() bool { return stuck.Load() == 1 })
	select {
	case <-held:
	case <-time.After(5 * time.Second):
		t.Fatal("Hold did not return after the stuck handler")
	}
	if got, _ := cause.Load().(error); !errors.Is(got, ErrGateClosed) {
		t.Fatalf("cause = %v, want ErrGateClosed", got)
	}
	close(release)
}

// TestASecondRunReturnsAtOnce: one gate has one checker, so its counts are never shared between two.
func TestASecondRunReturnsAtOnce(t *testing.T) {
	gate := newTestGate(t, &mapReader{held: map[string]bool{}}, realTime{}, []string{"a"}, time.Millisecond, nopReport, nopReport)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go gate.Run(ctx)
	waitFor(t, "the gate to open", gate.IsOpen)
	done := make(chan struct{})
	go func() {
		gate.Run(ctx)
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("a second Run kept running")
	}
}

// TestTheGateWaitsForEveryResource: one held lease of several keeps the gate shut, and Run, with its own
// sleep, opens it once all are free and reports the held ones on the way.
func TestTheGateWaitsForEveryResource(t *testing.T) {
	reader := &mapReader{held: map[string]bool{"old-a": true, "old-b": true}}
	var reports atomic.Int32
	gate := newTestGate(t, reader, realTime{}, []string{"old-a", "old-b"}, 2*time.Millisecond, func([]string) { reports.Add(1) }, nopReport)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ran := make(chan struct{})
	go gate.Run(ctx)
	go gate.Hold(ctx, func(context.Context) { close(ran) })
	waitFor(t, "a report", func() bool { return reports.Load() > 0 })
	reader.mu.Lock()
	reader.held["old-a"] = false
	reader.mu.Unlock()
	select {
	case <-ran:
		t.Fatal("ran while old-b was still held")
	case <-time.After(20 * time.Millisecond):
	}
	reader.mu.Lock()
	reader.held["old-b"] = false
	reader.mu.Unlock()
	select {
	case <-ran:
	case <-time.After(5 * time.Second):
		t.Fatal("never ran after every lease ended")
	}
}

// TestHoldEndsWithItsContextOrItsWork: a run that returns on its own while the gate is open ends Hold;
// Run shuts the gate when its context ends, which cancels the held work; and a Hold whose context ended
// first never runs.
func TestHoldEndsWithItsContextOrItsWork(t *testing.T) {
	gate := newTestGate(t, &mapReader{held: map[string]bool{}}, realTime{}, []string{"a"}, time.Millisecond, nopReport, nopReport)
	runCtx, stopRun := context.WithCancel(context.Background())
	defer stopRun()
	go gate.Run(runCtx)
	var calls atomic.Int32
	gate.Hold(withTestTimeout(t, 5*time.Second), func(context.Context) { calls.Add(1) })
	if calls.Load() != 1 {
		t.Fatalf("a run that returned on its own ran %d times", calls.Load())
	}
	cancelled := make(chan struct{})
	started := make(chan struct{})
	go gate.Hold(withTestTimeout(t, 5*time.Second), func(ctx context.Context) {
		close(started)
		<-ctx.Done()
		close(cancelled)
	})
	<-started
	stopRun()
	select {
	case <-cancelled:
	case <-time.After(5 * time.Second):
		t.Fatal("ending Run did not cancel the held work")
	}
	waitFor(t, "the gate to shut", func() bool { return !gate.IsOpen() })
	done, cancel := context.WithCancel(context.Background())
	cancel()
	gate.Hold(done, func(context.Context) { t.Error("a cancelled Hold ran") })
}

func withTestTimeout(t *testing.T, d time.Duration) context.Context {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), d)
	t.Cleanup(cancel)
	return ctx
}

func TestNewLeaseGateValidation(t *testing.T) {
	reader, clock := &mapReader{}, realTime{}
	cases := []struct {
		name      string
		reader    ports.LeaderLeaseReader
		clock     ports.Clock
		resources []string
		interval  time.Duration
		waiting   func([]string)
		yielded   func([]string)
		wantError bool
	}{
		{name: "valid", reader: reader, clock: clock, resources: []string{"a"}, interval: time.Second, waiting: nopReport, yielded: nopReport},
		{name: "no reader", clock: clock, resources: []string{"a"}, interval: time.Second, waiting: nopReport, yielded: nopReport, wantError: true},
		{name: "no clock", reader: reader, resources: []string{"a"}, interval: time.Second, waiting: nopReport, yielded: nopReport, wantError: true},
		{name: "no resource", reader: reader, clock: clock, interval: time.Second, waiting: nopReport, yielded: nopReport, wantError: true},
		{name: "no interval", reader: reader, clock: clock, resources: []string{"a"}, waiting: nopReport, yielded: nopReport, wantError: true},
		{name: "no waiting report", reader: reader, clock: clock, resources: []string{"a"}, interval: time.Second, yielded: nopReport, wantError: true},
		{name: "no yield report", reader: reader, clock: clock, resources: []string{"a"}, interval: time.Second, waiting: nopReport, wantError: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := NewLeaseGate(tc.reader, tc.clock, tc.resources, tc.interval, tc.waiting, tc.yielded); (err != nil) != tc.wantError {
				t.Fatalf("err = %v, want error %v", err, tc.wantError)
			}
		})
	}
}
