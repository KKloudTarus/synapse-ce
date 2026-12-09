package leaderuc

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

// freeChecksToOpen is how many consecutive checks must find every watched lease free before a LeaseGate
// opens. Two consecutive checks are at least one interval apart. A standby leader takes a resigned or
// expired lease on its next renewal: within the tolerated clock skew, one renew interval and two acquire
// calls, each bounded by the renew interval. The owners pass an interval longer than that gap
// (config.OwnerWaitInterval), so a check that lands in a takeover gap is followed by one that sees the
// standby's lease, and the gate stays shut. A standby whose acquire fails, or that holds off after a
// relinquish, can take the lease later than that; the watch after opening covers it.
const freeChecksToOpen = 2

// failedChecksToClose is how many consecutive checks with an unreadable lease close an open gate: a lease
// this process cannot read for a whole interval could have been taken.
const failedChecksToClose = 2

// ErrGateClosed is the cancellation cause of work a LeaseGate stops because the other owner's lease is
// held or unreadable.
var ErrGateClosed = errors.New("another singleton owner holds its lease")

// LeaseGate keeps one singleton owner's work exclusive of another owner's for as long as the work runs,
// not only when it starts (#1559 section 4). Run checks the other owner's leases every interval, one read
// per lease, each bounded by the interval. The gate opens once freeChecksToOpen consecutive checks find
// every lease free. It closes on the first later check that finds one held, or after failedChecksToClose
// consecutive checks that could not read one. Hold runs work only while the gate is open and cancels it
// when the gate closes. One gate serves any number of holders; call Run once per gate.
//
// While the gate is shut a read error counts as held, so a store the gate cannot read never opens it.
type LeaseGate struct {
	reader    ports.LeaderLeaseReader
	clock     ports.Clock
	resources []string
	interval  time.Duration
	waiting   func(blocked []string)
	yielded   func(held []string)
	// stopBound and stuck bound how long Hold waits for cancelled work after the gate closed; see
	// SetStopBound. Set before Run and Hold.
	stopBound time.Duration
	stuck     func()
	// sleep waits between checks; tests replace it to drive the checks on a fake clock.
	sleep func(context.Context, time.Duration) bool

	running atomic.Bool
	mu      sync.Mutex
	// open is the gate's state, and changed is closed and replaced on every change of it. Guarded by mu.
	open    bool
	changed chan struct{}
	// free and failed count consecutive checks that found every lease free while shut, and that could not
	// read a lease while open. Only Run's goroutine touches them.
	free, failed int
}

// NewLeaseGate validates its inputs. waiting is called after each check that keeps a shut gate shut
// because a lease is held or unreadable, so its caller logs once per interval while it waits. yielded is
// called once each time an open gate closes, with the leases it found held or could not read.
func NewLeaseGate(reader ports.LeaderLeaseReader, clock ports.Clock, resources []string, interval time.Duration, waiting, yielded func([]string)) (*LeaseGate, error) {
	if reader == nil || clock == nil || waiting == nil || yielded == nil {
		return nil, fmt.Errorf("%w: lease gate needs a reader, a clock and both reports", shared.ErrValidation)
	}
	if len(resources) == 0 || interval <= 0 {
		return nil, fmt.Errorf("%w: lease gate needs a resource and a positive interval", shared.ErrValidation)
	}
	return &LeaseGate{
		reader: reader, clock: clock, resources: append([]string(nil), resources...), interval: interval,
		waiting: waiting, yielded: yielded, sleep: sleepCtx, changed: make(chan struct{}),
	}, nil
}

// SetStopBound makes Hold wait at most bound for work it cancelled because the gate closed, and call stuck
// if the work is still running then: it may be running beside the other owner, so the composition root
// exits the process there. Without it Hold waits for the work however long it takes, which suits work that
// enforces its own bound, as the singleton supervisor does. Call it before Run and Hold.
func (g *LeaseGate) SetStopBound(bound time.Duration, stuck func()) error {
	if bound <= 0 || stuck == nil {
		return fmt.Errorf("%w: a lease gate stop bound needs a positive bound and a stuck handler", shared.ErrValidation)
	}
	g.stopBound, g.stuck = bound, stuck
	return nil
}

// Run checks the leases every interval until ctx ends, then shuts the gate so no holder keeps running
// unwatched. A second call on the same gate returns at once.
func (g *LeaseGate) Run(ctx context.Context) {
	if !g.running.CompareAndSwap(false, true) {
		return
	}
	defer g.set(false)
	for {
		if !g.check(ctx) || !g.sleep(ctx, g.interval) {
			return
		}
	}
}

// check reads every lease once and moves the gate. It reports false once ctx has ended.
func (g *LeaseGate) check(ctx context.Context) bool {
	var held, unread []string
	for _, resource := range g.resources {
		readCtx, cancel := context.WithTimeout(ctx, g.interval)
		ok, err := g.reader.LeaseHeld(readCtx, resource, g.clock.Now())
		cancel()
		switch {
		case err != nil:
			unread = append(unread, resource)
		case ok:
			held = append(held, resource)
		}
	}
	if ctx.Err() != nil {
		return false
	}
	if g.IsOpen() {
		if len(unread) > 0 {
			g.failed++
		} else {
			g.failed = 0
		}
		if len(held) > 0 || g.failed >= failedChecksToClose {
			g.free, g.failed = 0, 0
			g.set(false)
			g.yielded(append(held, unread...))
		}
		return true
	}
	if blocked := append(held, unread...); len(blocked) > 0 {
		g.free = 0
		g.waiting(blocked)
		return true
	}
	g.free++
	if g.free >= freeChecksToOpen {
		g.failed = 0
		g.set(true)
	}
	return true
}

// IsOpen reports whether the gate is open now.
func (g *LeaseGate) IsOpen() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.open
}

func (g *LeaseGate) set(open bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.open == open {
		return
	}
	g.open = open
	close(g.changed)
	g.changed = make(chan struct{})
}

// awaitOpen blocks until the gate is open and returns a channel that is closed when it next closes, or
// reports false once ctx ends.
func (g *LeaseGate) awaitOpen(ctx context.Context) (<-chan struct{}, bool) {
	for {
		g.mu.Lock()
		open, changed := g.open, g.changed
		g.mu.Unlock()
		if open {
			return changed, true
		}
		select {
		case <-ctx.Done():
			return nil, false
		case <-changed:
		}
	}
}

// Hold runs run each time the gate opens, in a context that is cancelled with ErrGateClosed when the gate
// closes, and waits for it to return (within the stop bound, if one is set) before it waits for the gate
// again. It returns once ctx ends and run has returned, or when run returns on its own while the gate
// stays open.
func (g *LeaseGate) Hold(ctx context.Context, run func(context.Context)) {
	for {
		closed, ok := g.awaitOpen(ctx)
		if !ok {
			return
		}
		runCtx, cancel := context.WithCancelCause(ctx)
		done := make(chan struct{})
		// topology: exempt=runs the held work so Hold can bound its stop; the work carries its own marker
		go func() {
			defer close(done)
			run(runCtx)
		}()
		yielded := false
		select {
		case <-done:
		case <-ctx.Done():
			<-done
		case <-closed:
			yielded = true
			cancel(ErrGateClosed)
			if !g.awaitStopped(done) {
				cancel(nil)
				return
			}
		}
		cancel(nil)
		if ctx.Err() != nil {
			return
		}
		if !yielded {
			// run returned on its own; when the gate closed at the same moment, wait for it to reopen.
			select {
			case <-closed:
			default:
				return
			}
		}
	}
}

// awaitStopped waits for cancelled work to return, within the stop bound when one is set. It calls stuck
// and reports false when the work outlives the bound.
func (g *LeaseGate) awaitStopped(done <-chan struct{}) bool {
	if g.stopBound <= 0 {
		<-done
		return true
	}
	timer := time.NewTimer(g.stopBound)
	defer timer.Stop()
	select {
	case <-done:
		return true
	case <-timer.C:
		g.stuck()
		return false
	}
}
