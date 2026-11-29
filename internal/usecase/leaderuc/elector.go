// Package leaderuc runs leader election over a fenced lease (#406, epic #405) so more than one
// control-plane instance can run while exactly one is the scheduler leader at a time. The Elector
// campaigns and renews on a timer, caches the current leadership view for non-blocking callers,
// and records every leadership transition in the audit log.
package leaderuc

import (
	"context"
	"fmt"
	"sync"
	"sync/atomic"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

// Elector holds leadership of a single resource for one instance.
type Elector struct {
	store      ports.LeaderStore
	audit      ports.AuditLogger
	clock      ports.Clock
	resource   string
	instanceID string
	term       time.Duration
	renew      time.Duration

	leader atomic.Bool
	fence  atomic.Int64
	// mu serializes tick and Relinquish, so a renewal in flight cannot re-acquire, or report as held, a
	// lease that Relinquish has just given up.
	mu sync.Mutex
	// holdOffUntil is the instant before which tick does not campaign, set by Relinquish so another
	// instance takes the lease. Guarded by mu.
	holdOffUntil time.Time
	// acquiredAt is when this instance last took the lease, and relinquishStreak counts relinquishes
	// that came soon after an acquire; each one doubles the next hold-off. Guarded by mu.
	acquiredAt       time.Time
	relinquishStreak int
	// validUntilNano is the Unix nanosecond at which the lease, as last renewed, expires by this
	// instance's clock: the instant read before the renewal plus the term. IsLeader stops reporting
	// leadership margin before it, so a supervisor has stopped its group before the lease can lapse
	// even when a renewal hangs.
	validUntilNano atomic.Int64
	margin         atomic.Int64
}

// maxHoldOffTerms caps the escalating hold-off after repeated relinquishes.
const maxHoldOffTerms = 16

// NewElector validates its inputs. renew must be strictly less than term/2 so a single missed
// renewal cannot cause a spurious handover.
func NewElector(store ports.LeaderStore, audit ports.AuditLogger, clock ports.Clock, resource, instanceID string, term, renew time.Duration) (*Elector, error) {
	if store == nil || audit == nil || clock == nil {
		return nil, fmt.Errorf("%w: elector needs store + audit + clock", shared.ErrValidation)
	}
	if resource == "" || instanceID == "" {
		return nil, fmt.Errorf("%w: elector needs a resource and an instance id", shared.ErrValidation)
	}
	if term <= 0 || renew <= 0 || renew >= term/2 {
		return nil, fmt.Errorf("%w: require 0 < renew < term/2 (term=%s renew=%s)", shared.ErrValidation, term, renew)
	}
	return &Elector{store: store, audit: audit, clock: clock, resource: resource, instanceID: instanceID, term: term, renew: renew}, nil
}

// IsLeader reports the cached leadership view without blocking.
//
// Note: IsLeader and Fence are independent atomics. That is fine for the current callers (gauging
// leadership only). When a downstream first GATES on the pair "am I leader, and with which fence",
// expose a single combined accessor so the two cannot be read torn across a transition.
func (e *Elector) IsLeader() bool {
	if !e.leader.Load() {
		return false
	}
	return e.clock.Now().UnixNano() < e.validUntilNano.Load()-e.margin.Load()
}

// SetSafetyMargin makes IsLeader report false once less than margin remains before the lease, as last
// renewed, expires. A supervisor sets it to its poll interval plus its stop bound.
func (e *Elector) SetSafetyMargin(margin time.Duration) {
	if margin < 0 {
		margin = 0
	}
	e.margin.Store(int64(margin))
}

// Fence returns the last observed fence token. See the note on IsLeader about reading the pair.
func (e *Elector) Fence() int64 { return e.fence.Load() }

// tick performs one acquire/renew and updates the cached view, auditing any transition. It is the
// unit the timer drives and the seam tests call directly with a controlled clock.
func (e *Elector) tick(ctx context.Context) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.clock.Now().Before(e.holdOffUntil) {
		if e.leader.Swap(false) {
			e.record(ctx, "leader.lost", "holding off after relinquish")
		}
		return nil
	}
	// A renewal that cannot finish within one renew interval is treated as a loss: by the time it
	// returns the lease may have expired and been taken.
	acquireCtx, cancel := context.WithTimeout(ctx, e.acquireTimeout())
	defer cancel()
	requested := e.clock.Now()
	held, fence, err := e.store.Acquire(acquireCtx, e.resource, e.instanceID, e.term, requested)
	if err != nil {
		// The lease may or may not have been renewed. With a safety margin set, IsLeader keeps trusting
		// only the last renewal that succeeded and stops at its margin, so a transient error does not
		// stop a supervised group while the lease is still provably held, and a lasting one stops it
		// before the lease can lapse. Without one, leadership drops at once, as callers that read
		// IsLeader on their own expect.
		if e.margin.Load() == 0 || e.clock.Now().UnixNano() >= e.validUntilNano.Load()-e.margin.Load() {
			if e.leader.Swap(false) {
				e.record(ctx, "leader.lost", "acquire error")
			}
		}
		return err
	}
	e.fence.Store(fence)
	if held {
		e.validUntilNano.Store(requested.Add(e.term).UnixNano())
	}
	if was := e.leader.Swap(held); held != was {
		if held {
			e.acquiredAt = e.clock.Now()
			e.record(ctx, "leader.acquired", "")
		} else {
			e.record(ctx, "leader.lost", "lease taken over")
		}
	}
	return nil
}

// Run campaigns immediately, then renews every renew interval until ctx is done, at which point it
// resigns so a follower can take over without waiting for the term to expire.
// A failed renewal is retried after a fifth of the renew interval rather than a whole one, so a single
// transient failure is recovered well inside the lease's safety margin.
func (e *Elector) Run(ctx context.Context) {
	next := e.interval(e.tick(ctx))
	timer := time.NewTimer(next)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			e.resign()
			return
		case <-timer.C:
			timer.Reset(e.interval(e.tick(ctx)))
		}
	}
}

// acquireTimeout bounds one renewal. Without a safety margin it is the renew interval. With one, a
// renewal that hangs must still leave time for its retry before the last renewal's window closes:
// term - margin - renew - retry, never more than renew.
func (e *Elector) acquireTimeout() time.Duration {
	margin := time.Duration(e.margin.Load())
	if margin == 0 {
		return e.renew
	}
	left := e.term - margin - e.renew - e.interval(errRetry)
	return max(min(e.renew, left), 100*time.Millisecond)
}

// errRetry stands for any failed tick when asking interval for the retry delay.
var errRetry = fmt.Errorf("retry")

// interval is the wait before the next tick: the renew interval, or a fifth of it after a failure while
// leading. A follower keeps the renew interval, so a database outage does not see every follower retry
// five times as often.
func (e *Elector) interval(tickErr error) time.Duration {
	if tickErr != nil && (e.leader.Load() || tickErr == errRetry) {
		return max(e.renew/5, 100*time.Millisecond)
	}
	return e.renew
}

// Relinquish gives the lease up and stops campaigning for a while, so another instance takes over. A
// supervisor calls it when the singleton group it ran under this lease failed: the next leader gets a
// fresh group instead of this instance restarting the same failure at once. The hold-off is one term,
// doubled for each relinquish that follows an acquire by less than ten terms (up to 16 terms), so a
// failure that follows the lease around the fleet slows down instead of cycling every few seconds.
func (e *Elector) Relinquish(ctx context.Context, reason string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	now := e.clock.Now()
	if !e.acquiredAt.IsZero() && now.Sub(e.acquiredAt) < 10*e.term {
		e.relinquishStreak++
	} else {
		e.relinquishStreak = 1
	}
	terms := 1 << min(e.relinquishStreak-1, 4)
	if terms > maxHoldOffTerms {
		terms = maxHoldOffTerms
	}
	e.holdOffUntil = now.Add(time.Duration(terms) * e.term)
	rbCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	_ = e.store.Resign(rbCtx, e.resource, e.instanceID, now)
	if e.leader.Swap(false) {
		e.record(rbCtx, "leader.relinquished", fmt.Sprintf("%s; holding off %d term(s)", reason, terms))
	}
}

// resign releases the lease on shutdown with a fresh, bounded context.
func (e *Elector) resign() {
	e.mu.Lock()
	defer e.mu.Unlock()
	rbCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = e.store.Resign(rbCtx, e.resource, e.instanceID, e.clock.Now())
	if e.leader.Swap(false) {
		e.record(rbCtx, "leader.resigned", "shutdown")
	}
}

// record writes a leadership transition to the audit log. It is best-effort: a background daemon
// must not lose (or falsely keep) leadership because the audit write failed, so an error is
// swallowed here rather than propagated.
func (e *Elector) record(ctx context.Context, action, reason string) {
	// Bounded: tick and Relinquish hold mu while they record, and a hung audit write must not hold it.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	_ = e.audit.Record(ctx, ports.AuditEntry{
		Actor:    e.instanceID,
		Action:   action,
		Target:   e.resource,
		Metadata: map[string]string{"reason": reason, "fence": fmt.Sprintf("%d", e.fence.Load())},
		At:       e.clock.Now(),
	})
}
