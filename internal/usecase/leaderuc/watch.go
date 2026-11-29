package leaderuc

import (
	"context"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

// WatchLease checks, every interval after an initial grace, whether some instance holds resource's lease,
// and calls report with the result when it changes and again every remind while the lease stays
// unheld. A process that handed its singletons to another tier's leader uses it to notice that no such
// leader exists, so the obligations it no longer runs do not stop silently. A read error counts as
// unheld. It returns when ctx ends.
func WatchLease(ctx context.Context, reader ports.LeaderLeaseReader, clock ports.Clock, resource string, grace, interval, remind time.Duration, report func(held bool)) {
	if !sleep(ctx, grace) {
		return
	}
	var lastReport time.Time
	known, last := false, false
	for {
		held, err := reader.LeaseHeld(ctx, resource, clock.Now())
		if err != nil {
			held = false
		}
		now := clock.Now()
		if !known || held != last || (!held && now.Sub(lastReport) >= remind) {
			report(held)
			lastReport = now
		}
		known, last = true, held
		if !sleep(ctx, interval) {
			return
		}
	}
}

func sleep(ctx context.Context, d time.Duration) bool {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}

// WaitLeasesFree blocks until none of resources is held, checking every interval, and calls report with
// the ones still held after each check that finds any. It returns ctx's error if ctx ends first. A new
// owner calls it before it campaigns, so it starts only after every legacy owner of the same work has
// stopped. A read error counts as held.
func WaitLeasesFree(ctx context.Context, reader ports.LeaderLeaseReader, clock ports.Clock, resources []string, interval time.Duration, report func(held []string)) error {
	for {
		var held []string
		for _, resource := range resources {
			ok, err := reader.LeaseHeld(ctx, resource, clock.Now())
			if err != nil || ok {
				held = append(held, resource)
			}
		}
		if len(held) == 0 {
			return nil
		}
		report(held)
		if !sleep(ctx, interval) {
			return ctx.Err()
		}
	}
}
