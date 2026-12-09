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
	if !sleepCtx(ctx, grace) {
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
		if !sleepCtx(ctx, interval) {
			return
		}
	}
}
