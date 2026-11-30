package main

import (
	"context"
	"log/slog"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/platform/config"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/leaderuc"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

// ownerGate holds the API's legacy singleton loops and its elector back until no control worker holds the
// control owner's lease (#1559 section 4). A rollback from SYNAPSE_SINGLETON_OWNER=control to legacy then
// cannot run the moved singletons in the API beside a control leader that has not stopped yet, whichever
// of the API and the worker rolls first. The control worker waits for the API's elector the same way in the
// other direction.
type ownerGate struct {
	released <-chan struct{}
}

// newOwnerGate starts the wait under the legacy owner and returns a gate that opens once the control owner's
// lease is free. Under the control owner the API runs none of the gated loops, and without a lease reader no
// control worker can share the store, so the gate is open at once in both cases. A lease read error counts
// as held. The wait logs the held lease once per lease term.
func newOwnerGate(ctx context.Context, cfg config.Config, store ports.LeaderStore, clock ports.Clock, log *slog.Logger) ownerGate {
	released := make(chan struct{})
	reader, ok := store.(ports.LeaderLeaseReader)
	if cfg.SingletonOwner == config.SingletonOwnerControl || !ok {
		close(released)
		return ownerGate{released: released}
	}
	interval := cfg.LeaderTerm
	if interval <= 0 {
		interval = 15 * time.Second
	}
	// topology: exempt=startup wait for the control owner's lease; it gates owners and runs no work itself
	go func() {
		err := leaderuc.WaitLeasesFree(ctx, reader, clock, []string{cfg.ControlOwnerResource()}, interval, func(held []string) {
			log.Warn("waiting for the control singleton owner to stop before starting the API singletons", "held", held)
		})
		if err == nil {
			close(released)
		}
	}()
	return ownerGate{released: released}
}

// wait blocks until the gate opens or ctx ends, and reports whether it opened.
func (g ownerGate) wait(ctx context.Context) bool {
	select {
	case <-g.released:
		return true
	case <-ctx.Done():
		return false
	}
}

// then returns run wrapped so that it starts only after the gate opens, and never if ctx ends first.
func (g ownerGate) then(run func(context.Context)) func(context.Context) {
	return func(ctx context.Context) {
		if g.wait(ctx) {
			run(ctx)
		}
	}
}
