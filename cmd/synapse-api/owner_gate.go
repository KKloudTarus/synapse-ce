package main

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/platform/config"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/leaderuc"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

// ownerGate runs the API's legacy singleton loops and its elector only while no control worker holds the
// control owner's lease (#1559 section 4). A rollback from SYNAPSE_SINGLETON_OWNER=control to legacy then
// cannot run the moved singletons in the API beside a control leader, whichever of the API and the worker
// rolls first, and a control leader that takes the lease later stops them again. The control worker
// watches the API's elector the same way in the other direction.
type ownerGate struct {
	// gate is nil where no control lease applies; the loops then run at once.
	gate *leaderuc.LeaseGate
}

// exitProcess ends the API when a gated loop outlives its stop bound; tests replace it.
var exitProcess = os.Exit

// newOwnerGate starts the lease checks under the legacy owner. The gate opens after two consecutive checks
// one config.OwnerWaitInterval apart find the control owner's lease free, so a check in a control
// standby's takeover gap does not open it, and it closes when a control worker holds the lease again (or
// the lease cannot be read on two checks in a row). A loop cancelled by the gate must return within
// SYNAPSE_LEADER_STOP_BOUND, or the API exits: it may still be running beside the control leader. Under
// the control owner the API runs none of the gated loops, and without a lease reader no control worker can
// share the store, so those cases get no gate. The wait logs the held lease once per check, and each
// yield once.
func newOwnerGate(ctx context.Context, cfg config.Config, store ports.LeaderStore, clock ports.Clock, log *slog.Logger) (ownerGate, error) {
	reader, ok := store.(ports.LeaderLeaseReader)
	if cfg.SingletonOwner == config.SingletonOwnerControl || !ok {
		return ownerGate{}, nil
	}
	gate, err := leaderuc.NewLeaseGate(reader, clock, []string{cfg.ControlOwnerResource()}, cfg.OwnerWaitInterval(), func(held []string) {
		log.Warn("waiting for the control singleton owner to stop before starting the API singletons", "held", held)
	}, func(held []string) {
		log.Error("the control singleton owner took its lease; stopping the API singletons until it stops", "held", held)
	})
	if err != nil {
		return ownerGate{}, fmt.Errorf("api owner gate: %w", err)
	}
	stopBound := cfg.LeaderStopBound
	if stopBound <= 0 {
		stopBound = 5 * time.Second
	}
	if err := gate.SetStopBound(stopBound, func() {
		log.Error("an API singleton loop did not stop after the control owner took its lease; exiting", "bound", stopBound)
		exitProcess(1)
	}); err != nil {
		return ownerGate{}, fmt.Errorf("api owner gate: %w", err)
	}
	// topology: exempt=reads the control owner's lease for the gate; it runs no work itself
	go gate.Run(ctx)
	return ownerGate{gate: gate}, nil
}

// then returns run wrapped so that it runs only while the gate is open: it starts once the gate opens, its
// context is cancelled when the gate closes, and it starts again when the gate reopens. It never starts if
// ctx ends first.
func (g ownerGate) then(run func(context.Context)) func(context.Context) {
	return func(ctx context.Context) {
		if g.gate == nil {
			if ctx.Err() == nil {
				run(ctx)
			}
			return
		}
		g.gate.Hold(ctx, run)
	}
}
