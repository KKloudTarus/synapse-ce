package main

import (
	"context"
	"slices"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/agentstate"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/spool"
)

type workerReceipt struct {
	Engagement shared.ID   `json:"engagement_id"`
	Manifest   string      `json:"manifest_sha256"`
	Confirmed  []shared.ID `json:"confirmed_ids"`
	Pending    []shared.ID `json:"pending_ids"`
	Unresolved []shared.ID `json:"unresolved_ids"`
	Sealed     int         `json:"sealed"`
	Skipped    int         `json:"skipped"`
	Missing    uint64      `json:"missing"`
	Replay     bool        `json:"replay"`
}

func (ack *workerReceipt) check(t *testing.T, eid shared.ID, manifest string, want []shared.ID, replay bool) {
	t.Helper()
	if ack == nil || ack.Engagement != eid || ack.Manifest != manifest || ack.Replay != replay ||
		ack.Missing != 0 || len(ack.Pending) != 0 || len(ack.Unresolved) != 0 || len(ack.Confirmed) != len(want) ||
		ack.Sealed+ack.Skipped != len(want) || (replay && ack.Sealed != 0) || (!replay && ack.Skipped != 0) {
		t.Fatalf("incorrect worker receipt for replay=%v: %+v", replay, ack)
	}
	for _, id := range want {
		if !slices.Contains(ack.Confirmed, id) {
			t.Fatalf("worker receipt omits detection %s", id)
		}
	}
}

func runOrdinaryWorker(t *testing.T, parent context.Context, r *runner, wal *spool.Spool, eid shared.ID, interrupted bool) {
	t.Helper()
	previous := detectionEngagement
	detectionEngagement = eid.String()
	defer func() { detectionEngagement = previous }()
	ctx, cancel := context.WithTimeout(parent, 20*time.Second)
	defer cancel()
	cred, err := r.ensureEnrolled(ctx)
	if err != nil {
		t.Fatal(err)
	}
	done := r.startDetectionDelivery(ctx, wal, cred)
	defer func() {
		cancel()
		<-done
	}()
	// The receiver cancels the first worker after committing.
	if interrupted {
		<-done
		if parent.Err() != context.Canceled {
			t.Fatal("delivery worker stopped before the receiver committed the ordinary batch")
		}
		return
	}
	// On replay, wait for the agent's atomic state update before closing its WAL.
	store := agentstate.NewDetectionStore(r.cfg.stateDir)
	tick := time.NewTicker(10 * time.Millisecond)
	defer tick.Stop()
	for {
		select {
		case <-done:
			t.Fatalf("delivery worker stopped before the expected acknowledgement: %v", ctx.Err())
		case <-tick.C:
			state, ok, err := store.Load()
			if err != nil || !ok {
				t.Fatalf("read worker delivery state: %v", err)
			}
			if state.Pending == nil && state.NextSequence == 2 {
				return
			}
		}
	}
}
