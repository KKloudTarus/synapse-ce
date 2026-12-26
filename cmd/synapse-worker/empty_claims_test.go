package main

import (
	"bytes"
	"context"
	"log/slog"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/platform/config"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/worker"
)

type claimCountingQueue struct {
	ports.JobQueue
	claims atomic.Int64
}

func (q *claimCountingQueue) Claim(context.Context, time.Duration, ...string) (*ports.QueuedJob, error) {
	q.claims.Add(1)
	return nil, nil
}

// TestWorkerWithNoClaimableKindsClaimsNothing: an empty claim filter means "any kind" in the
// durable and memory queues, so a worker whose runner-limited kinds were all withheld must not
// enter a claim loop at all.
func TestWorkerWithNoClaimableKindsClaimsNothing(t *testing.T) {
	parent, signal := context.WithCancel(context.Background())
	defer signal()
	stop := newTestStop(parent, 5*time.Second)
	q := &claimCountingQueue{}
	var logs bytes.Buffer
	log := slog.New(slog.NewTextHandler(&logs, nil))
	done := make(chan struct{})
	go func() {
		runWorkerRuntime(stop, config.Config{WorkerProfile: config.WorkerProfileExecution, WorkerConcurrency: 1}, q, map[string]worker.Handler{}, nil, false, nil, nil, nil, nil, time.Second, workerTelemetry{}, log)
		close(done)
	}()
	time.Sleep(100 * time.Millisecond)
	signal()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("runWorkerRuntime did not stop after the stop context ended")
	}
	if got := q.claims.Load(); got != 0 {
		t.Fatalf("Claim calls = %d, want 0 when the worker has no claimable kinds", got)
	}
	if !strings.Contains(logs.String(), "claiming nothing") {
		t.Fatalf("worker log %q does not say it is claiming nothing", logs.String())
	}
}
