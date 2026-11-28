// Package jobcompletion fences a queued handler's writes with the claim it runs under (#1559 section 2).
// A worker whose claim passed to another worker, or whose lease expired, must not finalize, requeue or
// otherwise overwrite the run the new owner is executing; context cancellation alone races a write
// already in flight. Each write runs in one tenant transaction that first checks the claim in the
// database, holding the job's row lock until commit.
package jobcompletion

import (
	"context"
	"errors"
	"fmt"

	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

// ErrUnavailable refuses a claimed write in a process that did not configure fencing.
var ErrUnavailable = errors.New("job completion: the job was claimed but claim fencing is not configured")

// Fence runs claim-fenced writes. A nil *Fence is valid and reports every claimed write unavailable.
type Fence struct {
	tx    ports.TenantTransactionRunner
	queue ports.LeasedJobCompleter
}

// New returns a Fence, or nil when either dependency is missing.
func New(tx ports.TenantTransactionRunner, queue ports.LeasedJobCompleter) *Fence {
	if tx == nil || queue == nil {
		return nil
	}
	return &Fence{tx: tx, queue: queue}
}

// Commit writes a terminal outcome and acknowledges the job in one transaction. claimed is false when
// ctx carries no queue claim, and the caller writes as it did outside a queue. On success the claim is
// marked completed, so the worker does not acknowledge the job again. A lost claim writes nothing and
// returns an error wrapping ports.ErrStaleLease, which the worker treats as abandon.
func (f *Fence) Commit(ctx context.Context, tenantID shared.ID, write func(context.Context) error) (claimed bool, err error) {
	return f.run(ctx, tenantID, true, write)
}

// Guard writes an intermediate state (a run marked running, or requeued for retry) only while the claim
// is current, without acknowledging the job.
func (f *Fence) Guard(ctx context.Context, tenantID shared.ID, write func(context.Context) error) (claimed bool, err error) {
	return f.run(ctx, tenantID, false, write)
}

func (f *Fence) run(ctx context.Context, tenantID shared.ID, complete bool, write func(context.Context) error) (bool, error) {
	claim, ok := ports.QueueClaimFrom(ctx)
	if !ok {
		return false, nil
	}
	if f == nil {
		return true, ErrUnavailable
	}
	if complete {
		claim.MarkCompleting()
	}
	err := f.tx.Run(ctx, tenantID, func(txCtx context.Context) error {
		check := f.queue.VerifyClaim
		if complete {
			check = f.queue.CompleteLeased
		}
		if err := check(txCtx, claim.ID, claim.Fence); err != nil {
			return err
		}
		return write(txCtx)
	})
	if err != nil {
		if errors.Is(err, ports.ErrStaleLease) {
			return true, fmt.Errorf("job %s write refused: %w", claim.ID, err)
		}
		return true, err
	}
	if complete {
		claim.MarkCompleted()
	}
	return true, nil
}
