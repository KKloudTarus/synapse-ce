package memory

import (
	"context"
	"fmt"
	"sync"

	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

// The development API appends audit entries to a file. Keep both stores private
// until that final append succeeds, and undo only the entries touched by this step.
type correlationRunner struct {
	state     *CorrelationStateStore
	incidents *IncidentEventStore
}

func NewCorrelationTransactionRunner(state *CorrelationStateStore, incidents *IncidentEventStore) ports.TenantTransactionRunner {
	return &correlationRunner{state: state, incidents: incidents}
}

type correlationStepKey struct{}
type correlationStep struct {
	done chan struct{}
	mu   sync.Mutex
	undo []func()
}

// While the file audit is pending only the current tenant must wait.
type correlationMutex struct {
	sync.Mutex
	pending map[shared.ID]*correlationStep
}

func (m *correlationMutex) lock(ctx context.Context, tenant shared.ID) (*correlationStep, error) {
	caller, _ := ctx.Value(correlationStepKey{}).(*correlationStep)
	for {
		m.Lock()
		step := m.pending[tenant]
		if caller != nil && caller != step {
			m.Unlock()
			return nil, fmt.Errorf("%w: invalid correlation step", shared.ErrValidation)
		}
		if step == caller {
			return step, nil
		}
		m.Unlock()
		// A regular transaction holds the process-wide lock, so it must retry instead of waiting for file I/O.
		if currentTenantTransaction(ctx) != nil {
			return nil, fmt.Errorf("%w: correlation step pending", shared.ErrConflict)
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-step.done:
		}
	}
}

func (r *correlationRunner) Run(ctx context.Context, tenant shared.ID, fn func(context.Context) error) error {
	bound, ok := shared.TenantFrom(ctx)
	if !ok || bound != tenant || tenant.IsZero() || fn == nil || r.state == nil || r.incidents == nil || currentTenantTransaction(ctx) != nil || ctx.Value(correlationStepKey{}) != nil {
		return fmt.Errorf("%w: invalid correlation transaction", shared.ErrValidation)
	}
	step := &correlationStep{done: make(chan struct{})}
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		// Finish any earlier tenant transaction before it can restore an incident checkpoint.
		memoryTenantTransactions.Lock()
		r.state.mu.Lock()
		r.incidents.mu.Lock()
		prev := r.state.mu.pending[tenant]
		if prev == nil {
			prev = r.incidents.mu.pending[tenant]
		}
		if prev == nil {
			for _, m := range []*correlationMutex{&r.state.mu, &r.incidents.mu} {
				if m.pending == nil {
					m.pending = make(map[shared.ID]*correlationStep)
				}
				m.pending[tenant] = step
			}
		}
		r.incidents.mu.Unlock()
		r.state.mu.Unlock()
		memoryTenantTransactions.Unlock()
		if prev == nil {
			break
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-prev.done:
		}
	}
	committed := false
	defer func() {
		r.state.mu.Lock()
		defer r.state.mu.Unlock()
		r.incidents.mu.Lock()
		defer r.incidents.mu.Unlock()
		if !committed {
			for i := len(step.undo) - 1; i >= 0; i-- {
				step.undo[i]()
			}
		}
		delete(r.state.mu.pending, tenant)
		delete(r.incidents.mu.pending, tenant)
		close(step.done)
	}()
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := fn(context.WithValue(ctx, correlationStepKey{}, step)); err != nil {
		return err
	}
	// A successful final audit append cannot be revoked by a later cancellation.
	committed = true
	return nil
}

func rememberCorrelation[K comparable, V any](step *correlationStep, entries map[K]V, key K) {
	if step == nil {
		return
	}
	step.mu.Lock()
	defer step.mu.Unlock()
	before, ok := entries[key]
	step.undo = append(step.undo, func() {
		if ok {
			entries[key] = before
		} else {
			delete(entries, key)
		}
	})
}
