package memory

import (
	"context"
	"fmt"
	"sync"

	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

// TenantTransactionRunner provides an in-memory implementation of ports.TenantTransactionRunner.
type TenantTransactionRunner struct{}

// All runners may share repositories in the same process. Serialize their
// transactions together so one runner cannot roll back another runner's commit.
// The memory adapter is a development/test fallback, not a throughput backend.
var memoryTenantTransactions sync.Mutex

// memoryCommitPublication makes one commit's publish callbacks a single step for readers outside
// any transaction. The commit loop holds it exclusively while it publishes into every store, and
// those readers hold it shared, so they see each store either before or after the whole commit,
// never between two callbacks. Take it before a store mutex, never while holding one.
var memoryCommitPublication sync.RWMutex

type tenantTransactionKey struct{}

type tenantTransaction struct {
	tenantID shared.ID
	// parent is the enclosing transaction of an independent one. Like a separate Postgres
	// connection, the independent transaction does not see the parent's uncommitted writes.
	parent *tenantTransaction
	// Stores register hooks concurrently. The caller joins their work before executing callbacks.
	mu          sync.Mutex
	rollbacks   []func()
	checkpoints map[any]bool
	afterCommit []func()
}

// NewTenantTransactionRunner constructs an in-memory TenantTransactionRunner.
func NewTenantTransactionRunner() *TenantTransactionRunner {
	return &TenantTransactionRunner{}
}

var _ ports.TenantTransactionRunner = (*TenantTransactionRunner)(nil)

// Run runs the given function within a simulated thread-safe tenant context.
func (r *TenantTransactionRunner) Run(ctx context.Context, tenantID shared.ID, fn func(context.Context) error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if tenantID.IsZero() || fn == nil {
		return fmt.Errorf("%w: tenant transaction identity is required", shared.ErrValidation)
	}
	if transaction, ok := ctx.Value(tenantTransactionKey{}).(*tenantTransaction); ok {
		if transaction.tenantID != tenantID {
			return fmt.Errorf("%w: nested tenant transaction mismatch", shared.ErrValidation)
		}
		return fn(ctx)
	}
	memoryTenantTransactions.Lock()
	defer memoryTenantTransactions.Unlock()
	return runMemoryTenantTransaction(ctx, tenantID, nil, fn)
}

func runMemoryTenantTransaction(ctx context.Context, tenantID shared.ID, parent *tenantTransaction, fn func(context.Context) error) error {
	transaction := &tenantTransaction{tenantID: tenantID, parent: parent, checkpoints: make(map[any]bool)}
	txCtx := shared.WithTenant(context.WithValue(ctx, tenantTransactionKey{}, transaction), tenantID)
	committed := false
	defer func() {
		if !committed {
			for index := len(transaction.rollbacks) - 1; index >= 0; index-- {
				transaction.rollbacks[index]()
			}
		}
	}()
	if err := fn(txCtx); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	committed = true
	memoryCommitPublication.Lock()
	defer memoryCommitPublication.Unlock()
	for _, publish := range transaction.afterCommit {
		publish()
	}
	return nil
}

// readCommitted holds the publication boundary for a reader outside any transaction and returns
// its release. A reader inside a transaction needs no boundary: transactions run one at a time, so
// no other commit publishes while it reads.
func readCommitted(transaction *tenantTransaction) func() {
	if transaction != nil {
		return func() {}
	}
	memoryCommitPublication.RLock()
	return memoryCommitPublication.RUnlock
}

var _ ports.IndependentTenantTransactionRunner = (*TenantTransactionRunner)(nil)

// RunIndependent uses the existing process lock when the caller already owns it.
// Its append-only alert writes have their own compensation list. Business row
// checkpoints in the outer transaction must not include those independent rows.
func (r *TenantTransactionRunner) RunIndependent(ctx context.Context, tenant shared.ID, fn func(context.Context) error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if tenant.IsZero() || fn == nil {
		return fmt.Errorf("%w: tenant transaction identity is required", shared.ErrValidation)
	}
	if current, ok := shared.TenantFrom(ctx); ok && current != tenant {
		return fmt.Errorf("%w: independent tenant transaction mismatch", shared.ErrValidation)
	}
	if outer, ok := ctx.Value(tenantTransactionKey{}).(*tenantTransaction); ok {
		if outer.tenantID != tenant {
			return fmt.Errorf("%w: independent tenant transaction mismatch", shared.ErrValidation)
		}
		return runMemoryTenantTransaction(context.WithValue(ctx, tenantTransactionKey{}, nil), tenant, outer, fn)
	}
	return r.Run(ctx, tenant, fn)
}

// currentTenantTransaction returns the in-memory transaction bound to ctx, or nil outside one.
func currentTenantTransaction(ctx context.Context) *tenantTransaction {
	transaction, _ := ctx.Value(tenantTransactionKey{}).(*tenantTransaction)
	return transaction
}

// scopedTenantTransaction rejects a context rebound to a different tenant inside a transaction.
func scopedTenantTransaction(ctx context.Context) (*tenantTransaction, error) {
	transaction := currentTenantTransaction(ctx)
	if transaction != nil {
		if id, ok := shared.TenantFrom(ctx); !ok || id != transaction.tenantID {
			return nil, fmt.Errorf("%w: transaction tenant mismatch", shared.ErrValidation)
		}
	}
	return transaction, nil
}

// encloses reports whether t is an ancestor of other: other is an independent transaction
// started, directly or through further independent transactions, inside t.
func (t *tenantTransaction) encloses(other *tenantTransaction) bool {
	if t == nil || other == nil {
		return false
	}
	for current := other.parent; current != nil; current = current.parent {
		if current == t {
			return true
		}
	}
	return false
}

// registerTenantCommit defers publishing process-local work until the enclosing
// transaction (including its audit) succeeds. Failed transactions publish nothing.
func registerTenantCommit(ctx context.Context, publish func()) bool {
	transaction, ok := ctx.Value(tenantTransactionKey{}).(*tenantTransaction)
	if !ok {
		return false
	}
	transaction.mu.Lock()
	defer transaction.mu.Unlock()
	transaction.afterCommit = append(transaction.afterCommit, publish)
	return true
}

// registerTenantCheckpoint captures each repository once per transaction. This
// avoids quadratic copying when a snapshot appends thousands of observations.
// Callers hold their repository mutex while capturing and lock it on rollback.
func registerTenantCheckpoint(ctx context.Context, repository any, capture func(shared.ID) func()) {
	transaction, ok := ctx.Value(tenantTransactionKey{}).(*tenantTransaction)
	if !ok {
		return
	}
	transaction.mu.Lock()
	if transaction.checkpoints[repository] {
		transaction.mu.Unlock()
		return
	}
	transaction.checkpoints[repository] = true
	transaction.mu.Unlock()
	// Capture may itself register commit hooks.
	registerTenantRollback(ctx, capture(transaction.tenantID))
}

func cloneMapValues[K comparable, V any](source map[K]V, clone func(V) V) map[K]V {
	result := make(map[K]V, len(source))
	for key, value := range source {
		result[key] = clone(value)
	}
	return result
}

// captureTenantEntries is for copy-on-write records; it restores only the
// transaction tenant, preserving unrelated tenants' concurrent writes.
func captureTenantEntries[K comparable, V any](entries map[K]V, belongs func(K, V) bool) func() {
	previous := make(map[K]V)
	for key, value := range entries {
		if belongs(key, value) {
			previous[key] = value
		}
	}
	return func() {
		for key, value := range entries {
			if belongs(key, value) {
				delete(entries, key)
			}
		}
		for key, value := range previous {
			entries[key] = value
		}
	}
}

// registerTenantRollback adds a repository-local compensation to the current
// in-memory transaction. Repositories call it while holding their own mutex and
// restore the captured state only after the mutation has returned and unlocked.
func registerTenantRollback(ctx context.Context, rollback func()) bool {
	transaction, ok := ctx.Value(tenantTransactionKey{}).(*tenantTransaction)
	if !ok || rollback == nil {
		return false
	}
	transaction.mu.Lock()
	defer transaction.mu.Unlock()
	transaction.rollbacks = append(transaction.rollbacks, rollback)
	return true
}
