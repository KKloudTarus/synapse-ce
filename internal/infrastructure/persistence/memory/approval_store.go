package memory

import (
	"context"
	"fmt"
	"slices"
	"sort"
	"sync"

	"github.com/KKloudTarus/synapse-ce/internal/domain/agent"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

// ApprovalStore is the in-memory ports.ApprovalStore (dev/tests). Decide is
// idempotent: the first terminal decision wins; a second returns ErrConflict (so a
// double-click / race cannot re-open an admitted action).
//
// A write inside an in-memory tenant transaction stays uncommitted until it commits. Like a
// Postgres row, the uncommitted record is visible only to that transaction. Readers outside it see
// the committed record, and a writer from outside waits for the transaction to finish before it
// changes the same record. A rollback drops the uncommitted record without touching a decision
// another transaction committed. Readers outside any transaction read inside the commit publication
// boundary, so they never see an approval published without the evidence committed with it.
type ApprovalStore struct {
	mu        sync.Mutex
	released  *sync.Cond // signalled on mu when uncommitted records commit or roll back
	actions   map[shared.ID]agent.ProposedAction
	decisions map[shared.ID]agent.ApprovalDecision
	// tenants records the tenant an action was enqueued under, so EngagementsWithPending can
	// hand the sweeper the same tenant-bound scopes the Postgres twin does.
	tenants map[shared.ID]shared.ID
	// pending holds uncommitted records by action id, each owned by one transaction.
	pending map[shared.ID]*pendingApproval
}

// approvalRecord is one action with its decision and owning tenant.
type approvalRecord struct {
	action      agent.ProposedAction
	decision    agent.ApprovalDecision
	tenant      shared.ID
	tenantKnown bool
}

// pendingApproval is a record written by a transaction that has not committed yet.
type pendingApproval struct {
	owner  *tenantTransaction
	record approvalRecord
}

// NewApprovalStore returns an empty in-memory approval store.
func NewApprovalStore() *ApprovalStore {
	s := &ApprovalStore{
		actions:   map[shared.ID]agent.ProposedAction{},
		decisions: map[shared.ID]agent.ApprovalDecision{},
		tenants:   map[shared.ID]shared.ID{},
		pending:   map[shared.ID]*pendingApproval{},
	}
	s.released = sync.NewCond(&s.mu)
	return s
}

var _ ports.ApprovalStore = (*ApprovalStore)(nil)

func cloneProposedAction(a agent.ProposedAction) agent.ProposedAction {
	a.Argv = slices.Clone(a.Argv)
	a.EgressPreview = slices.Clone(a.EgressPreview)
	return a
}

func (s *ApprovalStore) Enqueue(ctx context.Context, a agent.ProposedAction) error {
	transaction, err := scopedTenantTransaction(ctx)
	if err != nil {
		return err
	}
	stop := context.AfterFunc(ctx, s.wake)
	defer stop()
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.awaitRecord(ctx, transaction, a.ID); err != nil {
		return err
	}
	if current, exists := s.visible(transaction, a.ID); exists {
		if tenantID, scoped := shared.TenantFrom(ctx); scoped && current.tenant != tenantID {
			return fmt.Errorf("approval %s: %w", a.ID, shared.ErrNotFound)
		}
		return nil // already enqueued under this tenant (idempotent resume)
	}
	tenantID, scoped := shared.TenantFrom(ctx)
	s.put(ctx, transaction, a.ID, approvalRecord{
		action:      cloneProposedAction(a),
		decision:    agent.ApprovalDecision{ActionID: a.ID, State: agent.ApprovalPending},
		tenant:      tenantID,
		tenantKnown: scoped,
	})
	return nil
}

func (s *ApprovalStore) Pending(ctx context.Context, engagementID shared.ID) ([]agent.ProposedAction, error) {
	transaction, err := scopedTenantTransaction(ctx)
	if err != nil {
		return nil, fmt.Errorf("approval engagement %s: %w", engagementID, shared.ErrNotFound)
	}
	defer readCommitted(transaction)()
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []agent.ProposedAction
	tenantID, scoped := shared.TenantFrom(ctx)
	for _, id := range s.visibleIDs(transaction) {
		record, _ := s.visible(transaction, id)
		if (!scoped || record.tenant == tenantID) && record.action.EngagementID == engagementID && record.decision.State == agent.ApprovalPending {
			out = append(out, cloneProposedAction(record.action))
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ProposedAt.Before(out[j].ProposedAt) })
	return out, nil
}

func (s *ApprovalStore) EngagementsWithPending(ctx context.Context) ([]ports.ApprovalSweepScope, error) {
	transaction := currentTenantTransaction(ctx)
	defer readCommitted(transaction)()
	s.mu.Lock()
	defer s.mu.Unlock()
	seen := map[ports.ApprovalSweepScope]bool{}
	var out []ports.ApprovalSweepScope
	for _, id := range s.visibleIDs(transaction) {
		record, _ := s.visible(transaction, id)
		if record.decision.State != agent.ApprovalPending {
			continue
		}
		scope := ports.ApprovalSweepScope{TenantID: record.tenant, EngagementID: record.action.EngagementID}
		if seen[scope] {
			continue
		}
		seen[scope] = true
		out = append(out, scope)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].TenantID != out[j].TenantID {
			return out[i].TenantID < out[j].TenantID
		}
		return out[i].EngagementID < out[j].EngagementID
	})
	return out, nil
}

func (s *ApprovalStore) Get(ctx context.Context, actionID shared.ID) (agent.ProposedAction, agent.ApprovalDecision, error) {
	transaction, err := scopedTenantTransaction(ctx)
	if err != nil {
		return agent.ProposedAction{}, agent.ApprovalDecision{}, fmt.Errorf("approval %s: %w", actionID, shared.ErrNotFound)
	}
	defer readCommitted(transaction)()
	s.mu.Lock()
	defer s.mu.Unlock()
	record, ok := s.visible(transaction, actionID)
	if tenantID, scoped := shared.TenantFrom(ctx); scoped && (!ok || record.tenant != tenantID) {
		ok = false
	}
	if !ok {
		return agent.ProposedAction{}, agent.ApprovalDecision{}, fmt.Errorf("approval %s: %w", actionID, shared.ErrNotFound)
	}
	return cloneProposedAction(record.action), record.decision, nil
}

func (s *ApprovalStore) Decide(ctx context.Context, d agent.ApprovalDecision) error {
	transaction, err := scopedTenantTransaction(ctx)
	if err != nil {
		return err
	}
	stop := context.AfterFunc(ctx, s.wake)
	defer stop()
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.awaitRecord(ctx, transaction, d.ActionID); err != nil {
		return err
	}
	record, ok := s.visible(transaction, d.ActionID)
	if tenantID, scoped := shared.TenantFrom(ctx); scoped && (!ok || record.tenant != tenantID) {
		ok = false
	}
	if !ok {
		return fmt.Errorf("approval %s: %w", d.ActionID, shared.ErrNotFound)
	}
	if record.decision.State != agent.ApprovalPending {
		return fmt.Errorf("approval %s already decided (%s): %w", d.ActionID, record.decision.State, shared.ErrConflict)
	}
	record.decision = d
	s.put(ctx, transaction, d.ActionID, record)
	return nil
}

func (s *ApprovalStore) Consume(ctx context.Context, actionID shared.ID) error {
	transaction, err := scopedTenantTransaction(ctx)
	if err != nil {
		return err
	}
	stop := context.AfterFunc(ctx, s.wake)
	defer stop()
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.awaitRecord(ctx, transaction, actionID); err != nil {
		return err
	}
	record, ok := s.visible(transaction, actionID)
	if tenantID, scoped := shared.TenantFrom(ctx); scoped && (!ok || record.tenant != tenantID) {
		ok = false
	}
	if !ok {
		return fmt.Errorf("approval %s: %w", actionID, shared.ErrNotFound)
	}
	if record.decision.State != agent.ApprovalApproved {
		return fmt.Errorf("approval %s cannot be consumed from state %s: %w", actionID, record.decision.State, shared.ErrConflict)
	}
	record.decision.State = agent.ApprovalConsumed
	s.put(ctx, transaction, actionID, record)
	return nil
}

// wake lets waiting writers re-check their context after it is cancelled.
func (s *ApprovalStore) wake() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.released.Broadcast()
}

// awaitRecord waits until no other transaction holds an uncommitted write on id, as a Postgres
// writer waits on a row lock. A transaction nested inside the holder cannot wait for it without
// deadlocking, so it gets a conflict instead, as the evidence store does. A cancelled context stops
// the wait. The context is checked before every attempt, so a caller cancelled before the call or
// while it waited writes nothing, in or outside a transaction. Callers hold s.mu.
func (s *ApprovalStore) awaitRecord(ctx context.Context, transaction *tenantTransaction, id shared.ID) error {
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		entry := s.pending[id]
		if entry == nil || entry.owner == transaction {
			return nil
		}
		if entry.owner.encloses(transaction) {
			return fmt.Errorf("approval %s has an uncommitted change in an enclosing transaction: %w", id, shared.ErrConflict)
		}
		s.released.Wait()
	}
}

// committed returns the committed record. Callers hold s.mu.
func (s *ApprovalStore) committed(id shared.ID) (approvalRecord, bool) {
	action, ok := s.actions[id]
	if !ok {
		return approvalRecord{}, false
	}
	tenant, known := s.tenants[id]
	return approvalRecord{action: action, decision: s.decisions[id], tenant: tenant, tenantKnown: known}, true
}

// visible returns the record as transaction sees it: its own uncommitted write, otherwise the
// committed record. Callers hold s.mu.
func (s *ApprovalStore) visible(transaction *tenantTransaction, id shared.ID) (approvalRecord, bool) {
	if entry := s.pending[id]; entry != nil && transaction != nil && entry.owner == transaction {
		return entry.record, true
	}
	return s.committed(id)
}

// visibleIDs lists the committed ids plus the ids transaction created and has not committed.
// Callers hold s.mu.
func (s *ApprovalStore) visibleIDs(transaction *tenantTransaction) []shared.ID {
	ids := make([]shared.ID, 0, len(s.actions))
	for id := range s.actions {
		ids = append(ids, id)
	}
	if transaction == nil {
		return ids
	}
	for id, entry := range s.pending {
		if _, committed := s.actions[id]; !committed && entry.owner == transaction {
			ids = append(ids, id)
		}
	}
	return ids
}

// put writes one record. Outside a transaction it commits at once. Inside one it stays private to
// the transaction until commit, and a rollback drops it. Callers hold s.mu and have waited for
// other writers with awaitRecord.
func (s *ApprovalStore) put(ctx context.Context, transaction *tenantTransaction, id shared.ID, record approvalRecord) {
	if transaction == nil {
		s.publish(id, record)
		return
	}
	s.track(ctx, transaction)
	s.pending[id] = &pendingApproval{owner: transaction, record: record}
}

// publish stores a committed record. Callers hold s.mu.
func (s *ApprovalStore) publish(id shared.ID, record approvalRecord) {
	s.actions[id] = record.action
	s.decisions[id] = record.decision
	if record.tenantKnown {
		s.tenants[id] = record.tenant
	} else {
		delete(s.tenants, id)
	}
}

// approvalTransactionHooks keys the store's commit and rollback hooks, so a transaction registers
// them once however many records it writes.
type approvalTransactionHooks struct {
	store *ApprovalStore
}

// track registers, once per transaction, the hooks that publish its records on commit and drop
// them on rollback.
func (s *ApprovalStore) track(ctx context.Context, transaction *tenantTransaction) {
	registerTenantCheckpoint(ctx, approvalTransactionHooks{store: s}, func(shared.ID) func() {
		registerTenantCommit(ctx, func() { s.release(transaction, true) })
		return func() { s.release(transaction, false) }
	})
}

// release ends a transaction's uncommitted records: a commit publishes them and a rollback drops
// them. Either way, writers waiting on those records wake.
func (s *ApprovalStore) release(transaction *tenantTransaction, commit bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for id, entry := range s.pending {
		if entry.owner != transaction {
			continue
		}
		if commit {
			s.publish(id, entry.record)
		}
		delete(s.pending, id)
	}
	s.released.Broadcast()
}
