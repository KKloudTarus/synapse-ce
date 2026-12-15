package memory

import (
	"context"
	"fmt"
	"slices"
	"sync"

	"github.com/KKloudTarus/synapse-ce/internal/domain/evidence"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

// EvidenceStore is an in-memory append-only evidence ledger.
//
// Links appended inside an in-memory tenant transaction stay uncommitted until it commits. Like
// Postgres rows, they are invisible to readers outside that transaction, and a writer from outside
// waits for the transaction to finish before it appends to the same engagement. A rollback can
// then remove the uncommitted links without orphaning a link another writer chained onto them.
// Readers outside any transaction read inside the commit publication boundary, so a commit that
// also publishes approvals or jobs appears to them as one step.
type EvidenceStore struct {
	mu          sync.RWMutex
	released    *sync.Cond                        // signalled on s.mu when uncommitted links commit or roll back
	items       map[shared.ID][]evidence.Evidence // by engagement, in append order
	engagements map[shared.ID]shared.ID           // engagement -> tenant; first append establishes ownership
	pending     map[shared.ID]*pendingEvidence    // engagement -> uncommitted tail of its chain
}

// pendingEvidence is the uncommitted tail of one engagement chain. Other writers wait while it
// exists, so the uncommitted links are always the last count items of the chain.
type pendingEvidence struct {
	owner *tenantTransaction
	count int
}

// NewEvidenceStore returns an empty in-memory evidence store.
func NewEvidenceStore() *EvidenceStore {
	s := &EvidenceStore{
		items:       map[shared.ID][]evidence.Evidence{},
		engagements: map[shared.ID]shared.ID{},
		pending:     map[shared.ID]*pendingEvidence{},
	}
	s.released = sync.NewCond(&s.mu)
	return s
}

// sameEvidence compares the complete sealed record, including chain metadata.
var _ ports.EvidenceStore = (*EvidenceStore)(nil)

func (s *EvidenceStore) Append(ctx context.Context, items []evidence.Evidence) error {
	tenantID, scoped := shared.TenantFrom(ctx)
	transaction := currentTenantTransaction(ctx)
	stop := context.AfterFunc(ctx, s.wake)
	defer stop()
	s.mu.Lock()
	defer s.mu.Unlock()
	// Wait until no other transaction holds uncommitted links on these engagements, so this batch
	// never chains onto a link that may still roll back. A cancelled caller stops waiting and
	// publishes nothing, as a cancelled Postgres statement would.
	for {
		blocked, err := s.blockedByPending(transaction, items)
		if err != nil {
			return err
		}
		if !blocked {
			break
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		s.released.Wait()
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	// Validate the whole batch before mutating. Reserved-ID replay is resolved
	// by the evidence service before append; this store preserves legacy ID
	// generator compatibility for ordinary, non-reserved evidence links.
	for i, e := range items {
		if !e.Imported && !e.SealedFindingID.IsZero() {
			return fmt.Errorf("%w: evidence %s carries a sealed finding id but is not imported", shared.ErrValidation, e.ID)
		}
		if owner, exists := s.engagements[e.EngagementID]; exists && scoped && owner != tenantID {
			return fmt.Errorf("evidence engagement %s: %w", e.EngagementID, shared.ErrNotFound)
		}
		for _, existing := range s.items[e.EngagementID] {
			if existing.PreviousHash == e.PreviousHash {
				return fmt.Errorf("evidence chain: parent already linked: %w", shared.ErrConflict)
			}
		}
		for j := 0; j < i; j++ {
			if items[j].EngagementID == e.EngagementID && items[j].PreviousHash == e.PreviousHash {
				return fmt.Errorf("evidence chain: parent already linked within batch: %w", shared.ErrConflict)
			}
		}
	}
	newOwners := map[shared.ID]bool{}
	for _, e := range items {
		s.items[e.EngagementID] = append(s.items[e.EngagementID], e)
		if scoped {
			if _, owned := s.engagements[e.EngagementID]; !owned {
				newOwners[e.EngagementID] = true
			}
			s.engagements[e.EngagementID] = tenantID
		}
	}
	appended := slices.Clone(items)
	if !registerTenantRollback(ctx, func() { s.removeAppended(transaction, appended, newOwners) }) {
		return nil
	}
	for _, e := range items {
		entry := s.pending[e.EngagementID]
		if entry == nil {
			entry = &pendingEvidence{owner: transaction}
			s.pending[e.EngagementID] = entry
		}
		entry.count++
	}
	registerTenantCommit(ctx, func() { s.commitPending(transaction) })
	return nil
}

// wake lets waiting writers re-check their context after it is cancelled.
func (s *EvidenceStore) wake() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.released.Broadcast()
}

// blockedByPending reports whether another transaction holds uncommitted links on an engagement in
// items. A transaction nested inside the holder cannot wait for it without deadlocking, so it gets
// a conflict instead, as an independent Postgres connection would on the unique parent index.
func (s *EvidenceStore) blockedByPending(transaction *tenantTransaction, items []evidence.Evidence) (bool, error) {
	blocked := false
	for _, e := range items {
		entry := s.pending[e.EngagementID]
		if entry == nil || entry.owner == transaction {
			continue
		}
		if entry.owner.encloses(transaction) {
			return false, fmt.Errorf("evidence chain: engagement %s has uncommitted links in an enclosing transaction: %w", e.EngagementID, shared.ErrConflict)
		}
		blocked = true
	}
	return blocked, nil
}

// commitPending publishes the transaction's uncommitted links and wakes waiting writers.
func (s *EvidenceStore) commitPending(transaction *tenantTransaction) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for engagementID, entry := range s.pending {
		if entry.owner == transaction {
			delete(s.pending, engagementID)
		}
	}
	s.released.Broadcast()
}

// visibleChain returns the engagement chain as ctx sees it: uncommitted links are visible only to
// the transaction that appended them. Callers hold s.mu.
func (s *EvidenceStore) visibleChain(ctx context.Context, engagementID shared.ID) []evidence.Evidence {
	chain := s.items[engagementID]
	if entry := s.pending[engagementID]; entry != nil && entry.owner != currentTenantTransaction(ctx) {
		chain = chain[:max(0, len(chain)-entry.count)]
	}
	return chain
}

// removeAppended undoes one Append when its enclosing in-memory tenant transaction rolls back, as
// the Postgres store's transaction would. It removes exactly the records that Append added (matched
// by id and hash) and releases engagement ownership that the Append established once the engagement
// holds no records again. Other writers waited for this transaction, so no surviving link chains
// onto a removed one.
func (s *EvidenceStore) removeAppended(transaction *tenantTransaction, items []evidence.Evidence, newOwners map[shared.ID]bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, e := range items {
		before := len(s.items[e.EngagementID])
		s.items[e.EngagementID] = slices.DeleteFunc(slices.Clone(s.items[e.EngagementID]), func(existing evidence.Evidence) bool {
			return existing.ID == e.ID && existing.Hash == e.Hash
		})
		removed := before - len(s.items[e.EngagementID])
		if entry := s.pending[e.EngagementID]; entry != nil && entry.owner == transaction {
			entry.count -= removed
			if entry.count <= 0 {
				delete(s.pending, e.EngagementID)
			}
		}
	}
	for engagementID := range newOwners {
		if len(s.items[engagementID]) == 0 {
			delete(s.items, engagementID)
			delete(s.engagements, engagementID)
		}
	}
	s.released.Broadcast()
}

func (s *EvidenceStore) ListByEngagement(ctx context.Context, engagementID shared.ID) ([]evidence.Evidence, error) {
	tenantID, scoped := shared.TenantFrom(ctx)
	defer readCommitted(currentTenantTransaction(ctx))()
	s.mu.RLock()
	defer s.mu.RUnlock()
	if owner, exists := s.engagements[engagementID]; exists && scoped && owner != tenantID {
		return nil, fmt.Errorf("evidence engagement %s: %w", engagementID, shared.ErrNotFound)
	}
	src := s.visibleChain(ctx, engagementID)
	out := make([]evidence.Evidence, len(src))
	copy(out, src)
	return out, nil
}

func (s *EvidenceStore) Head(ctx context.Context, engagementID shared.ID) (string, error) {
	tenantID, scoped := shared.TenantFrom(ctx)
	defer readCommitted(currentTenantTransaction(ctx))()
	s.mu.RLock()
	defer s.mu.RUnlock()
	if owner, exists := s.engagements[engagementID]; exists && scoped && owner != tenantID {
		return "", fmt.Errorf("evidence engagement %s: %w", engagementID, shared.ErrNotFound)
	}
	chain := s.visibleChain(ctx, engagementID)
	if len(chain) == 0 {
		return "", nil
	}
	return chain[len(chain)-1].Hash, nil
}

// LookupSealedForFinding returns the most recent sealed evidence link of the
// given kind for the specified finding, or (zero, false, nil) if none exists.
// Used for crash-recoverable evidence reservation in the promotion recorder.
func (s *EvidenceStore) LookupSealedForFinding(ctx context.Context, engagementID, findingID shared.ID, kind string) (evidence.Evidence, bool, error) {
	defer readCommitted(currentTenantTransaction(ctx))()
	s.mu.RLock()
	defer s.mu.RUnlock()
	chain := s.visibleChain(ctx, engagementID)
	// Scan backward to find the most recent matching link.
	for i := len(chain) - 1; i >= 0; i-- {
		e := chain[i]
		if e.FindingID == findingID && e.Kind == kind {
			out := e // defensive copy
			return out, true, nil
		}
	}
	return evidence.Evidence{}, false, nil
}
