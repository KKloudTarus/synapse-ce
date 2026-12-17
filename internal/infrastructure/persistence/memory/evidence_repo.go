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
	engagements map[shared.ID]shared.ID           // engagement -> tenant; first committed scoped append establishes ownership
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

var _ ports.EvidenceStore = (*EvidenceStore)(nil)

func cloneEvidence(e evidence.Evidence) evidence.Evidence {
	e.Content = slices.Clone(e.Content)
	return e
}

func (s *EvidenceStore) Append(ctx context.Context, items []evidence.Evidence) error {
	tenantID, scoped := shared.TenantFrom(ctx)
	transaction, err := scopedTenantTransaction(ctx)
	if err != nil {
		return err
	}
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
	if transaction != nil && len(items) > 0 {
		registerTenantCheckpoint(ctx, s, func(shared.ID) func() {
			registerTenantCommit(ctx, func() { s.release(transaction, true) })
			return func() { s.release(transaction, false) }
		})
	}
	for _, e := range items {
		id := e.EngagementID
		s.items[id] = append(s.items[id], cloneEvidence(e))
		if transaction == nil {
			if scoped {
				s.engagements[id] = tenantID
			}
			continue
		}
		if s.pending[id] == nil {
			s.pending[id] = &pendingEvidence{owner: transaction}
		}
		s.pending[id].count++
	}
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

// release publishes ownership with the links or drops only this transaction's tail.
// Other writers wait for release, so the pending count identifies the exact suffix.
func (s *EvidenceStore) release(transaction *tenantTransaction, commit bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for id, entry := range s.pending {
		if entry.owner != transaction {
			continue
		}
		if commit {
			s.engagements[id] = transaction.tenantID
		} else {
			chain := s.items[id]
			if len(chain) == entry.count {
				delete(s.items, id)
			} else {
				s.items[id] = slices.Delete(chain, len(chain)-entry.count, len(chain))
			}
		}
		delete(s.pending, id)
	}
	s.released.Broadcast()
}

// visibleChain snapshots the immutable prefix before copying content outside the publication lock.
// Rollback clears only its owner's private tail, after that transaction's callers have returned.
func (s *EvidenceStore) visibleChain(ctx context.Context, engagementID shared.ID) ([]evidence.Evidence, error) {
	transaction, err := scopedTenantTransaction(ctx)
	if err != nil {
		return nil, fmt.Errorf("evidence engagement %s: %w", engagementID, shared.ErrNotFound)
	}
	defer readCommitted(transaction)()
	s.mu.RLock()
	defer s.mu.RUnlock()
	tenantID, scoped := shared.TenantFrom(ctx)
	if owner, owned := s.engagements[engagementID]; scoped && owned && owner != tenantID {
		return nil, fmt.Errorf("evidence engagement %s: %w", engagementID, shared.ErrNotFound)
	}
	chain := s.items[engagementID]
	if entry := s.pending[engagementID]; entry != nil && entry.owner != transaction {
		chain = chain[:len(chain)-entry.count]
	}
	return chain[:len(chain):len(chain)], nil
}

func (s *EvidenceStore) ListByEngagement(ctx context.Context, engagementID shared.ID) ([]evidence.Evidence, error) {
	src, err := s.visibleChain(ctx, engagementID)
	if err != nil {
		return nil, err
	}
	out := make([]evidence.Evidence, len(src))
	for i, e := range src {
		out[i] = cloneEvidence(e)
	}
	return out, nil
}

func (s *EvidenceStore) Head(ctx context.Context, engagementID shared.ID) (string, error) {
	chain, err := s.visibleChain(ctx, engagementID)
	if err != nil {
		return "", err
	}
	if len(chain) == 0 {
		return "", nil
	}
	return chain[len(chain)-1].Hash, nil
}

// LookupSealedForFinding returns the most recent sealed evidence link of the
// given kind for the specified finding, or (zero, false, nil) if none exists.
// Used for crash-recoverable evidence reservation in the promotion recorder.
func (s *EvidenceStore) LookupSealedForFinding(ctx context.Context, engagementID, findingID shared.ID, kind string) (evidence.Evidence, bool, error) {
	chain, err := s.visibleChain(ctx, engagementID)
	if err != nil {
		return evidence.Evidence{}, false, err
	}
	// Scan backward to find the most recent matching link.
	for i := len(chain) - 1; i >= 0; i-- {
		e := chain[i]
		if e.FindingID == findingID && e.Kind == kind {
			return cloneEvidence(e), true, nil
		}
	}
	return evidence.Evidence{}, false, nil
}
