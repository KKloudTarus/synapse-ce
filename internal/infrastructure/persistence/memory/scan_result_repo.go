package memory

import (
	"bytes"
	"context"
	"fmt"
	"sync"

	"github.com/KKloudTarus/synapse-ce/internal/domain/importedsbom"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

// ScanResultStore is an in-memory cache of the latest scan result per engagement.
type ScanResultStore struct {
	mu      sync.RWMutex
	data    map[shared.ID][]byte
	imports *ImportedSBOMStore
}

// NewScanResultStore returns an empty cache for ordinary results.
func NewScanResultStore() *ScanResultStore { return NewScanResultStoreWithImports(nil) }

// NewScanResultStoreWithImports pairs the cache with the store publishing its active imports.
func NewScanResultStoreWithImports(imports *ImportedSBOMStore) *ScanResultStore {
	return &ScanResultStore{data: map[shared.ID][]byte{}, imports: imports}
}

var _ ports.ConditionalScanResultStore = (*ScanResultStore)(nil)

// Keep the active artifact stable from the identity check through the cache write.
// Only this operation takes both locks, always import first.
func (s *ScanResultStore) SaveResultIfUnchanged(ctx context.Context, admitted importedsbom.Metadata, expected []byte, expectedPresent bool, result []byte) (bool, error) {
	tenantID, ok := shared.TenantFrom(ctx)
	if !ok || tenantID != admitted.TenantID || admitted.EngagementID.IsZero() || admitted.ID.IsZero() || admitted.SHA256 == "" || s.imports == nil {
		return false, fmt.Errorf("%w: active imported result identity is required", shared.ErrValidation)
	}
	engagementID := admitted.EngagementID
	s.imports.mu.RLock()
	defer s.imports.mu.RUnlock()
	active := s.imports.data[activeSBOMKey(tenantID, engagementID)]
	if active.ID != admitted.ID || active.SHA256 != admitted.SHA256 {
		return false, nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return false, err
	}
	current, present := s.data[engagementID]
	if present != expectedPresent || (present && !bytes.Equal(current, expected)) {
		return false, nil
	}
	cp := make([]byte, len(result))
	copy(cp, result)
	s.data[engagementID] = cp
	return true, nil
}

// SaveResult stores a copy of the engagement's latest scan result JSON.
func (s *ScanResultStore) SaveResult(_ context.Context, engagementID shared.ID, result []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	cp := make([]byte, len(result))
	copy(cp, result)
	s.data[engagementID] = cp
	return nil
}

// LatestResult returns the cached scan result, or shared.ErrNotFound.
func (s *ScanResultStore) LatestResult(_ context.Context, engagementID shared.ID) ([]byte, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	d, ok := s.data[engagementID]
	if !ok {
		return nil, fmt.Errorf("scan result for %s: %w", engagementID, shared.ErrNotFound)
	}
	cp := make([]byte, len(d)) // copy-on-read: never hand out the internal slice
	copy(cp, d)
	return cp, nil
}
