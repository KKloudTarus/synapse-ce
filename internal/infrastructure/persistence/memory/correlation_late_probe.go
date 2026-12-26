package memory

import (
	"context"
	"fmt"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/correlation"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

type correlationLateProbe struct {
	records *DetectionRecordStore
	state   *CorrelationStateStore
}

var _ ports.CorrelationLateProbe = (*correlationLateProbe)(nil)

func NewCorrelationLateProbe(records *DetectionRecordStore, state *CorrelationStateStore) ports.CorrelationLateProbe {
	return &correlationLateProbe{records: records, state: state}
}

func (p *correlationLateProbe) HasLateCorrelationDetection(ctx context.Context, engagementID shared.ID, position correlation.SourcePosition, asOf time.Time) (bool, error) {
	tenant, err := requireCorrelationTenant(ctx)
	if err != nil {
		return false, err
	}
	if engagementID.IsZero() || position.RecordedAt.IsZero() || position.ID.IsZero() || asOf.IsZero() {
		return false, fmt.Errorf("%w: invalid correlation lookback", shared.ErrValidation)
	}
	if err := ctx.Err(); err != nil {
		return false, err
	}
	// All code that needs both stores must take the record lock before the state lock.
	p.records.mu.Lock()
	defer p.records.mu.Unlock()
	if _, err := p.state.mu.lock(ctx, tenant); err != nil {
		return false, err
	}
	defer p.state.mu.Unlock()
	cacheKey := expiredKey{tenant, engagementID}
	cache := p.records.expired[cacheKey]
	if cache != nil && asOf.Before(cache.asOf) {
		if p.records.pending[tenant] == nil {
			p.records.pending[tenant] = map[shared.ID]map[shared.ID]struct{}{}
		}
		if p.records.pending[tenant][engagementID] == nil {
			p.records.pending[tenant][engagementID] = map[shared.ID]struct{}{}
		}
		for id := range cache.ids {
			p.records.pending[tenant][engagementID][id] = struct{}{}
		}
		delete(p.records.expired, cacheKey)
		cache = nil
	}
	if cache != nil {
		cache.asOf = asOf
	}
	pending := p.records.pending[tenant][engagementID]
	for id := range pending {
		if err := ctx.Err(); err != nil {
			return false, err
		}
		if _, assigned := p.state.ledger[tenant][engagementID][id]; assigned {
			delete(pending, id)
			continue
		}
		record := p.records.byTenant[tenant][recKey{eng: engagementID, id: id}]
		if record.Expired(asOf) {
			if cache == nil {
				cache = &expiredCandidates{asOf: asOf, ids: map[shared.ID]struct{}{}}
				p.records.expired[cacheKey] = cache
			}
			cache.ids[id] = struct{}{}
			delete(pending, id)
			continue
		}
		if !sourceAfter(correlation.SourcePosition{RecordedAt: record.RecordedAt, ID: id}, position) {
			return true, nil
		}
	}
	if len(pending) == 0 {
		delete(p.records.pending[tenant], engagementID)
		if len(p.records.pending[tenant]) == 0 {
			delete(p.records.pending, tenant)
		}
	}
	return false, nil
}
