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
	p.state.mu.Lock()
	defer p.state.mu.Unlock()
	lower := position.RecordedAt.Add(-correlation.LateStoreWindow)
	buckets := p.records.positions[tenant][engagementID]
	for second := lower.Unix(); ; second++ {
		for id := range buckets[second] {
			if err := ctx.Err(); err != nil {
				return false, err
			}
			record := p.records.byTenant[tenant][recKey{eng: engagementID, id: id}]
			if record.RecordedAt.Before(lower) || sourceAfter(correlation.SourcePosition{RecordedAt: record.RecordedAt, ID: id}, position) || record.Expired(asOf) {
				continue
			}
			if _, assigned := p.state.ledger[tenant][engagementID][id]; !assigned {
				return true, nil
			}
		}
		if second == position.RecordedAt.Unix() {
			break
		}
	}
	return false, nil
}
