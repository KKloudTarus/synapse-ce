package memory

import (
	"context"
	"fmt"
	"strings"

	"github.com/KKloudTarus/synapse-ce/internal/domain/advisory"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

var _ ports.AdvisoryDocumentStore = (*AdvisoryMaterializer)(nil)

func (m *AdvisoryMaterializer) AdvisoryDocumentRecords(ctx context.Context, sourceID string) (advisory.DocumentRecords, error) {
	sourceID = strings.TrimSpace(sourceID)
	if sourceID == "" {
		return nil, fmt.Errorf("%w: source id is required", shared.ErrValidation)
	}
	records := make(advisory.DocumentRecords)
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	for key := range m.activeSourceIndex[sourceID] {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		_, id, _ := strings.Cut(key, "\x00")
		record := m.observations[recordKey(sourceID, id, m.current[key])]
		records.Add(id, record.Observation.Advisory, false)
	}
	for key, held := range m.withheld {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if key[0] == sourceID {
			records.Add(key[1], held.Advisory, true)
		}
	}
	return records.Sorted(), nil
}
