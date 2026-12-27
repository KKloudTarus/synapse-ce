package postgres

import (
	"context"
	"fmt"
	"strings"

	"github.com/KKloudTarus/synapse-ce/internal/domain/advisory"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

var _ ports.AdvisoryDocumentStore = (*AdvisoryMaterializer)(nil)

func (m *AdvisoryMaterializer) AdvisoryDocumentRecords(ctx context.Context, sourceID string) (map[string][]string, error) {
	sourceID = strings.TrimSpace(sourceID)
	if sourceID == "" {
		return nil, fmt.Errorf("%w: source id is required", shared.ErrValidation)
	}
	records := make(advisory.DocumentRecords)
	// Read both sets in one statement so they reflect the same database snapshot.
	rows, err := m.pool.Query(ctx, `SELECT record_id, normalized_payload->'Advisory', false
FROM advisory_observations
WHERE source_id=$1 AND is_current AND NOT absence_retirement
AND normalized_payload->'Advisory'->'Documents' IS NOT NULL
UNION ALL
SELECT record_id, data, true FROM advisory_withheld_records
WHERE source_id=$1 AND data->'Documents' IS NOT NULL`, sourceID)
	if err != nil {
		return nil, fmt.Errorf("list advisory document records: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var id string
		var a advisory.Advisory
		var held bool
		if err := rows.Scan(&id, &a, &held); err != nil {
			return nil, fmt.Errorf("scan advisory document record: %w", err)
		}
		records.Add(id, a, held)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("read advisory document records: %w", err)
	}
	return records.Sorted(), nil
}

func (w *MaterializingAdvisoryWriter) DocumentRecords(ctx context.Context) (map[string][]string, error) {
	return w.materializer.AdvisoryDocumentRecords(ctx, w.sourceID)
}
