package ports

import (
	"context"

	"github.com/KKloudTarus/synapse-ce/internal/domain/advisory"
)

// AdvisoryDocumentStore lists current accepted and withheld source records by
// document. IDs are sorted and unique. Legacy records without document identity
// do not establish membership. Signed, dated retractions remain as replay guards.
type AdvisoryDocumentStore interface {
	AdvisoryDocumentRecords(ctx context.Context, sourceID string) (advisory.DocumentRecords, error)
}
