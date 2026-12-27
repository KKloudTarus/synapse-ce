package ports

import (
	"context"

	"github.com/KKloudTarus/synapse-ce/internal/domain/advisory"
)

// AdvisoryDocumentStore lists current accepted and withheld source records by
// document. IDs are sorted and unique. Legacy records without document identity
// and accepted empty retractions do not establish membership.
type AdvisoryDocumentStore interface {
	AdvisoryDocumentRecords(ctx context.Context, sourceID string) (advisory.DocumentRecords, error)
}
