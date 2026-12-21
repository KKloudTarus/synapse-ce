package memory

import (
	"context"

	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

var _ ports.TelemetryBatchFootprintReader = (*TelemetryTransportStore)(nil)

// BatchEventFootprint counts the accepted raw batch events across all tenants. Bytes is the sum of
// the stored payloads; the Postgres twin reports the table's on-disk size.
func (s *TelemetryTransportStore) BatchEventFootprint(_ context.Context) (ports.TelemetryFootprint, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var fp ports.TelemetryFootprint
	for _, events := range s.events {
		for _, e := range events {
			fp.Rows++
			fp.Bytes += int64(len(e.payload))
		}
	}
	fp.BatchEventRows, fp.BatchEventBytes = fp.Rows, fp.Bytes
	return fp, nil
}
