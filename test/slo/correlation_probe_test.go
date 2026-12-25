package slo

import (
	"context"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/correlation"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/fleet/correlationuc"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

type sloLateProbe struct {
	source ports.CorrelationDetectionSource
	state  ports.CorrelationStateStore
}

func (p sloLateProbe) HasLateCorrelationDetection(ctx context.Context, engagement shared.ID, position correlation.SourcePosition, asOf time.Time) (bool, error) {
	after := correlation.SourcePosition{RecordedAt: position.RecordedAt.Add(-correlation.LateStoreWindow)}
	for {
		records, more, err := p.source.ListCorrelationSourcePage(ctx, engagement, after, position, asOf, 1000)
		if err != nil {
			return false, err
		}
		ids := make([]shared.ID, 0, len(records))
		for _, r := range records {
			ids = append(ids, r.ID)
		}
		if len(ids) != 0 {
			state, err := p.state.LoadCorrelationState(ctx, engagement, ids, 10000)
			if err != nil {
				return false, err
			}
			for _, id := range ids {
				if _, ok := state.KnownSignalIDs[id]; !ok {
					return true, nil
				}
			}
		}
		if !more || len(records) == 0 {
			return false, nil
		}
		last := records[len(records)-1]
		after = correlation.SourcePosition{RecordedAt: last.RecordedAt.UTC(), ID: last.ID}
	}
}

func newSLOCorrelation(source ports.CorrelationDetectionSource, provenance ports.CorrelationProvenanceSource, timeline ports.EndpointTimelineStore, state ports.CorrelationStateStore, incidents correlationuc.IncidentRecorder, reassessor correlationuc.RiskReassessor, cfg correlation.Config, audit ports.AuditLogger, now func() time.Time) (*correlationuc.Service, error) {
	return correlationuc.NewService(source, provenance, timeline, state, sloLateProbe{source, state}, incidents, reassessor, cfg, audit, now)
}
