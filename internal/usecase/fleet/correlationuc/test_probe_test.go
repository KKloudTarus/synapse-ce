package correlationuc

import (
	"context"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/correlation"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

// testLateProbe gives the fake sources in this package an assignment-aware probe.
type testLateProbe struct {
	source                ports.CorrelationDetectionSource
	state                 ports.CorrelationStateStore
	pageSize, activeLimit int
}

func (p testLateProbe) HasLateCorrelationDetection(ctx context.Context, engagementID shared.ID, position correlation.SourcePosition, asOf time.Time) (bool, error) {
	after := correlation.SourcePosition{RecordedAt: position.RecordedAt.Add(-correlation.LateStoreWindow)}
	for {
		records, more, err := p.source.ListCorrelationSourcePage(ctx, engagementID, after, position, asOf, p.pageSize)
		if err != nil {
			return false, err
		}
		if err = validateSourcePage(records, engagementID, after, position, p.pageSize); err != nil {
			return false, err
		}
		ids := make([]shared.ID, 0, len(records))
		for _, record := range records {
			ids = append(ids, record.ID)
		}
		if len(ids) != 0 {
			state, err := p.state.LoadCorrelationState(ctx, engagementID, ids, p.activeLimit)
			if err != nil {
				return false, err
			}
			for _, id := range ids {
				if _, assigned := state.KnownSignalIDs[id]; !assigned {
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

func newTestService(source ports.CorrelationDetectionSource, provenance ports.CorrelationProvenanceSource, timeline ports.EndpointTimelineStore, state ports.CorrelationStateStore, incidents IncidentRecorder, reassessor RiskReassessor, cfg correlation.Config, audit ports.AuditLogger, now func() time.Time) (*Service, error) {
	normalized := cfg.Normalize()
	probe := testLateProbe{source: source, state: state, pageSize: normalized.PageSize, activeLimit: normalized.MaxActiveSessions}
	return NewService(source, provenance, timeline, state, probe, incidents, reassessor, cfg, audit, now)
}
