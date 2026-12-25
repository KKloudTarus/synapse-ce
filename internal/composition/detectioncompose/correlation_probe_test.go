package detectioncompose

import (
	"errors"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/persistence/memory"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/persistence/postgres"
	"github.com/KKloudTarus/synapse-ce/internal/platform/config"
	"github.com/jackc/pgx/v5/pgxpool"
)

func TestCorrelatorRejectsMixedSourceAndState(t *testing.T) {
	poolA, poolB := &pgxpool.Pool{}, &pgxpool.Pool{}
	cases := []CorrelatorDeps{
		{Detections: memory.NewDetectionRecordStore(), State: postgres.NewCorrelationStateRepository(poolA)},
		{Detections: postgres.NewDetectionRecordRepository(poolA), State: memory.NewCorrelationStateStore()},
		{Detections: postgres.NewDetectionRecordRepository(poolA), State: postgres.NewCorrelationStateRepository(poolB)},
	}
	for _, deps := range cases {
		if _, err := NewCorrelator(config.Config{}, deps); !errors.Is(err, shared.ErrValidation) {
			t.Fatalf("mixed source and state: %v", err)
		}
	}
}
