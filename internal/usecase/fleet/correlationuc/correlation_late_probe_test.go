package correlationuc

import (
	"context"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/correlation"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
)

type countingLateProbe struct {
	calls int
}

func (p *countingLateProbe) HasLateCorrelationDetection(_ context.Context, _ shared.ID, _ correlation.SourcePosition, _ time.Time) (bool, error) {
	p.calls++
	return true, nil
}

func TestStoredLateUsesOneProbe(t *testing.T) {
	svc := newLateStore().replica(t, 0, 1)
	probe := &countingLateProbe{}
	svc.lateProbe = probe
	found, err := svc.storedLate(testCtx(), "eng-1", correlation.SourcePosition{RecordedAt: lateBase, ID: "b"})
	if err != nil || !found || probe.calls != 1 {
		t.Fatalf("found %v, err %v, calls %d", found, err, probe.calls)
	}
}
