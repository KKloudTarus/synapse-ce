package correlationuc

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/correlation"
	"github.com/KKloudTarus/synapse-ce/internal/domain/detection"
	"github.com/KKloudTarus/synapse-ce/internal/domain/detectionprovenance"
	"github.com/KKloudTarus/synapse-ce/internal/domain/fleetagent"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/persistence/memory"
)

// The step that completes a snapshot reports more work while a detection recorded after the snapshot
// began still waits, so the run that drives the steps goes on or says that it is behind.
func TestCompletedSnapshotReportsDetectionsThatStillWait(t *testing.T) {
	base := time.Unix(1_700_000_000, 0).UTC()
	first, second := rec("d1", "host-1", base), rec("d2", "host-2", base.Add(time.Second))
	first.RecordedAt, second.RecordedAt = base, base.Add(time.Second)
	source := &mutableDetections{recs: []detection.Record{first}}
	recorder := &fakeIncidents{}
	svc, err := newTestService(source, memory.NewDetectionProvenanceStore(), memory.NewEndpointTimelineStore(), memory.NewCorrelationStateStore(), recorder, nil,
		correlation.Config{Window: time.Hour, MaxPerIncident: 10}, &fakeAudit{}, func() time.Time { return base.Add(time.Hour) })
	if err != nil {
		t.Fatal(err)
	}
	step := func() Result {
		t.Helper()
		result, err := svc.CorrelateEngagement(testCtx(), "operator", "eng-1")
		if err != nil {
			t.Fatal(err)
		}
		return result
	}
	step() // begins the snapshot at d1
	source.recs = append(source.recs, second)
	step() // stages d1
	if got := step(); got.Phase != "" || !got.HasMore || len(recorder.events) != 1 {
		t.Fatalf("completed snapshot = %+v with %d events, want no phase, more work and one event", got, len(recorder.events))
	}
	step()
	step()
	if got := step(); got.Phase != "" || got.HasMore || len(recorder.events) != 2 {
		t.Fatalf("second snapshot = %+v with %d events, want no work left and two events", got, len(recorder.events))
	}
}

// A detection whose causal timeline event is not stored yet holds its snapshot for a short while. The error
// keeps that cause through the retries and names the detection.
func TestMissingTimelineEventIsNamedAfterTheRetries(t *testing.T) {
	e := newFanoutEngagement(t, []int{3})
	svc := e.service(t, stockCorrelation())
	svc.timeline = memory.NewEndpointTimelineStore()
	svc.now = func() time.Time { return fanoutBase }
	if _, err := svc.CorrelateEngagement(testCtx(), "operator", "eng-1"); err != nil {
		t.Fatal(err)
	}
	_, err := svc.CorrelateEngagement(testCtx(), "operator", "eng-1")
	if !errors.Is(err, shared.ErrConflict) || !strings.Contains(err.Error(), "missing causal endpoint timeline event: detection d001 cites 3, 0 are stored") {
		t.Fatalf("err = %v, want a conflict that names detection d001", err)
	}
}

// The agent chooses the detection id and the error is logged on every pass, so the error names at most 128
// characters of it.
func TestMissingTimelineEventBoundsTheDetectionID(t *testing.T) {
	ctx := testCtx()
	id := strings.Repeat("x", 4096)
	record := rec(id, "host-1", fanoutBase)
	record.AgentID, record.RecordedAt = "agent-1", fanoutBase
	refs := []fleetagent.TelemetryReference{{StreamID: "stream-1", Epoch: 1, Sequence: 1, EventID: "ev-1", Digest: "digest"}}
	transition := detectionprovenance.SealTransition(detectionprovenance.Transition{TenantID: "tenant-1", EngagementID: "eng-1", DetectionID: record.ID, Sequence: 1, Kind: detectionprovenance.Received, Status: detectionprovenance.StatusPending, AgentID: record.AgentID, AssetID: record.AssetID, OccurredAt: fanoutBase, TelemetryRefs: refs}, "")
	provenance := memory.NewDetectionProvenanceStore()
	if err := provenance.AdmitPending(ctx, detectionprovenance.Current{TenantID: "tenant-1", EngagementID: "eng-1", DetectionID: record.ID, Status: detectionprovenance.StatusPending, PendingInput: []byte("x"), UpdatedAt: fanoutBase}, transition); err != nil {
		t.Fatal(err)
	}
	svc, err := newTestService(fakeDetections{recs: []detection.Record{record}}, provenance, memory.NewEndpointTimelineStore(), memory.NewCorrelationStateStore(), &fakeIncidents{}, nil,
		stockCorrelation(), &fakeAudit{}, func() time.Time { return fanoutBase })
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.CorrelateEngagement(ctx, "operator", "eng-1"); err != nil {
		t.Fatal(err)
	}
	_, err = svc.CorrelateEngagement(ctx, "operator", "eng-1")
	if !errors.Is(err, shared.ErrConflict) || !strings.Contains(err.Error(), "detection "+id[:128]+" cites 1") {
		t.Fatalf("err = %.400v, want a conflict that names the first 128 characters of the id", err)
	}
}

// snapshotRace loses the begin of every snapshot to another process.
type snapshotRace struct{ *memory.CorrelationStateStore }

func (snapshotRace) BeginCorrelationSnapshot(context.Context, shared.ID, uint64, correlation.SourcePosition, time.Time, string) (correlation.Checkpoint, error) {
	return correlation.Checkpoint{}, fmt.Errorf("%w: checkpoint moved", shared.ErrConflict)
}

// A snapshot that loses its begin on every attempt keeps the cause.
func TestLostSnapshotBeginIsNamedAfterTheRetries(t *testing.T) {
	svc, err := newTestService(fakeDetections{recs: []detection.Record{rec("d1", "host-1", fanoutBase)}}, memory.NewDetectionProvenanceStore(), memory.NewEndpointTimelineStore(),
		snapshotRace{memory.NewCorrelationStateStore()}, &fakeIncidents{}, nil, stockCorrelation(), &fakeAudit{}, func() time.Time { return fanoutBase.Add(time.Hour) })
	if err != nil {
		t.Fatal(err)
	}
	_, err = svc.CorrelateEngagement(testCtx(), "operator", "eng-1")
	if !errors.Is(err, shared.ErrConflict) || !strings.Contains(err.Error(), "checkpoint moved") {
		t.Fatalf("err = %v, want the begin conflict", err)
	}
}
