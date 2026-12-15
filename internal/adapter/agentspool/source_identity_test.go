package agentspool

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/detection"
	"github.com/KKloudTarus/synapse-ce/internal/domain/fleetagent"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/spool"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

// sameInstantEvent is a benign observation. Two calls return identical content at the same instant, so
// only the source identity can tell the two observations apart.
func sameInstantEvent() detection.Event {
	return detection.Event{Class: detection.ClassProcess, At: adapterNow, Host: "asset-1",
		Process: &detection.ProcessEvent{PID: 10, PPID: 1, Comm: "curl", Path: "/usr/bin/curl", UID: 1000}}
}

func detectionFor(event detection.Event) detection.Detection {
	return detection.Detection{RuleID: "proc.curl", RuleVersion: 1, Class: detection.ClassProcess,
		Severity: shared.SeverityHigh, HostID: "asset-1", AgentID: "agent-1",
		Evidence: []detection.Event{event}, ObservedCount: 1, Observed: adapterNow}
}

// forward pushes one event through a started durable sensor and returns what the engine receives.
func forward(t *testing.T, source *fakeSensor, sensor *DurableSensor, event detection.Event) detection.Event {
	t.Helper()
	source.events <- event
	select {
	case got := <-sensor.Events():
		return got
	case <-time.After(2 * time.Second):
		t.Fatal("event was not forwarded")
	}
	return detection.Event{}
}

func peekLane(t *testing.T, wal *spool.Spool, priority fleetagent.DeliveryPriority) []ports.SpoolRecord {
	t.Helper()
	records, err := wal.Peek(context.Background(), ports.PeekSpoolRequest{MaxRecords: 64, OnlyPriority: &priority})
	if err != nil {
		t.Fatal(err)
	}
	return records
}

func startSensor(t *testing.T, wal ports.TelemetrySpool) (*fakeSensor, *DurableSensor, func()) {
	t.Helper()
	source := newFakeSensor()
	sensor := mustSensor(t, source, wal)
	ctx, cancel := context.WithCancel(context.Background())
	if err := sensor.Start(ctx); err != nil {
		cancel()
		t.Fatal(err)
	}
	return source, sensor, func() {
		cancel()
		if err := sensor.Close(); err != nil {
			t.Fatal(err)
		}
	}
}

// TestDetectionSourceIdentitySurvivesWALRestart drives the production path (durable sensor, then
// detection sink) against the on-disk WAL and reopens it, as an agent restart does. It covers the
// acceptance criteria: distinct same-instant inputs keep distinct identities, a retry keeps the original
// id, the source survives the restart, and a record queued by the previous release still progresses
// with its missing attribution visible.
func TestDetectionSourceIdentitySurvivesWALRestart(t *testing.T) {
	cfg := spool.Config{Dir: t.TempDir(), Session: "session-1", Boot: "boot-1"}
	wal, err := spool.Open(cfg)
	if err != nil {
		t.Fatal(err)
	}
	// A detection queued by the previous release: the bare detection JSON with no source list.
	legacy := detectionFor(sameInstantEvent())
	legacyBody, err := json.Marshal(legacy)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := wal.Enqueue(context.Background(), ports.SpoolItem{Kind: ports.SpoolRecordDetection,
		Priority: fleetagent.PriorityP1, EventID: "det_legacy", EventClass: legacy.Class,
		ContentType: detectionContentType, Payload: legacyBody, ObservedAt: adapterNow,
		MustNotShed: true, SchemaVersion: 1}); err != nil {
		t.Fatal(err)
	}

	source, sensor, stop := startSensor(t, wal)
	first := forward(t, source, sensor, sameInstantEvent())
	second := forward(t, source, sensor, sameInstantEvent())
	stop()

	for i, got := range []detection.Event{first, second} {
		if err := got.Source.Validate(); err != nil || got.Source.Gap != "" {
			t.Fatalf("forwarded event %d source = %+v (%v), want a durable source event", i, got.Source, err)
		}
	}
	if first.Source.EventID == second.Source.EventID {
		t.Fatalf("two distinct same-instant observations share source event %s", first.Source.EventID)
	}
	// The source names the telemetry record actually in the WAL, with the digest the telemetry
	// shipper will compute for it.
	telemetryRecords := peekLane(t, wal, fleetagent.PriorityP3)
	if len(telemetryRecords) != 2 {
		t.Fatalf("telemetry records = %d, want 2", len(telemetryRecords))
	}
	for i, got := range []detection.Event{first, second} {
		record := telemetryRecords[i]
		if record.EventID != got.Source.EventID {
			t.Fatalf("event %d source id %s does not name WAL record %s", i, got.Source.EventID, record.EventID)
		}
		if digest := fleetagent.TelemetryEventDigest(record.Payload, "asset-1"); digest != got.Source.Digest {
			t.Fatalf("event %d source digest %s, WAL record digest %s", i, got.Source.Digest, digest)
		}
	}

	sink, err := NewDetectionSink(wal)
	if err != nil {
		t.Fatal(err)
	}
	for _, value := range []detection.Detection{detectionFor(first), detectionFor(second), detectionFor(first)} {
		if err := sink.Emit(context.Background(), value); err != nil {
			t.Fatal(err)
		}
	}
	if err := wal.Close(); err != nil {
		t.Fatal(err)
	}

	reopened, err := spool.Open(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = reopened.Close() }()
	queued := peekLane(t, reopened, fleetagent.PriorityP1)
	if len(queued) != 4 {
		t.Fatalf("queued detections after restart = %d, want 4 (legacy, first, second, retry)", len(queued))
	}
	if queued[1].EventID == queued[2].EventID {
		t.Fatalf("distinct same-instant detections collapsed into one queue id %s", queued[1].EventID)
	}
	if queued[3].EventID != queued[1].EventID {
		t.Fatalf("retry changed the detection id: %s, original %s", queued[3].EventID, queued[1].EventID)
	}

	wantSources := []detection.EventSource{{}, first.Source, second.Source, first.Source}
	wantDisposition := []fleetagent.SourceDisposition{fleetagent.SourceDispositionLegacy,
		fleetagent.SourceDispositionAttributed, fleetagent.SourceDispositionAttributed, fleetagent.SourceDispositionAttributed}
	for i, record := range queued {
		decoded, err := fleetagent.DecodeDetectionSpoolV1(record.Payload)
		if err != nil {
			t.Fatalf("record %d: %v", i, err)
		}
		if decoded.Disposition != wantDisposition[i] {
			t.Fatalf("record %d disposition = %s, want %s", i, decoded.Disposition, wantDisposition[i])
		}
		if err := decoded.Detection.Validate(); err != nil {
			t.Fatalf("record %d detection cannot progress: %v", i, err)
		}
		if got := decoded.Detection.Evidence[0].Source; got != wantSources[i] {
			t.Fatalf("record %d evidence source = %+v, want %+v", i, got, wantSources[i])
		}
	}

	// After the restart a new sensor run restarts its per-class sequence at 1. Its first observation,
	// with the same content and instant as before, must still get a new identity.
	source, sensor, stop = startSensor(t, reopened)
	afterRestart := forward(t, source, sensor, sameInstantEvent())
	stop()
	if afterRestart.Source.EventID == first.Source.EventID || afterRestart.Source.EventID == second.Source.EventID {
		t.Fatalf("post-restart observation reused source event %s", afterRestart.Source.EventID)
	}
}

func TestRefusedTelemetryKeepsDistinctDetectionIDsAcrossRestart(t *testing.T) {
	refused := errors.New("raw append refused")
	source, sensor, stop := startSensor(t, &captureSpool{errors: []error{refused, refused}})
	first := forward(t, source, sensor, sameInstantEvent())
	second := forward(t, source, sensor, sameInstantEvent())
	stop()

	cfg := spool.Config{Dir: t.TempDir(), Session: "session-1", Boot: "boot-1"}
	wal, err := spool.Open(cfg)
	if err != nil {
		t.Fatal(err)
	}
	sink, err := NewDetectionSink(wal)
	if err != nil {
		t.Fatal(err)
	}
	for _, event := range []detection.Event{first, second, first} {
		if err := sink.Emit(t.Context(), detectionFor(event)); err != nil {
			t.Fatal(err)
		}
	}
	if err := wal.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := spool.Open(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = reopened.Close() }()
	records := peekLane(t, reopened, fleetagent.PriorityP1)
	if len(records) != 3 {
		t.Fatalf("queued %d detections, want three", len(records))
	}
	want := []detection.EventSource{first.Source, second.Source, first.Source}
	for i, record := range records {
		got, err := fleetagent.DecodeDetectionSpoolV1(record.Payload)
		if err != nil || got.Disposition != fleetagent.SourceDispositionUnattributed || len(got.Sources) != 1 {
			t.Fatalf("gap record: %s, %v", got.Disposition, err)
		}
		gap := got.Sources[0]
		if gap != want[i] || gap.Gap != detection.SourceGapNotDurable || gap.EventID != "" || gap.Digest != "" {
			t.Fatalf("unexpected attribution: %+v", gap)
		}
	}
	a, b, retry := records[0].EventID, records[1].EventID, records[2].EventID
	if a == b || a != retry {
		t.Fatalf("wanted distinct observations and a stable retry, got %s, %s, %s", a, b, retry)
	}
}

// An observation the WAL refused still reaches detection, but its record must say the source event
// does not exist instead of naming one.
func TestDurableSensorMarksUnpersistedEventsNotDurable(t *testing.T) {
	durable := &captureSpool{errors: []error{errors.New("disk full")}}
	source, sensor, stop := startSensor(t, durable)
	got := forward(t, source, sensor, sameInstantEvent())
	stop()
	if got.Source.Gap != detection.SourceGapNotDurable || got.Source.ObservationID == "" || got.Source.Validate() != nil {
		t.Fatalf("unpersisted observation lacks a valid local identity: %+v", got.Source)
	}

	queue := &captureSpool{}
	sink, err := NewDetectionSink(queue)
	if err != nil {
		t.Fatal(err)
	}
	if err := sink.Emit(context.Background(), detectionFor(got)); err != nil {
		t.Fatal(err)
	}
	decoded, err := fleetagent.DecodeDetectionSpoolV1(queue.snapshot()[0].Payload)
	if err != nil {
		t.Fatal(err)
	}
	if decoded.Disposition != fleetagent.SourceDispositionUnattributed ||
		len(decoded.Sources) != 1 || decoded.Sources[0] != got.Source {
		t.Fatalf("queued record = %s %+v, want unattributed telemetry_not_durable", decoded.Disposition, decoded.Sources)
	}
}
