package memory

import (
	"strings"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/detection"
	"github.com/KKloudTarus/synapse-ce/internal/domain/fleetagent"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

// TestBatchEventFootprintCountsEveryTenant (#2052): the footprint counts the stored raw events of every
// tenant and their payload bytes, and an idempotent retry adds nothing.
func TestBatchEventFootprintCountsEveryTenant(t *testing.T) {
	store := NewTelemetryTransportStore()
	at := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	batch := func(payloads ...string) ports.TelemetryEventBatch {
		b := ports.TelemetryEventBatch{
			BatchID: "batch-1", PayloadDigest: "payload-1",
			AgentID: "agent-1", StreamID: "stream-1", AssetID: "asset-1",
			Priority: fleetagent.PriorityP3, Epoch: 1, Sequence: 1, SchemaVersion: 2,
			EventTimeMin: at, EventTimeMax: at,
			ObservedCount: len(payloads), KeptCount: len(payloads), SamplingPolicyDigest: "sampling-policy",
		}
		for i, p := range payloads {
			b.Events = append(b.Events, ports.StoredTelemetryEvent{
				EventID: shared.ID("event-" + p), Class: detection.ClassProcess, Digest: strings.Repeat("b", 63) + string(rune('0'+i)),
				RedactionPolicyDigest: strings.Repeat("a", 64), Payload: []byte(p), ObservedAt: at,
			})
		}
		return b
	}
	ingest := func(tenant shared.ID, b ports.TelemetryEventBatch) {
		t.Helper()
		ctx := shared.WithTenant(t.Context(), tenant)
		if err := store.CommitBatch(ctx, b); err != nil {
			t.Fatalf("commit: %v", err)
		}
		if _, err := store.IngestBatchEvents(ctx, b); err != nil {
			t.Fatalf("ingest: %v", err)
		}
	}

	if fp, err := store.BatchEventFootprint(t.Context()); err != nil || fp != (ports.TelemetryFootprint{}) {
		t.Fatalf("empty footprint = %+v, %v", fp, err)
	}
	ingest("tenant-a", batch("one", "three"))
	ingest("tenant-a", batch("one", "three"))
	ingest("tenant-b", batch("seven"))
	fp, err := store.BatchEventFootprint(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	want := ports.TelemetryFootprint{Rows: 3, Bytes: 13, BatchEventRows: 3, BatchEventBytes: 13}
	if fp != want {
		t.Fatalf("footprint = %+v, want %+v", fp, want)
	}
}
