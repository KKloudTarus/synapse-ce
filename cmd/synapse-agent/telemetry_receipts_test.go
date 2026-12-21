package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"runtime"
	"slices"
	"sync"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/domain/detection"
	"github.com/KKloudTarus/synapse-ce/internal/domain/fleetagent"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/fleetclient"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

func TestTelemetryReceiptsRecoverACKBeforeReclaimingWAL(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("live telemetry spool requires a Linux boot ID")
	}
	ctx := t.Context()
	dir := t.TempDir()
	r := &runner{cfg: config{stateDir: dir, spoolBytes: 4 << 20}}
	cred := fleetclient.Credential{AgentID: "agent-1", AssetID: "asset-1"}
	durable, _, err := r.openTelemetrySpool(ctx, cred)
	if err != nil {
		t.Fatal(err)
	}
	defer durable.Close()
	for _, id := range []uint64{11, 12} {
		if _, err := durable.Enqueue(ctx, testTelemetrySpoolItem(cred.AgentID, id, 2)); err != nil {
			t.Fatal(err)
		}
	}
	signer := testTelemetrySigner(t, cred.AgentID)
	api := &fakeTelemetryTransport{response: fleetclient.TelemetryShipResponse{ACK: 1, Accepted: true, Duplicate: true}}
	journal := newTelemetryBatchJournalStore(dir)
	reader := newTelemetryBatchJournalStore(dir)
	const lane = fleetagent.PriorityP3
	if shipped, _, err := r.shipTelemetryPriority(ctx, durable, api, cred, signer, journal, lane); err == nil || shipped {
		t.Fatal("accepted a contradictory ACK")
	}
	state, err := journal.Load(lane)
	if err != nil || state.Pending == nil || state.Pending.Acked || state.ReceiptCount != 0 {
		t.Fatalf("contradictory ACK affected committed state: %v", err)
	}
	pending := state.Pending.Request.Manifest.Events[0]
	waiting := detection.EventSource{EventID: pending.ID, Digest: pending.Digest}
	if _, err := reader.ResolveDetectionSources(ctx, "agent-1", "asset-1", []detection.EventSource{waiting}); !errors.Is(err, ports.ErrReceiptPublishing) {
		t.Fatalf("in-flight source not protected after WAL eviction: %v", err)
	}
	waiting.EventID = "unrelated"
	if _, err := reader.ResolveDetectionSources(ctx, "agent-1", "asset-1", []detection.EventSource{waiting}); !errors.Is(err, ports.ErrDetectionPending) || errors.Is(err, ports.ErrReceiptPublishing) {
		t.Fatalf("unrelated pending batch blocked disposition: %v", err)
	}
	api.response = fleetclient.TelemetryShipResponse{ACK: 1, Duplicate: true}
	// A receipt write failure after remote success leaves both recovery authorities intact.
	path := journal.receiptPath(lane, 1)
	if err := os.MkdirAll(path, 0o700); err != nil {
		t.Fatal(err)
	}
	if shipped, _, err := r.shipTelemetryPriority(ctx, durable, api, cred, signer, journal, lane); err == nil || shipped {
		t.Fatalf("receipt persistence failure: shipped=%v err=%v", shipped, err)
	}
	state, err = journal.Load(lane)
	if err != nil || state.Pending == nil || !state.Pending.Acked {
		t.Fatalf("lost acknowledged pending batch: %v", err)
	}
	if records, err := durable.PeekPriority(ctx, lane, ports.PeekSpoolRequest{}); err != nil || len(records) != 2 {
		t.Fatalf("WAL reclaimed before receipt: len=%d err=%v", len(records), err)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	m := api.last.Manifest
	a := detection.EventSource{EventID: m.Events[0].ID, Digest: m.Events[0].Digest}
	b := detection.EventSource{EventID: m.Events[1].ID, Digest: m.Events[1].Digest}
	sources := []detection.EventSource{b, a, b}
	if _, err := reader.ResolveDetectionSources(ctx, m.AgentID, m.AssetID, sources); !errors.Is(err, ports.ErrReceiptPublishing) {
		t.Fatalf("uncommitted receipt: %v", err)
	}
	other := cred
	other.AssetID = "another-asset"
	if shipped, _, err := r.shipTelemetryPriority(ctx, durable, api, other, signer, journal, lane); err == nil || shipped {
		t.Fatal("replayed an acknowledged batch under a different enrollment")
	}
	// Crash after receipt replacement, before local WAL ACK and journal commit.
	if err := journal.saveTelemetryReceipt(state); err != nil {
		t.Fatal(err)
	}
	reopened := newTelemetryBatchJournalStore(dir)
	if shipped, _, err := r.shipTelemetryPriority(ctx, durable, api, cred, signer, reopened, lane); err != nil || !shipped || api.calls != 2 {
		t.Fatalf("recover ACK: shipped=%v calls=%d err=%v", shipped, api.calls, err)
	}
	if records, err := durable.PeekPriority(ctx, lane, ports.PeekSpoolRequest{}); err != nil || len(records) != 0 {
		t.Fatalf("WAL retained after recovery: len=%d err=%v", len(records), err)
	}
	want := []fleetagent.TelemetryReference{
		{StreamID: m.StreamID, Epoch: m.Position.Epoch, Sequence: 1, EventID: b.EventID, Digest: b.Digest},
		{StreamID: m.StreamID, Epoch: m.Position.Epoch, Sequence: 1, EventID: a.EventID, Digest: a.Digest},
	}
	if got, err := reader.ResolveDetectionSources(ctx, m.AgentID, m.AssetID, sources); err != nil || !slices.Equal(got, want) {
		t.Fatalf("recovered references: got=%+v want=%+v err=%v", got, want, err)
	}
}

func TestTelemetryReceiptsRejectContradictionsAndAmbiguity(t *testing.T) {
	ctx := t.Context()
	dir := t.TempDir()
	journal := newTelemetryBatchJournalStore(dir)
	cred := fleetclient.Credential{AgentID: "agent-1", AssetID: "asset-1"}
	signer := testTelemetrySigner(t, cred.AgentID)
	record := testTelemetryRecord(cred.AgentID, 19, 2)
	state := telemetryBatchLaneState{Version: telemetryBatchJournalVersion, Priority: record.Position.Priority, Epoch: record.Position.Epoch, LastCommitted: 6}
	storeBatch := func(sequence uint64) detection.EventSource {
		t.Helper()
		req, err := buildTelemetryIngestRequest(cred, signer, []ports.SpoolRecord{record}, sequence)
		if err != nil {
			t.Fatal(err)
		}
		state.Pending = &telemetryPendingBatch{Request: req, Epoch: state.Epoch, Sequence: sequence, WALFrom: 19, WALThrough: 19, Acked: true}
		if err := journal.saveTelemetryReceipt(state); err != nil {
			t.Fatal(err)
		}
		state.ReceiptCount++
		state.LastCommitted, state.Pending = sequence, nil
		if err := journal.Save(state); err != nil {
			t.Fatal(err)
		}
		return detection.EventSource{EventID: record.EventID, Digest: req.Manifest.Events[0].Digest}
	}
	source := storeBatch(7)
	wrong := detection.EventSource{EventID: source.EventID, Digest: fleetagent.TelemetryEventDigest([]byte("different"), "asset-1")}
	missing := detection.EventSource{EventID: "missing", Digest: source.Digest}
	for _, tc := range []struct {
		name         string
		agent, asset shared.ID
		sources      []detection.EventSource
		want         error
	}{
		{"unknown", "agent-1", "asset-1", []detection.EventSource{source, missing}, ports.ErrDetectionPending},
		{"agent", "other", "asset-1", []detection.EventSource{source}, ports.ErrDetectionUnresolved},
		{"asset", "agent-1", "other", []detection.EventSource{source}, ports.ErrDetectionUnresolved},
		{"empty enrollment", "", "asset-1", []detection.EventSource{missing}, ports.ErrDetectionUnresolved},
		{"conflicting digest", "agent-1", "asset-1", []detection.EventSource{missing, wrong}, ports.ErrDetectionUnresolved},
		{"conflicting sources", "agent-1", "asset-1", []detection.EventSource{source, wrong}, ports.ErrDetectionUnresolved},
		{"empty", "agent-1", "asset-1", nil, ports.ErrDetectionUnresolved},
		{"partial", "agent-1", "asset-1", []detection.EventSource{source, {Gap: detection.SourceGapNotDurable}}, ports.ErrDetectionUnresolved},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got, err := journal.ResolveDetectionSources(ctx, tc.agent, tc.asset, tc.sources); got != nil || !errors.Is(err, tc.want) {
				t.Fatalf("got=%+v err=%v want=%v", got, err, tc.want)
			}
		})
	}
	if got, err := journal.ResolveDetectionSources(ctx, "agent-1", "asset-1", []detection.EventSource{source}); err != nil || len(got) != 1 || got[0].Sequence != 7 {
		t.Fatalf("batch reference: got=%+v err=%v", got, err)
	}
	storeBatch(8)
	if _, err := journal.ResolveDetectionSources(ctx, "agent-1", "asset-1", []detection.EventSource{source}); !errors.Is(err, ports.ErrDetectionUnresolved) {
		t.Fatalf("ambiguous event resolved: %v", err)
	}
}

func TestTelemetryReceiptsRetainIndependentLaneWindows(t *testing.T) {
	ctx := t.Context()
	journal := newTelemetryBatchJournalStore(t.TempDir())
	const agent, asset = "agent-1", "asset-1"
	source := func(lane fleetagent.DeliveryPriority, n uint64) detection.EventSource {
		id := shared.ID(fmt.Sprintf("event-%d-%d", lane, n))
		return detection.EventSource{EventID: id, Digest: fleetagent.TelemetryEventDigest([]byte(id), asset)}
	}
	writeLane := func(lane fleetagent.DeliveryPriority, count uint64) {
		t.Helper()
		stream, err := fleetagent.TelemetryDeliveryStreamID(agent, fleetagent.CanonicalSessionID(agent), lane)
		if err != nil {
			t.Fatal(err)
		}
		state := telemetryBatchLaneState{Version: telemetryBatchJournalVersion, Priority: lane, Epoch: 3, LastCommitted: count, ReceiptCount: count}
		if err := journal.Save(state); err != nil {
			t.Fatal(err)
		}
		for n := uint64(1); n <= count; n++ {
			s := source(lane, n)
			events := []fleetagent.EventRef{{ID: s.EventID, Digest: s.Digest}}
			data, err := json.Marshal(telemetryReceipt{
				Ordinal: n, AgentID: agent, AssetID: asset, StreamID: stream, Epoch: state.Epoch, Sequence: n, Events: events,
				BatchID: telemetryBatchID(agent, stream, state.Epoch, n, fleetagent.TelemetryPayloadDigest(events)),
			})
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(journal.receiptPath(lane, n), data, 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}
	const latest = telemetryReceiptWindow + 2
	writeLane(fleetagent.PriorityP2, 1)
	writeLane(fleetagent.PriorityP3, latest)
	// Concurrent lookups must agree across both lanes even on a cold index.
	sources := []detection.EventSource{source(fleetagent.PriorityP2, 1), source(fleetagent.PriorityP3, 3), source(fleetagent.PriorityP3, latest)}
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			got, err := journal.ResolveDetectionSources(ctx, agent, asset, sources)
			if err != nil || len(got) != 3 || got[0].Sequence != 1 || got[1].Sequence != 3 || got[2].Sequence != latest || got[0].StreamID == got[1].StreamID {
				t.Errorf("bounded lane lookup: got=%v err=%v", got, err)
			}
		})
	}
	wg.Wait()
	// Slot two still exists as the spare slot, outside the committed window.
	if _, err := journal.ResolveDetectionSources(ctx, agent, asset, []detection.EventSource{source(fleetagent.PriorityP3, 2)}); !errors.Is(err, ports.ErrDetectionPending) {
		t.Fatalf("expired source: %v", err)
	}
}
