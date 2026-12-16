package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/KKloudTarus/synapse-ce/internal/domain/detection"
	"github.com/KKloudTarus/synapse-ce/internal/domain/fleetagent"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

// Each raw lane retains up to 128 batches of 256 events. The extra slot lets the
// writer stage a receipt without replacing any part of the committed window.
const telemetryReceiptWindow = 128

type telemetryReceipt struct {
	Ordinal  uint64
	BatchID  shared.ID
	AgentID  shared.ID
	AssetID  shared.ID
	StreamID shared.ID
	Epoch    uint64
	Sequence uint64
	Events   []fleetagent.EventRef
	byEvent  map[shared.ID]string
}

// Only detection readers share the index. The raw writer publishes immutable
// slots by advancing ReceiptCount in its own atomic lane commit, even across epochs.
type telemetryReceiptCache struct {
	mu    sync.Mutex
	lanes [fleetagent.PriorityP3 + 1]struct {
		journal os.FileInfo
		count   uint64
		pending []fleetagent.EventRef
		slots   [telemetryReceiptWindow + 1]*telemetryReceipt
	}
}

func (s *telemetryBatchJournalStore) receiptPath(priority fleetagent.DeliveryPriority, ordinal uint64) string {
	return filepath.Join(s.dir, fmt.Sprintf("lane-%d-receipt-%d.json", priority, ordinal%(telemetryReceiptWindow+1)))
}

func (s *telemetryBatchJournalStore) saveTelemetryReceipt(state telemetryBatchLaneState) error {
	pending := state.Pending
	if pending == nil || !pending.Acked {
		return &telemetryProtocolError{message: "cannot record unacknowledged telemetry"}
	}
	m := pending.Request.Manifest
	receipt := telemetryReceipt{
		Ordinal: state.ReceiptCount + 1, BatchID: m.BatchID, AgentID: m.AgentID, AssetID: m.AssetID,
		StreamID: m.StreamID, Epoch: m.Position.Epoch, Sequence: m.Position.Sequence, Events: m.Events,
	}
	if m.Signature == "" || m.Position.Session != fleetagent.CanonicalSessionID(m.AgentID) ||
		len(m.Events) != len(pending.Request.Events) || m.PayloadDigest != fleetagent.TelemetryPayloadDigest(m.Events) ||
		!receipt.valid(state.Priority, m.PayloadDigest) {
		return &telemetryProtocolError{message: "telemetry receipt disagrees with signed manifest"}
	}
	for i, event := range pending.Request.Events {
		if event.EventID != m.Events[i].ID || fleetagent.TelemetryEventDigest(event.Payload, m.AssetID) != m.Events[i].Digest {
			return &telemetryProtocolError{message: "telemetry event disagrees with signed manifest"}
		}
	}
	data, err := json.Marshal(receipt)
	if err != nil {
		return err
	}
	return writeTelemetryJournalFile(s.receiptPath(state.Priority, receipt.Ordinal), data)
}

func (r *telemetryReceipt) valid(priority fleetagent.DeliveryPriority, payloadDigest string) bool {
	stream, err := fleetagent.TelemetryDeliveryStreamID(r.AgentID, fleetagent.CanonicalSessionID(r.AgentID), priority)
	return err == nil && r.StreamID == stream && !r.AssetID.IsZero() && r.Ordinal > 0 && r.Epoch > 0 && r.Sequence > 0 &&
		len(r.Events) > 0 && len(r.Events) <= telemetryShipMaxRecords &&
		r.BatchID == telemetryBatchID(r.AgentID, r.StreamID, r.Epoch, r.Sequence, payloadDigest)
}

// The journal is replaced atomically. Reuse its cursor while the file is unchanged
// so a batch of detections doesn't repeatedly decode the pending raw payload.
func (s *telemetryBatchJournalStore) receiptCount(priority fleetagent.DeliveryPriority, sources map[shared.ID]string) (uint64, error) {
	info, err := os.Stat(s.path(priority))
	if errors.Is(err, os.ErrNotExist) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	lane := &s.receipts.lanes[priority]
	if old := lane.journal; old == nil || !os.SameFile(old, info) || old.Size() != info.Size() || !old.ModTime().Equal(info.ModTime()) {
		state, err := s.Load(priority)
		if err != nil {
			return 0, err
		}
		lane.journal, lane.count, lane.pending = info, state.ReceiptCount, nil
		if state.Pending != nil {
			lane.pending = state.Pending.Request.Manifest.Events
		}
	}
	// P3 can be evicted from the WAL while its signed request still awaits an ACK.
	for _, event := range lane.pending {
		if _, ok := sources[event.ID]; ok {
			return 0, ports.ErrReceiptPublishing
		}
	}
	return lane.count, nil
}

func (s *telemetryBatchJournalStore) loadTelemetryReceipt(priority fleetagent.DeliveryPriority, ordinal uint64) (*telemetryReceipt, error) {
	slot := &s.receipts.lanes[priority].slots[ordinal%(telemetryReceiptWindow+1)]
	if cached := *slot; cached != nil && cached.Ordinal == ordinal {
		return cached, nil
	}
	data, err := os.ReadFile(s.receiptPath(priority, ordinal))
	if errors.Is(err, os.ErrNotExist) {
		return nil, errors.New("committed telemetry receipt missing")
	}
	if err != nil {
		return nil, fmt.Errorf("read telemetry receipt: %w", err)
	}
	var receipt telemetryReceipt
	if err := json.Unmarshal(data, &receipt); err != nil || !receipt.valid(priority, fleetagent.TelemetryPayloadDigest(receipt.Events)) {
		return nil, errors.New("invalid telemetry receipt")
	}
	if receipt.Ordinal < ordinal || (receipt.Ordinal-ordinal)%(telemetryReceiptWindow+1) != 0 {
		return nil, errors.New("telemetry receipt slot mismatch")
	}
	if receipt.Ordinal > ordinal {
		// A writer can lap a slow reader. Reopen the committed window on retry.
		return nil, ports.ErrReceiptPublishing
	}
	receipt.byEvent = make(map[shared.ID]string, len(receipt.Events))
	for _, event := range receipt.Events {
		if _, duplicate := receipt.byEvent[event.ID]; duplicate {
			return nil, fmt.Errorf("%w: duplicate event in telemetry receipt", ports.ErrDetectionUnresolved)
		}
		receipt.byEvent[event.ID] = event.Digest
	}
	receipt.Events = nil
	*slot = &receipt
	return &receipt, nil
}

func (s *telemetryBatchJournalStore) ResolveDetectionSources(ctx context.Context, agentID, assetID shared.ID, sources []detection.EventSource) ([]fleetagent.TelemetryReference, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if agentID.IsZero() || assetID.IsZero() || strings.TrimSpace(agentID.String()) != agentID.String() ||
		strings.TrimSpace(assetID.String()) != assetID.String() || len(sources) == 0 {
		return nil, ports.ErrDetectionUnresolved
	}
	refs := make([]fleetagent.TelemetryReference, 0, len(sources))
	seen := make(map[shared.ID]string, len(sources))
	for _, source := range sources {
		if source.Gap != "" || source.Validate() != nil {
			return nil, ports.ErrDetectionUnresolved
		}
		if digest, ok := seen[source.EventID]; ok {
			if digest != source.Digest {
				return nil, ports.ErrDetectionUnresolved
			}
			continue
		}
		seen[source.EventID] = source.Digest
		refs = append(refs, fleetagent.TelemetryReference{EventID: source.EventID, Digest: source.Digest})
	}

	s.receipts.mu.Lock()
	defer s.receipts.mu.Unlock()
	for _, lane := range []fleetagent.DeliveryPriority{fleetagent.PriorityP2, fleetagent.PriorityP3} {
		count, err := s.receiptCount(lane, seen)
		if err != nil {
			return nil, fmt.Errorf("load telemetry journal: %w", err)
		}
		for offset := range min(count, telemetryReceiptWindow) {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			batch, err := s.loadTelemetryReceipt(lane, count-offset)
			if err != nil {
				return nil, err
			}
			for i := range refs {
				ref := &refs[i]
				digest, ok := batch.byEvent[ref.EventID]
				if !ok {
					continue
				}
				if batch.AgentID != agentID || batch.AssetID != assetID || digest != ref.Digest || !ref.StreamID.IsZero() {
					return nil, ports.ErrDetectionUnresolved
				}
				ref.StreamID, ref.Epoch, ref.Sequence = batch.StreamID, batch.Epoch, batch.Sequence
			}
		}
	}
	for _, ref := range refs {
		if ref.StreamID.IsZero() {
			return nil, ports.ErrDetectionPending
		}
	}
	return refs, nil
}
