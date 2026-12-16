package detectionship

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/detection"
	"github.com/KKloudTarus/synapse-ce/internal/domain/fleetagent"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

// Raw telemetry is delivered independently. Never substitute a WAL sequence
// for the transport batch sequence, even when there is only one observation.
func (s *Service) resolveOrdinary(ctx context.Context, records []ports.SpoolRecord) ([]ports.SpoolRecord, error) {
	// The v2 receiver cannot confirm an old v1 request. Preserve its complete membership.
	if p := s.state.Pending; p != nil && p.Manifest == nil {
		for _, record := range records {
			if record.SchemaVersion != 1 || record.Kind != ports.SpoolRecordDetection || record.Position.Priority != fleetagent.PriorityP1 {
				return nil, ErrDeliveryState
			}
			raw, err := fleetagent.DecodeDetectionSpoolV1(record.Payload)
			if err != nil || raw.Detection.AgentID != s.cfg.AgentID || raw.Detection.Validate() != nil {
				return nil, fmt.Errorf("%w: invalid pending detection", ErrDeliveryState)
			}
		}
		if err := s.retainUnresolved(ctx, records, "legacy_pending"); err != nil {
			return nil, err
		}
		return nil, s.completePendingState()
	}
	frozen := make(map[shared.ID]fleetagent.DetectionRefV2)
	if p := s.state.Pending; p != nil && p.Manifest != nil {
		for _, ref := range p.Manifest.Detections {
			frozen[ref.ID] = ref
		}
	}
	for i, record := range records {
		if record.Kind != ports.SpoolRecordDetection || record.Position.Priority != fleetagent.PriorityP1 || record.SchemaVersion != 1 || record.EventID.IsZero() {
			return nil, fmt.Errorf("%w: invalid ordinary detection in P1", ErrDeliveryState)
		}
		raw, err := fleetagent.DecodeDetectionSpoolV1(record.Payload)
		if err != nil {
			return nil, err
		}
		if raw.Detection.AgentID != s.cfg.AgentID {
			return nil, fmt.Errorf("%w: detection belongs to another agent", shared.ErrForbidden)
		}
		if err := raw.Detection.Validate(); err != nil {
			return nil, err
		}
		reason := ""
		var refs []fleetagent.TelemetryReference
		switch {
		case raw.Disposition != fleetagent.SourceDispositionAttributed:
			reason = string(raw.Disposition)
		case raw.Rulepack == nil || raw.Rulepack.Validate() != nil || raw.RedactionPolicyDigest == "":
			reason = "producer_metadata_missing"
		case len(frozen) > 0:
			ref, ok := frozen[record.EventID]
			if !ok || ref.AssetID != s.cfg.AssetID {
				return nil, fmt.Errorf("%w: frozen receipt has different membership", ErrDeliveryState)
			}
			refs = ref.TelemetryRefs
		default:
			refs, err = s.cfg.Receipts.ResolveDetectionSources(ctx, s.cfg.AgentID, s.cfg.AssetID, raw.Sources)
			switch {
			case errors.Is(err, ports.ErrDetectionUnresolved):
				reason = "source_conflict"
			case errors.Is(err, ports.ErrDetectionPending):
				if i > 0 && s.state.Pending == nil {
					return records[:i], nil
				}
				if errors.Is(err, ports.ErrReceiptPublishing) || record.EnqueuedAt.IsZero() || s.cfg.Now().Before(record.EnqueuedAt.Add(5*time.Minute)) {
					return nil, err
				}
				ids := make(map[shared.ID]struct{}, len(raw.Sources))
				for _, source := range raw.Sources {
					ids[source.EventID] = struct{}{}
				}
				queued, lookupErr := s.spool.HasQueuedTelemetry(ctx, ids)
				if lookupErr != nil {
					return nil, lookupErr
				}
				if queued {
					return nil, err
				}
				// The writer may have published a receipt between the lookup and WAL inspection.
				refs, err = s.cfg.Receipts.ResolveDetectionSources(ctx, s.cfg.AgentID, s.cfg.AssetID, raw.Sources)
				if errors.Is(err, ports.ErrDetectionPending) && !errors.Is(err, ports.ErrReceiptPublishing) {
					reason = "receipt_unavailable"
				} else if err != nil {
					return nil, err
				}
			case err != nil:
				return nil, err
			}
		}
		if reason != "" {
			if s.state.Pending != nil {
				return nil, fmt.Errorf("%w: pending record %s has disposition %s", ports.ErrDetectionUnresolved, record.EventID, reason)
			}
			if i > 0 {
				return records[:i], nil
			}
			return nil, s.retainUnresolved(ctx, records[:1], reason)
		}
		if !sameSources(raw.Sources, refs) {
			return nil, fmt.Errorf("%w: receipt disagrees with detection evidence", ErrDeliveryState)
		}
		payload := fleetagent.DetectionSpoolPayload{Version: 2, ObservedAt: raw.Detection.Observed, Item: fleetagent.DetectionBatchItemV2{
			ID: record.EventID, Detection: raw.Detection, AssetID: s.cfg.AssetID, TelemetryRefs: refs, Rulepack: *raw.Rulepack, RedactionPolicyDigest: raw.RedactionPolicyDigest,
		}}
		encoded, err := json.Marshal(payload)
		if err != nil {
			return nil, fmt.Errorf("encode attributed detection: %w", err)
		}
		records[i].SchemaVersion, records[i].Payload = 2, encoded
	}
	return records, nil
}

func sameSources(sources []detection.EventSource, refs []fleetagent.TelemetryReference) bool {
	expected := make(map[shared.ID]string, len(sources))
	for _, src := range sources {
		expected[src.EventID] = src.Digest
	}
	if len(expected) == 0 || len(expected) != len(refs) {
		return false
	}
	for _, ref := range refs {
		if ref.Validate() != nil || expected[ref.EventID] != ref.Digest {
			return false
		}
		delete(expected, ref.EventID)
	}
	return len(expected) == 0
}

func (s *Service) retainUnresolved(ctx context.Context, records []ports.SpoolRecord, reason string) error {
	store, ok := s.store.(ports.UnresolvedDetectionStore)
	if !ok {
		return fmt.Errorf("%w: cannot retain record %s (%s)", ports.ErrDetectionUnresolved, records[0].EventID, reason)
	}
	for _, record := range records {
		if err := store.RetainUnresolved(ctx, s.cfg.EngagementID, record, reason); err != nil {
			return fmt.Errorf("retain unresolved detection: %w", err)
		}
	}
	last := records[len(records)-1].Position
	_, err := s.spool.Ack(ctx, ports.SpoolACK{Priority: fleetagent.PriorityP1, Epoch: last.Epoch, Through: last.Sequence})
	return err
}
