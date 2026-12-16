// Package detectionship drains confirmed detections from the durable P1 agent WAL into independently
// signed detection batches. It owns the crash-safe batch sequence and key-rotation workflow; transport
// and local-secret persistence remain ports supplied by the composition root.
package detectionship

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/detection"
	"github.com/KKloudTarus/synapse-ce/internal/domain/fleetagent"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

const (
	defaultKeyValidity  = 90 * 24 * time.Hour
	defaultRotateBefore = 7 * 24 * time.Hour
	defaultBatchRecords = 32
	defaultBatchBytes   = int64(6 << 20)
	defaultIdleInterval = time.Second
)

var (
	// ErrSigningKeyRejected triggers one fail-closed key rotation for the current pending batch. A
	// second rejection for the same sequence is permanent, preventing an invalid payload from causing
	// an unbounded key-generation loop.
	ErrSigningKeyRejected = errors.New("detection signing key rejected")
	// ErrDeliveryState marks a local state/WAL disagreement. Guessing in this condition could ACK an
	// unsent detection, so the shipper stops and leaves the WAL intact for operator recovery.
	ErrDeliveryState = errors.New("detection delivery state inconsistent")
)

// RetryDecider classifies a transport failure. retry=false makes Run fail closed; retry=true waits for
// delay without removing anything from the WAL.
type RetryDecider func(err error, attempt uint) (retry bool, delay time.Duration)

func initialState() ports.DetectionDeliveryState {
	return ports.DetectionDeliveryState{Version: ports.DetectionDeliveryStateVersion, NextSequence: 1}
}

// ReceiptReader resolves the producer's source IDs against acknowledged raw batches.
type ReceiptReader interface {
	ResolveDetectionSources(ctx context.Context, agentID, assetID shared.ID, sources []detection.EventSource) ([]fleetagent.TelemetryReference, error)
}

// Config binds one shipper to an enrolled agent and one engagement.
type Config struct {
	AgentID      shared.ID
	AssetID      shared.ID
	Receipts     ReceiptReader
	EngagementID shared.ID
	Token        string
	KeyValidity  time.Duration
	RotateBefore time.Duration
	BatchRecords int
	BatchBytes   int64
	IdleInterval time.Duration
	Now          func() time.Time
	GenerateKey  func() (ed25519.PublicKey, ed25519.PrivateKey, error)
	Retry        RetryDecider
}

func normalizeConfig(cfg Config) (Config, error) {
	if cfg.AgentID.IsZero() || cfg.EngagementID.IsZero() || cfg.Token == "" {
		return Config{}, fmt.Errorf("%w: detection shipper requires agent, engagement and credential", shared.ErrValidation)
	}
	if cfg.Receipts != nil && cfg.AssetID.IsZero() {
		return Config{}, fmt.Errorf("%w: receipt resolution needs an enrolled asset", shared.ErrValidation)
	}
	if cfg.KeyValidity == 0 {
		cfg.KeyValidity = defaultKeyValidity
	}
	if cfg.RotateBefore == 0 {
		cfg.RotateBefore = defaultRotateBefore
	}
	if cfg.BatchRecords == 0 {
		cfg.BatchRecords = defaultBatchRecords
	}
	if cfg.BatchBytes == 0 {
		cfg.BatchBytes = defaultBatchBytes
	}
	if cfg.IdleInterval == 0 {
		cfg.IdleInterval = defaultIdleInterval
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.GenerateKey == nil {
		cfg.GenerateKey = func() (ed25519.PublicKey, ed25519.PrivateKey, error) {
			return ed25519.GenerateKey(rand.Reader)
		}
	}
	if cfg.Retry == nil {
		return Config{}, fmt.Errorf("%w: detection shipper requires a retry classifier", shared.ErrValidation)
	}
	if cfg.KeyValidity <= 0 || cfg.KeyValidity > 364*24*time.Hour || cfg.RotateBefore <= 0 || cfg.RotateBefore >= cfg.KeyValidity {
		return Config{}, fmt.Errorf("%w: invalid detection signing-key rotation window", shared.ErrValidation)
	}
	if cfg.BatchRecords < 1 || cfg.BatchBytes < 1 || cfg.IdleInterval <= 0 {
		return Config{}, fmt.Errorf("%w: invalid detection batch or idle limit", shared.ErrValidation)
	}
	return cfg, nil
}

// Service drains one durable detection lane.
type Service struct {
	spool     ports.DetectionSpool
	transport ports.DetectionTransport
	store     ports.DetectionStateStore
	cfg       Config
	state     ports.DetectionDeliveryState
}

// NewService loads and validates durable state before any key registration or network delivery.
func NewService(spool ports.DetectionSpool, transport ports.DetectionTransport, store ports.DetectionStateStore, cfg Config) (*Service, error) {
	if spool == nil || transport == nil || store == nil {
		return nil, fmt.Errorf("%w: detection shipper is missing a dependency", shared.ErrValidation)
	}
	normalized, err := normalizeConfig(cfg)
	if err != nil {
		return nil, err
	}
	state, ok, err := store.Load()
	if err != nil {
		return nil, fmt.Errorf("load detection delivery state: %w", err)
	}
	if !ok {
		state = initialState()
		if err := store.Save(state); err != nil {
			return nil, fmt.Errorf("initialize detection delivery state: %w", err)
		}
	}
	if err := state.Validate(); err != nil {
		return nil, fmt.Errorf("load detection delivery state: %w", err)
	}
	if state.Key != nil && state.Key.Key.AgentID != normalized.AgentID {
		return nil, fmt.Errorf("%w: local signing key belongs to agent %s, not %s", shared.ErrForbidden, state.Key.Key.AgentID, normalized.AgentID)
	}
	if state.Pending != nil && state.Pending.EngagementID != normalized.EngagementID {
		return nil, fmt.Errorf("%w: pending detection batch belongs to engagement %s, not %s",
			shared.ErrForbidden, state.Pending.EngagementID, normalized.EngagementID)
	}
	return &Service{spool: spool, transport: transport, store: store, cfg: normalized, state: state}, nil
}

// Run continuously drains detections. It retries only when the injected policy permits it and rotates
// a rejected key at most once per pending sequence.
func (s *Service) Run(ctx context.Context) error {
	var attempt uint
	var rotatedSequence uint64
	for {
		outcome, err := s.deliverOnce(ctx)
		if err == nil {
			attempt, rotatedSequence = 0, 0
			if outcome != idle {
				continue
			}
			if err := wait(ctx, s.cfg.IdleInterval); err != nil {
				return err
			}
			continue
		}
		if errors.Is(err, ErrSigningKeyRejected) {
			if s.state.Pending != nil && s.state.Pending.Manifest != nil {
				return fmt.Errorf("retaining already signed detection batch: %w", err)
			}
			sequence := s.state.NextSequence
			if rotatedSequence == sequence {
				return fmt.Errorf("detection batch sequence %d rejected after key rotation: %w", sequence, err)
			}
			if err := s.forgetRejectedKey(); err != nil {
				return err
			}
			rotatedSequence, attempt = sequence, 0
			continue
		}
		if errors.Is(err, ports.ErrDetectionPending) {
			if err := wait(ctx, s.cfg.IdleInterval); err != nil {
				return err
			}
			continue
		}
		retry, delay := s.cfg.Retry(err, attempt)
		if !retry {
			return err
		}
		attempt++
		if err := wait(ctx, delay); err != nil {
			return err
		}
	}
}

type deliveryOutcome uint8

const (
	idle deliveryOutcome = iota
	retained
	delivered
)

// DeliverOnce reports only confirmed deliveries. An empty lane or a locally retained
// unresolved record reports false without counting a delivery.
func (s *Service) DeliverOnce(ctx context.Context) (bool, error) {
	outcome, err := s.deliverOnce(ctx)
	return outcome == delivered && err == nil, err
}

func (s *Service) deliverOnce(ctx context.Context) (deliveryOutcome, error) {
	if err := ctx.Err(); err != nil {
		return idle, err
	}
	if s.state.Pending != nil {
		if s.state.Pending.EngagementID != s.cfg.EngagementID {
			return idle, fmt.Errorf("%w: pending detection batch belongs to engagement %s, not %s",
				shared.ErrForbidden, s.state.Pending.EngagementID, s.cfg.EngagementID)
		}
		acked, err := s.pendingAlreadyACKed(ctx)
		if err != nil {
			return idle, err
		}
		if acked {
			outcome := delivered
			if s.state.Pending.Manifest == nil && s.cfg.Receipts != nil {
				outcome = retained
			}
			return outcome, s.completePendingState()
		}
	}
	if s.state.Pending == nil || s.state.Pending.Manifest == nil {
		if err := s.ensureKey(ctx); err != nil {
			return idle, err
		}
	}
	records, err := s.recordsForBatch(ctx)
	if err != nil || len(records) == 0 {
		return idle, err
	}
	if records[0].SchemaVersion == 1 && s.cfg.Receipts != nil {
		records, err = s.resolveOrdinary(ctx, records)
		if err != nil {
			return idle, err
		}
		if len(records) == 0 {
			return retained, nil
		}
	}
	items, refs, itemsV2, refsV2, version, err := s.decodeRecords(records)
	if err != nil {
		return idle, err
	}
	var signed *fleetagent.AgentBatchV2
	if version == 2 {
		batch := fleetagent.AgentBatchV2{Context: "synapse-agent-detection-batch:v3", Version: 3, AgentID: s.cfg.AgentID, EngagementID: s.cfg.EngagementID,
			Sequence: s.state.NextSequence, KeyID: s.state.Key.Key.KeyID, Detections: refsV2}
		batch.Signature = fleetagent.SignBatchV2(s.state.Key.PrivateKey, batch)
		if err := batch.Validate(); err != nil {
			return idle, err
		}
		signed = &batch
	}
	if s.state.Pending != nil && s.state.Pending.Manifest != nil {
		if signed == nil || s.state.Pending.Manifest.Signature != signed.Signature {
			return idle, fmt.Errorf("%w: delivery changed after signing", ErrDeliveryState)
		}
		signed = s.state.Pending.Manifest
	} else if s.state.Pending == nil || signed != nil {
		pending := &ports.DetectionPendingBatch{EngagementID: s.cfg.EngagementID,
			Manifest: signed,
			Sequence: s.state.NextSequence, Epoch: records[0].Position.Epoch,
			Through: records[len(records)-1].Position.Sequence, EventIDs: make([]shared.ID, len(records))}
		for i := range records {
			pending.EventIDs[i] = records[i].EventID
		}
		next := s.state
		next.Pending = pending
		if err := s.persist(next); err != nil {
			return idle, fmt.Errorf("persist pending detection batch: %w", err)
		}
	}
	var sendErr error
	if version == 2 {
		transport, ok := s.transport.(ports.DetectionTransportV2)
		if !ok {
			return idle, fmt.Errorf("%w: attributed detection transport does not support v2", shared.ErrValidation)
		}
		sendErr = transport.SendDetectionBatchV2(ctx, s.cfg.Token, *signed, itemsV2)
	} else {
		batch := fleetagent.AgentBatch{AgentID: s.cfg.AgentID, EngagementID: s.state.Pending.EngagementID,
			Sequence: s.state.Pending.Sequence, KeyID: s.state.Key.Key.KeyID, Detections: refs}
		batch.Signature = fleetagent.SignBatch(s.state.Key.PrivateKey, batch)
		if err := batch.Validate(); err != nil {
			return idle, err
		}
		sendErr = s.transport.SendDetectionBatch(ctx, s.cfg.Token, batch, items)
	}
	if sendErr != nil {
		if errors.Is(sendErr, ports.ErrDetectionSigningKeyRejected) {
			return idle, fmt.Errorf("%w: %v", ErrSigningKeyRejected, sendErr)
		}
		return idle, fmt.Errorf("send detection batch: %w", sendErr)
	}
	if _, err := s.spool.Ack(ctx, ports.SpoolACK{Priority: fleetagent.PriorityP1,
		Epoch: s.state.Pending.Epoch, Through: s.state.Pending.Through}); err != nil {
		return idle, fmt.Errorf("ack delivered detection WAL: %w", err)
	}
	if err := s.completePendingState(); err != nil {
		return idle, err
	}
	return delivered, nil
}

func (s *Service) ensureKey(ctx context.Context) error {
	now := s.cfg.Now().UTC()
	if s.state.Key != nil && s.state.RegisteredKeyID == s.state.Key.Key.KeyID &&
		s.state.Key.Key.StatusAt(now) == fleetagent.KeyActive && now.Add(s.cfg.RotateBefore).Before(s.state.Key.Key.NotAfter) {
		return nil
	}
	local := s.state.Key
	if local == nil || local.Key.StatusAt(now) != fleetagent.KeyActive || !now.Add(s.cfg.RotateBefore).Before(local.Key.NotAfter) {
		pub, privateKey, err := s.cfg.GenerateKey()
		if err != nil {
			return fmt.Errorf("generate detection signing key: %w", err)
		}
		key, err := fleetagent.NewSigningKey(s.cfg.AgentID, fleetagent.PurposeDetectionBatch, pub,
			now.Add(-time.Minute), now.Add(s.cfg.KeyValidity))
		if err != nil {
			return err
		}
		local = &ports.DetectionSigningKeyState{Key: key, PrivateKey: privateKey}
	}
	proof := fleetagent.ProveKeyPossession(local.PrivateKey, local.Key)
	if err := s.transport.RegisterDetectionKey(ctx, s.cfg.Token, local.Key, proof); err != nil {
		return fmt.Errorf("register detection signing key: %w", err)
	}
	next := s.state
	next.Key = local
	next.RegisteredKeyID = local.Key.KeyID
	return s.persist(next)
}

func (s *Service) recordsForBatch(ctx context.Context) ([]ports.SpoolRecord, error) {
	priority := fleetagent.PriorityP1
	maxRecords := s.cfg.BatchRecords
	if s.state.Pending != nil && len(s.state.Pending.EventIDs) > maxRecords {
		maxRecords = len(s.state.Pending.EventIDs)
	}
	records, err := s.spool.Peek(ctx, ports.PeekSpoolRequest{MaxRecords: maxRecords, MaxBytes: s.cfg.BatchBytes, OnlyPriority: &priority})
	if err != nil {
		return nil, fmt.Errorf("peek detection WAL: %w", err)
	}
	if s.state.Pending == nil {
		if len(records) == 0 {
			return nil, nil
		}
		epoch := records[0].Position.Epoch
		schemaVersion := records[0].SchemaVersion
		end := len(records)
		for i, record := range records {
			if record.Position.Epoch != epoch || record.SchemaVersion != schemaVersion {
				end = i
				break
			}
		}
		return records[:end], nil
	}
	pending := s.state.Pending
	if len(records) < len(pending.EventIDs) {
		return nil, fmt.Errorf("%w: pending batch has %d records but WAL exposes %d", ErrDeliveryState, len(pending.EventIDs), len(records))
	}
	records = records[:len(pending.EventIDs)]
	for i, record := range records {
		if record.EventID != pending.EventIDs[i] || record.Position.Epoch != pending.Epoch ||
			(i == len(records)-1 && record.Position.Sequence != pending.Through) {
			return nil, fmt.Errorf("%w: pending membership no longer matches P1 WAL at index %d", ErrDeliveryState, i)
		}
	}
	return records, nil
}

func (s *Service) decodeRecords(records []ports.SpoolRecord) ([]fleetagent.DetectionBatchItem, []fleetagent.DetectionRef, []fleetagent.DetectionBatchItemV2, []fleetagent.DetectionRefV2, int, error) {
	items := make([]fleetagent.DetectionBatchItem, 0, len(records))
	refs := make([]fleetagent.DetectionRef, 0, len(records))
	itemsV2 := make([]fleetagent.DetectionBatchItemV2, 0, len(records))
	refsV2 := make([]fleetagent.DetectionRefV2, 0, len(records))
	seen := make(map[shared.ID]string, len(records))
	version := 0
	for _, record := range records {
		if record.Kind != ports.SpoolRecordDetection || record.Position.Priority != fleetagent.PriorityP1 {
			return nil, nil, nil, nil, 0, fmt.Errorf("%w: P1 lane contains non-detection record %s", ErrDeliveryState, record.EventID)
		}
		recordVersion := record.SchemaVersion
		if recordVersion != 1 && recordVersion != 2 {
			return nil, nil, nil, nil, 0, fmt.Errorf("%w: unsupported detection spool schema %d", ErrDeliveryState, recordVersion)
		}
		if version == 0 {
			version = recordVersion
		} else if version != recordVersion {
			return nil, nil, nil, nil, 0, fmt.Errorf("%w: a delivery batch cannot mix v1 and v2 detections", ErrDeliveryState)
		}
		if recordVersion == 2 {
			var payload fleetagent.DetectionSpoolPayload
			if err := json.Unmarshal(record.Payload, &payload); err != nil {
				return nil, nil, nil, nil, 0, fmt.Errorf("decode attributed detection %s: %w", record.EventID, err)
			}
			if err := payload.Validate(); err != nil {
				return nil, nil, nil, nil, 0, err
			}
			item := payload.Item
			if item.ID != record.EventID || item.Detection.AgentID != s.cfg.AgentID {
				return nil, nil, nil, nil, 0, fmt.Errorf("%w: attributed detection %s has inconsistent identity", ErrDeliveryState, record.EventID)
			}
			ref, err := item.Reference()
			if err != nil {
				return nil, nil, nil, nil, 0, err
			}
			attribution, err := json.Marshal(ref)
			if err != nil {
				return nil, nil, nil, nil, 0, err
			}
			if previous, duplicate := seen[record.EventID]; duplicate {
				if previous != string(attribution) {
					return nil, nil, nil, nil, 0, fmt.Errorf("%w: repeated detection id %s has different content", ErrDeliveryState, record.EventID)
				}
				continue
			}
			seen[record.EventID] = string(attribution)
			itemsV2, refsV2 = append(itemsV2, item), append(refsV2, ref)
			continue
		}
		var value detection.Detection
		if err := json.Unmarshal(record.Payload, &value); err != nil {
			return nil, nil, nil, nil, 0, fmt.Errorf("decode spooled detection %s: %w", record.EventID, err)
		}
		item := fleetagent.DetectionBatchItem{ID: record.EventID, Detection: value, AssetID: value.HostID}
		if err := item.Validate(); err != nil {
			return nil, nil, nil, nil, 0, err
		}
		if value.AgentID != s.cfg.AgentID {
			return nil, nil, nil, nil, 0, fmt.Errorf("%w: spooled detection %s belongs to agent %s, not %s", shared.ErrForbidden, record.EventID, value.AgentID, s.cfg.AgentID)
		}
		canonical, err := json.Marshal(value)
		if err != nil {
			return nil, nil, nil, nil, 0, fmt.Errorf("encode detection %s: %w", record.EventID, err)
		}
		digest := fleetagent.DetectionContentHash(canonical, item.AssetID)
		if previous, duplicate := seen[record.EventID]; duplicate {
			if previous != digest {
				return nil, nil, nil, nil, 0, fmt.Errorf("%w: repeated detection id %s has different content", ErrDeliveryState, record.EventID)
			}
			continue
		}
		seen[record.EventID] = digest
		items, refs = append(items, item), append(refs, fleetagent.DetectionRef{ID: record.EventID, ContentSHA256: digest})
	}
	return items, refs, itemsV2, refsV2, version, nil
}

func (s *Service) pendingAlreadyACKed(ctx context.Context) (bool, error) {
	stats, err := s.spool.Stats(ctx)
	if err != nil {
		return false, fmt.Errorf("read detection WAL state: %w", err)
	}
	for _, ack := range stats.EpochACKs {
		if ack.Priority == fleetagent.PriorityP1 && ack.Epoch == s.state.Pending.Epoch {
			return ack.HighestACKed >= s.state.Pending.Through, nil
		}
	}
	return false, nil
}

func (s *Service) completePendingState() error {
	next := s.state
	next.NextSequence = s.state.Pending.Sequence + 1
	next.Pending = nil
	if err := s.persist(next); err != nil {
		return fmt.Errorf("commit delivered detection batch: %w", err)
	}
	return nil
}

func (s *Service) forgetRejectedKey() error {
	next := s.state
	next.Key = nil
	next.RegisteredKeyID = ""
	if err := s.persist(next); err != nil {
		return fmt.Errorf("rotate rejected detection signing key: %w", err)
	}
	return nil
}

func (s *Service) persist(next ports.DetectionDeliveryState) error {
	if err := next.Validate(); err != nil {
		return err
	}
	if err := s.store.Save(next); err != nil {
		return err
	}
	s.state = next
	return nil
}

func wait(ctx context.Context, delay time.Duration) error {
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}
