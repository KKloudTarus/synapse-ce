package memory

import (
	"context"
	"fmt"
	"sort"
	"sync"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/correlation"
	"github.com/KKloudTarus/synapse-ce/internal/domain/detection"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

// recKey identifies a projection row by (engagement, detection id) — the SAME namespace the per-engagement
// seal uses. Keying on this (not the id alone) is what lets the same detection id in two engagements be two
// distinct rows instead of one silently overwriting the other, mirroring the Postgres PRIMARY KEY
// (tenant_id, engagement_id, id).
type recKey struct{ eng, id shared.ID }

// DetectionRecordStore is the in-memory detection-ledger projection used inline/in dev. Records are
// bucketed per tenant, so a read under one tenant can never observe another's — the same isolation the
// Postgres store gets from RLS. Within a tenant, a row is keyed by (engagement, id) to match the Postgres
// uniqueness key. It keeps deep copies so a caller mutating a returned record cannot corrupt stored state.
type DetectionRecordStore struct {
	mu        sync.Mutex
	byTenant  map[shared.ID]map[recKey]detection.Record // tenant -> (engagement, record id) -> record
	positions map[shared.ID]map[shared.ID][]correlation.SourcePosition
	now       func() time.Time
}

var _ ports.DetectionRecordStore = (*DetectionRecordStore)(nil)

// NewDetectionRecordStore constructs the store.
func NewDetectionRecordStore() *DetectionRecordStore {
	return &DetectionRecordStore{byTenant: map[shared.ID]map[recKey]detection.Record{}, positions: map[shared.ID]map[shared.ID][]correlation.SourcePosition{}, now: func() time.Time { return time.Now().UTC() }}
}

// SetClock overrides the store's clock (tests only), so expiry-on-read is deterministic.
func (s *DetectionRecordStore) SetClock(now func() time.Time) { s.now = now }

// AppendDetection stores one record, idempotent on (engagement, id), bucketed by the record's TenantID.
func (s *DetectionRecordStore) AppendDetection(ctx context.Context, r detection.Record) error {
	if err := r.Validate(); err != nil {
		return err
	}
	tenant := shared.TenantOrDefault(r.TenantID)
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.byTenant[tenant] == nil {
		s.byTenant[tenant] = map[recKey]detection.Record{}
	}
	// Idempotent on (engagement, id), matching the Postgres ON CONFLICT (tenant_id, engagement_id, id):
	// a re-delivery of the same detection in the same engagement is a no-op, while the same id in a
	// DIFFERENT engagement is a distinct row and must not overwrite the first.
	k := recKey{eng: r.EngagementID, id: r.ID}
	if _, exists := s.byTenant[tenant][k]; exists {
		return nil
	}
	s.byTenant[tenant][k] = cloneRecord(r)
	if s.positions[tenant] == nil {
		s.positions[tenant] = map[shared.ID][]correlation.SourcePosition{}
	}
	position := correlation.SourcePosition{RecordedAt: r.RecordedAt.UTC(), ID: r.ID}
	positions := s.positions[tenant][r.EngagementID]
	index := sort.Search(len(positions), func(i int) bool { return !sourceAfter(position, positions[i]) })
	positions = append(positions, correlation.SourcePosition{})
	copy(positions[index+1:], positions[index:])
	positions[index] = position
	s.positions[tenant][r.EngagementID] = positions
	return nil
}

// ListDetections returns the non-expired records for an engagement under the ctx tenant, oldest first.
func (s *DetectionRecordStore) CorrelationHighWater(ctx context.Context, engagementID shared.ID, completed correlation.SourcePosition, retentionAsOf time.Time) (correlation.SourcePosition, bool, error) {
	tenant := shared.TenantOrDefault(tenantFromCtx(ctx))
	s.mu.Lock()
	defer s.mu.Unlock()
	var high correlation.SourcePosition
	for _, r := range s.byTenant[tenant] {
		if r.EngagementID != engagementID || r.Expired(retentionAsOf) {
			continue
		}
		if r.RecordedAt.IsZero() {
			return correlation.SourcePosition{}, false, fmt.Errorf("%w: correlation source record has no recorded-at", shared.ErrValidation)
		}
		p := correlation.SourcePosition{RecordedAt: r.RecordedAt.UTC(), ID: r.ID}
		if !completed.RecordedAt.IsZero() && !sourceAfter(p, completed) {
			continue
		}
		if high.RecordedAt.IsZero() || p.RecordedAt.After(high.RecordedAt) || (p.RecordedAt.Equal(high.RecordedAt) && p.ID > high.ID) {
			high = p
		}
	}
	return high, !high.RecordedAt.IsZero(), nil
}

func (s *DetectionRecordStore) ListCorrelationSourcePage(ctx context.Context, engagementID shared.ID, after, through correlation.SourcePosition, retentionAsOf time.Time, limit int) ([]detection.Record, bool, error) {
	if limit <= 0 {
		return nil, false, fmt.Errorf("%w: invalid correlation page limit", shared.ErrValidation)
	}
	tenant := shared.TenantOrDefault(tenantFromCtx(ctx))
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []detection.Record
	for _, r := range s.byTenant[tenant] {
		if r.RecordedAt.IsZero() {
			return nil, false, fmt.Errorf("%w: correlation source record has no recorded-at", shared.ErrValidation)
		}
		p := correlation.SourcePosition{RecordedAt: r.RecordedAt.UTC(), ID: r.ID}
		if r.EngagementID != engagementID || r.Expired(retentionAsOf) || !sourceAfter(p, after) || sourceAfter(p, through) {
			continue
		}
		out = append(out, cloneRecord(r))
	}
	sort.Slice(out, func(i, j int) bool {
		return sourceAfter(correlation.SourcePosition{RecordedAt: out[j].RecordedAt, ID: out[j].ID}, correlation.SourcePosition{RecordedAt: out[i].RecordedAt, ID: out[i].ID})
	})
	more := len(out) > limit
	if more {
		out = out[:limit]
	}
	return out, more, nil
}

func sourceAfter(p, cursor correlation.SourcePosition) bool {
	if cursor.RecordedAt.IsZero() {
		return true
	}
	return p.RecordedAt.After(cursor.RecordedAt) || (p.RecordedAt.Equal(cursor.RecordedAt) && p.ID > cursor.ID)
}

func (s *DetectionRecordStore) ListDetections(ctx context.Context, engagementID shared.ID) ([]detection.Record, error) {
	tenant := shared.TenantOrDefault(tenantFromCtx(ctx))
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	var out []detection.Record
	for _, r := range s.byTenant[tenant] {
		// Hide expired rows, mirroring the Postgres store's `expires_at IS NULL OR expires_at > now()`
		// predicate, so both backends return the same non-expired projection.
		if r.EngagementID == engagementID && !r.Expired(now) {
			out = append(out, cloneRecord(r))
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].RecordedAt.Equal(out[j].RecordedAt) {
			return out[i].ID < out[j].ID
		}
		return out[i].RecordedAt.Before(out[j].RecordedAt)
	})
	return out, nil
}

// ClassCountsByAsset counts the non-expired detections observed on an asset at or after a cutoff,
// grouped by telemetry class, under the ctx tenant. It feeds the behavior baseline's runtime-anomaly
// features (#822): the network / privilege / file per-class rates the process snapshot cannot carry.
func (s *DetectionRecordStore) ClassCountsByAsset(ctx context.Context, assetID shared.ID, since time.Time) (map[detection.Class]int, error) {
	tenant := shared.TenantOrDefault(tenantFromCtx(ctx))
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	counts := map[detection.Class]int{}
	for _, r := range s.byTenant[tenant] {
		if r.AssetID == assetID && !r.Expired(now) && !r.RecordedAt.Before(since) {
			counts[r.Detection.Class]++
		}
	}
	return counts, nil
}

// HasDetection reports whether a record with this id already exists in the given engagement under the ctx tenant, so ingest can
// skip an already-sealed detection on a retry (idempotent resume) rather than sealing it twice.
func (s *DetectionRecordStore) HasDetection(ctx context.Context, engagementID, id shared.ID) (bool, error) {
	tenant := shared.TenantOrDefault(tenantFromCtx(ctx))
	s.mu.Lock()
	defer s.mu.Unlock()
	_, ok := s.byTenant[tenant][recKey{eng: engagementID, id: id}]
	return ok, nil
}

// LastBatchSequence returns the highest batch sequence recorded for an agent under the ctx tenant.
func (s *DetectionRecordStore) LastBatchSequence(ctx context.Context, agentID shared.ID) (uint64, error) {
	tenant := shared.TenantOrDefault(tenantFromCtx(ctx))
	s.mu.Lock()
	defer s.mu.Unlock()
	var highest uint64
	for _, r := range s.byTenant[tenant] {
		if r.AgentID == agentID && r.BatchSeq > highest {
			highest = r.BatchSeq
		}
	}
	return highest, nil
}

// ListExpiredDetections returns eligible record ids without mutating the projection.
func (s *DetectionRecordStore) ListExpiredDetections(ctx context.Context, engagementID shared.ID, cutoff time.Time) ([]shared.ID, error) {
	tenant := shared.TenantOrDefault(tenantFromCtx(ctx))
	s.mu.Lock()
	defer s.mu.Unlock()
	var expired []shared.ID
	for _, r := range s.byTenant[tenant] {
		if r.EngagementID == engagementID && r.Expired(cutoff) {
			expired = append(expired, r.ID)
		}
	}
	sort.Slice(expired, func(i, j int) bool { return expired[i] < expired[j] })
	return expired, nil
}

// DeleteDetection removes one exact projection row. Repeating a successful deletion is a no-op.
func (s *DetectionRecordStore) DeleteDetection(ctx context.Context, engagementID, detectionID shared.ID) (bool, error) {
	tenant := shared.TenantOrDefault(tenantFromCtx(ctx))
	s.mu.Lock()
	defer s.mu.Unlock()
	key := recKey{eng: engagementID, id: detectionID}
	if _, exists := s.byTenant[tenant][key]; !exists {
		return false, nil
	}
	record := s.byTenant[tenant][key]
	delete(s.byTenant[tenant], key)
	position := correlation.SourcePosition{RecordedAt: record.RecordedAt.UTC(), ID: record.ID}
	positions := s.positions[tenant][engagementID]
	index := sort.Search(len(positions), func(i int) bool { return !sourceAfter(position, positions[i]) })
	if index < len(positions) && positions[index] == position {
		copy(positions[index:], positions[index+1:])
		s.positions[tenant][engagementID] = positions[:len(positions)-1]
	}
	return true, nil
}

func cloneRecord(r detection.Record) detection.Record {
	cp := r
	cp.Detection.Evidence = append([]detection.Event(nil), r.Detection.Evidence...)
	return cp
}

// tenantFromCtx resolves the tenant for a read; a missing tenant maps to the default bucket (the same
// default the write path uses), keeping reads and writes consistent in the in-memory twin.
func tenantFromCtx(ctx context.Context) shared.ID {
	if t, ok := shared.TenantFrom(ctx); ok {
		return t
	}
	return ""
}
