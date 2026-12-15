package memory

import (
	"context"
	"fmt"
	"maps"
	"slices"
	"sort"
	"sync"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/detection"
	"github.com/KKloudTarus/synapse-ce/internal/domain/sensorstate"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

type CoverageWindowStore struct {
	mu    sync.Mutex
	rows  map[shared.ID]map[string]sensorstate.CoverageWindow
	hosts map[coverageHostKey]*coverageHost
}

type coverageHostKey struct{ tenant, host shared.ID }
type coverageSeries struct {
	agent, asset shared.ID
	interval     time.Duration
}
type coverageSlot struct {
	coverageSeries
	start time.Time
}
type carryKey struct {
	report   shared.ID
	interval time.Duration
}

// The host gate protects the cursor and interval indexes. The store mutex
// protects the published revisions across hosts and is never held over I/O.
type coverageHost struct {
	gate     chan struct{}
	starts   map[coverageSeries][]time.Time
	latest   map[coverageSlot]time.Time
	progress map[carryKey]ports.CoverageCarryProgress
}

type coverageComposition struct {
	store    *CoverageWindowStore
	key      coverageHostKey
	host     *coverageHost
	pending  map[string]sensorstate.CoverageWindow
	latest   map[coverageSlot]time.Time
	progress map[carryKey]ports.CoverageCarryProgress
}

var _ ports.CoverageWindowStore = (*CoverageWindowStore)(nil)
var _ ports.CoverageComposition = (*coverageComposition)(nil)

func NewCoverageWindowStore() *CoverageWindowStore {
	return &CoverageWindowStore{
		rows:  map[shared.ID]map[string]sensorstate.CoverageWindow{},
		hosts: map[coverageHostKey]*coverageHost{},
	}
}

func (s *CoverageWindowStore) WithCoverageHost(ctx context.Context, hostID shared.ID, fn func(context.Context, ports.CoverageComposition) error) error {
	tenant, err := requireTelemetryTenant(ctx)
	if err != nil {
		return err
	}
	if hostID.IsZero() || fn == nil {
		return shared.ErrValidation
	}
	key := coverageHostKey{tenant, hostID}
	s.mu.Lock()
	host := s.hosts[key]
	if host == nil {
		host = &coverageHost{
			gate: make(chan struct{}, 1), starts: make(map[coverageSeries][]time.Time),
			latest: make(map[coverageSlot]time.Time), progress: make(map[carryKey]ports.CoverageCarryProgress),
		}
		s.hosts[key] = host
	}
	s.mu.Unlock()
	select {
	case host.gate <- struct{}{}:
		defer func() { <-host.gate }()
	case <-ctx.Done():
		return ctx.Err()
	}
	tx := &coverageComposition{
		store: s, key: key, host: host, pending: make(map[string]sensorstate.CoverageWindow),
		latest: make(map[coverageSlot]time.Time),
	}
	if err := fn(ctx, tx); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.rows[tenant] == nil {
		s.rows[tenant] = make(map[string]sensorstate.CoverageWindow)
	}
	maps.Copy(s.rows[tenant], tx.pending)
	for slot, created := range tx.latest {
		if _, ok := host.latest[slot]; !ok && slot.start.Equal(slot.start.Truncate(slot.interval)) {
			starts := host.starts[slot.coverageSeries]
			i, _ := slices.BinarySearchFunc(starts, slot.start, time.Time.Compare)
			host.starts[slot.coverageSeries] = slices.Insert(starts, i, slot.start)
		}
		host.latest[slot] = created
	}
	maps.Copy(host.progress, tx.progress)
	return nil
}

func slotForCoverage(w sensorstate.CoverageWindow) coverageSlot {
	return coverageSlot{coverageSeries{w.AgentID, w.AssetID, w.Until.Sub(w.Since)}, w.Since.UTC()}
}

func (s *CoverageWindowStore) AppendCoverageWindow(ctx context.Context, window sensorstate.CoverageWindow) (sensorstate.CoverageWindow, error) {
	var stored sensorstate.CoverageWindow
	err := s.WithCoverageHost(ctx, window.HostID, func(ctx context.Context, tx ports.CoverageComposition) error {
		var err error
		stored, err = tx.AppendCoverageWindow(ctx, window)
		return err
	})
	if err != nil {
		return sensorstate.CoverageWindow{}, err
	}
	return stored, nil
}

func (tx *coverageComposition) AppendCoverageWindow(ctx context.Context, window sensorstate.CoverageWindow) (sensorstate.CoverageWindow, error) {
	window = normalizeMemoryCoverageWindow(window)
	if err := window.Validate(); err != nil {
		return sensorstate.CoverageWindow{}, err
	}
	if window.HostID != tx.key.host {
		return sensorstate.CoverageWindow{}, shared.ErrValidation
	}
	tx.store.mu.Lock()
	current, exists := tx.store.rows[tx.key.tenant][window.Revision]
	tx.store.mu.Unlock()
	if !exists {
		current, exists = tx.pending[window.Revision]
	}
	if exists {
		if !sameCoverageWindowFacts(current, window) {
			return sensorstate.CoverageWindow{}, fmt.Errorf("%w: coverage revision is already committed to different facts", shared.ErrConflict)
		}
		return cloneCoverageWindow(current), nil
	}
	slot := slotForCoverage(window)
	latest, ok := tx.latest[slot]
	if !ok {
		latest, ok = tx.host.latest[slot]
	}
	if ok && !window.CreatedAt.After(latest) {
		window.CreatedAt = latest.Add(time.Microsecond)
	}
	tx.latest[slot] = window.CreatedAt
	tx.pending[window.Revision] = cloneCoverageWindow(window)
	return cloneCoverageWindow(window), nil
}

func (tx *coverageComposition) ListCoverageSuccessors(ctx context.Context, agentID, assetID shared.ID, after time.Time, interval time.Duration, limit int) ([]time.Time, error) {
	if agentID.IsZero() || assetID.IsZero() || after.IsZero() || interval <= 0 || limit <= 0 || limit > ports.MaxCoverageWindowLimit+1 {
		return nil, shared.ErrValidation
	}
	starts := tx.host.starts[coverageSeries{agentID, assetID, interval}]
	i := sort.Search(len(starts), func(i int) bool { return starts[i].After(after) })
	return slices.Clone(starts[i:min(i+limit, len(starts))]), ctx.Err()
}

func (tx *coverageComposition) CoverageCarryProgress(ctx context.Context, reportID shared.ID, interval time.Duration) (ports.CoverageCarryProgress, error) {
	key := carryKey{reportID, interval}
	if progress, ok := tx.progress[key]; ok {
		return progress, ctx.Err()
	}
	return tx.host.progress[key], ctx.Err()
}

func (tx *coverageComposition) SaveCoverageCarryProgress(ctx context.Context, reportID shared.ID, interval time.Duration, progress ports.CoverageCarryProgress) error {
	if reportID.IsZero() || interval <= 0 || progress.Through.IsZero() {
		return shared.ErrValidation
	}
	if tx.progress == nil {
		tx.progress = make(map[carryKey]ports.CoverageCarryProgress)
	}
	tx.progress[carryKey{reportID, interval}] = progress
	return ctx.Err()
}

var _ ports.BoundedCoverageWindowReader = (*CoverageWindowStore)(nil)

func (s *CoverageWindowStore) ListCoverageWindowsBounded(ctx context.Context, q ports.CoverageWindowQuery, limit int) ([]sensorstate.CoverageWindow, error) {
	if limit <= 0 || limit > ports.MaxCoverageWindowLimit+1 {
		return nil, shared.ErrValidation
	}
	q.Limit = 0
	return s.listCoverageWindows(ctx, q, limit)
}

func (s *CoverageWindowStore) ListCoverageWindows(ctx context.Context, q ports.CoverageWindowQuery) ([]sensorstate.CoverageWindow, error) {
	return s.listCoverageWindows(ctx, q, q.EffectiveLimit())
}

func (s *CoverageWindowStore) listCoverageWindows(ctx context.Context, q ports.CoverageWindowQuery, limit int) ([]sensorstate.CoverageWindow, error) {
	if !q.Valid() {
		return nil, fmt.Errorf("%w: coverage window query has invalid interval or limit", shared.ErrValidation)
	}
	tenant, err := requireTelemetryTenant(ctx)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]sensorstate.CoverageWindow, 0)
	for _, window := range s.rows[tenant] {
		if (!q.AgentID.IsZero() && window.AgentID != q.AgentID) ||
			(!q.AssetID.IsZero() && window.AssetID != q.AssetID) ||
			(!q.HostID.IsZero() && window.HostID != q.HostID) ||
			(!q.Since.IsZero() && !window.Until.After(q.Since.UTC())) ||
			(!q.Until.IsZero() && !window.Since.Before(q.Until.UTC())) {
			continue
		}
		out = append(out, cloneCoverageWindow(window))
	}
	sort.Slice(out, func(i, j int) bool {
		if !out[i].Since.Equal(out[j].Since) {
			return out[i].Since.After(out[j].Since)
		}
		if !out[i].Until.Equal(out[j].Until) {
			return out[i].Until.After(out[j].Until)
		}
		if !out[i].CreatedAt.Equal(out[j].CreatedAt) {
			return out[i].CreatedAt.After(out[j].CreatedAt)
		}
		return out[i].Revision > out[j].Revision
	})
	if len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

func normalizeMemoryCoverageWindow(window sensorstate.CoverageWindow) sensorstate.CoverageWindow {
	window.CreatedAt = window.CreatedAt.UTC().Truncate(time.Microsecond)
	return window
}

func sameCoverageWindowFacts(a, b sensorstate.CoverageWindow) bool {
	return a.AssetID == b.AssetID && a.AgentID == b.AgentID && a.HostID == b.HostID &&
		a.Since.Equal(b.Since) && a.Until.Equal(b.Until) && a.InputDigest == b.InputDigest &&
		a.Revision == b.Revision && a.SampledCount == b.SampledCount &&
		a.TruncatedCount == b.TruncatedCount && a.DroppedCount == b.DroppedCount &&
		a.GapCount == b.GapCount && a.BatchCount == b.BatchCount &&
		sameCoverageStates(a.States, b.States) && sameCoverageVector(a, b)
}

func sameCoverageStates(a, b []detection.ClassCoverage) bool {
	if len(a) != len(b) {
		return false
	}
	left := append([]detection.ClassCoverage(nil), a...)
	right := append([]detection.ClassCoverage(nil), b...)
	sortCoverageStates := func(states []detection.ClassCoverage) {
		sort.Slice(states, func(i, j int) bool {
			if states[i].Class != states[j].Class {
				return states[i].Class < states[j].Class
			}
			if !states[i].Since.Equal(states[j].Since) {
				return states[i].Since.Before(states[j].Since)
			}
			if states[i].State != states[j].State {
				return states[i].State < states[j].State
			}
			return states[i].Reason < states[j].Reason
		})
	}
	sortCoverageStates(left)
	sortCoverageStates(right)
	for i := range left {
		if left[i] != right[i] {
			return false
		}
	}
	return true
}

func sameCoverageVector(a, b sensorstate.CoverageWindow) bool {
	if a.Vector.Process != b.Vector.Process || a.Vector.Network != b.Vector.Network ||
		a.Vector.File != b.Vector.File || a.Vector.Privilege != b.Vector.Privilege ||
		len(a.Vector.Reasons) != len(b.Vector.Reasons) {
		return false
	}
	for i := range a.Vector.Reasons {
		if a.Vector.Reasons[i] != b.Vector.Reasons[i] {
			return false
		}
	}
	return true
}

func cloneCoverageWindow(window sensorstate.CoverageWindow) sensorstate.CoverageWindow {
	window.States = append([]detection.ClassCoverage(nil), window.States...)
	window.Vector.Reasons = append([]string(nil), window.Vector.Reasons...)
	return window
}
