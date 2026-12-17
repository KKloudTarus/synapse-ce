package memory

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"sync"

	"github.com/KKloudTarus/synapse-ce/internal/domain/assessmentsnapshot"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

type AssessmentSnapshotRepository struct {
	mu       sync.RWMutex
	byID     map[shared.ID]map[shared.ID]*assessmentsnapshot.Snapshot
	requests map[shared.ID]map[shared.ID]map[string]shared.ID
	defaults map[shared.ID]map[shared.ID]ports.AssessmentSnapshotDefault
	counters map[shared.ID]map[shared.ID]int
	baseline map[shared.ID]map[shared.ID]shared.ID
	pending  map[shared.ID]snapshotCheckpoint
}

// The existing rollback copy remains the committed view for every other reader.
type snapshotCheckpoint struct {
	owner    *tenantTransaction
	byID     map[shared.ID]*assessmentsnapshot.Snapshot
	requests map[shared.ID]map[string]shared.ID
	defaults map[shared.ID]ports.AssessmentSnapshotDefault
	baseline map[shared.ID]shared.ID
}

func NewAssessmentSnapshotRepository() *AssessmentSnapshotRepository {
	return &AssessmentSnapshotRepository{
		byID:     map[shared.ID]map[shared.ID]*assessmentsnapshot.Snapshot{},
		requests: map[shared.ID]map[shared.ID]map[string]shared.ID{},
		defaults: map[shared.ID]map[shared.ID]ports.AssessmentSnapshotDefault{},
		counters: map[shared.ID]map[shared.ID]int{},
		baseline: map[shared.ID]map[shared.ID]shared.ID{},
		pending:  map[shared.ID]snapshotCheckpoint{},
	}
}

var _ ports.AssessmentSnapshotRepository = (*AssessmentSnapshotRepository)(nil)

// Callers hold mu. Only the transaction that owns a checkpoint sees pending writes.
func (repository *AssessmentSnapshotRepository) view(ctx context.Context, tenantID shared.ID) snapshotCheckpoint {
	if saved, ok := repository.pending[tenantID]; ok && saved.owner != ctx.Value(tenantTransactionKey{}) {
		return saved
	}
	return snapshotCheckpoint{
		byID: repository.byID[tenantID], requests: repository.requests[tenantID],
		defaults: repository.defaults[tenantID], baseline: repository.baseline[tenantID],
	}
}

func (repository *AssessmentSnapshotRepository) checkWriter(ctx context.Context, tenantID shared.ID) error {
	tx, _ := ctx.Value(tenantTransactionKey{}).(*tenantTransaction)
	if tx != nil && tx.tenantID != tenantID {
		return fmt.Errorf("%w: snapshot transaction tenant mismatch", shared.ErrValidation)
	}
	if saved, ok := repository.pending[tenantID]; ok && saved.owner != tx {
		return fmt.Errorf("%w: snapshot transaction in progress", shared.ErrConflict)
	}
	return nil
}

func (repository *AssessmentSnapshotRepository) CreateFinalizedCAS(ctx context.Context, snapshot *assessmentsnapshot.Snapshot, expectedDefaultVersion int64) (*assessmentsnapshot.Snapshot, bool, error) {
	return repository.CreateMemberSnapshotCAS(ctx, snapshot, expectedDefaultVersion, "")
}

func (repository *AssessmentSnapshotRepository) CreateMemberSnapshotCAS(ctx context.Context, snapshot *assessmentsnapshot.Snapshot, expectedDefaultVersion int64, predecessorID shared.ID) (*assessmentsnapshot.Snapshot, bool, error) {
	if snapshot == nil {
		return nil, false, fmt.Errorf("%w: assessment snapshot is required", shared.ErrValidation)
	}
	if err := snapshot.Validate(); err != nil {
		return nil, false, err
	}
	tenantID := shared.TenantOrDefault(snapshot.TenantID)
	repository.mu.Lock()
	defer repository.mu.Unlock()
	if err := repository.checkWriter(ctx, tenantID); err != nil {
		return nil, false, err
	}

	if tenantRequests := repository.requests[tenantID]; tenantRequests != nil {
		if assessmentRequests := tenantRequests[snapshot.AssessmentID]; assessmentRequests != nil {
			if existingID, ok := assessmentRequests[snapshot.RequestKey]; ok {
				existing := repository.byID[tenantID][existingID]
				if existing.RequestHash != snapshot.RequestHash {
					return nil, false, fmt.Errorf("%w: snapshot request key was reused with different content", shared.ErrConflict)
				}
				return cloneAssessmentSnapshot(existing), false, nil
			}
		}
	}

	current, hasDefault := repository.defaults[tenantID][snapshot.AssessmentID]
	if (!hasDefault && expectedDefaultVersion != 0) || (hasDefault && current.Version != expectedDefaultVersion) {
		return nil, false, fmt.Errorf("%w: assessment snapshot default version mismatch", shared.ErrConflict)
	}
	if repository.byID[tenantID] != nil {
		if _, exists := repository.byID[tenantID][snapshot.ID]; exists {
			return nil, false, fmt.Errorf("%w: assessment snapshot %q already exists", shared.ErrConflict, snapshot.ID)
		}
	}
	repository.registerRollback(ctx)

	if repository.counters[tenantID] == nil {
		repository.counters[tenantID] = map[shared.ID]int{}
	}
	next := repository.counters[tenantID][snapshot.AssessmentID] + 1
	repository.counters[tenantID][snapshot.AssessmentID] = next
	stored := cloneAssessmentSnapshot(snapshot)
	stored.SnapshotNumber = next

	if repository.byID[tenantID] == nil {
		repository.byID[tenantID] = map[shared.ID]*assessmentsnapshot.Snapshot{}
	}
	if hasDefault {
		previous := repository.byID[tenantID][current.SnapshotID]
		if previous == nil {
			return nil, false, fmt.Errorf("%w: current default snapshot is missing", shared.ErrConflict)
		}
		if err := previous.Supersede(stored.FinalizedBy, *stored.FinalizedAt); err != nil {
			return nil, false, err
		}
	}
	repository.byID[tenantID][stored.ID] = stored
	if repository.requests[tenantID] == nil {
		repository.requests[tenantID] = map[shared.ID]map[string]shared.ID{}
	}
	if repository.requests[tenantID][stored.AssessmentID] == nil {
		repository.requests[tenantID][stored.AssessmentID] = map[string]shared.ID{}
	}
	repository.requests[tenantID][stored.AssessmentID][stored.RequestKey] = stored.ID
	if repository.defaults[tenantID] == nil {
		repository.defaults[tenantID] = map[shared.ID]ports.AssessmentSnapshotDefault{}
		repository.baseline[tenantID] = map[shared.ID]shared.ID{}
	}
	pointer := ports.AssessmentSnapshotDefault{
		TenantID: tenantID, AssessmentID: stored.AssessmentID, SnapshotID: stored.ID,
		Version: current.Version + 1, UpdatedAt: *stored.FinalizedAt, UpdatedBy: stored.FinalizedBy,
	}
	stored.DefaultVersion = pointer.Version
	repository.defaults[tenantID][stored.AssessmentID] = pointer
	repository.baseline[tenantID][stored.ID] = repository.defaults[tenantID][predecessorID].SnapshotID
	return cloneAssessmentSnapshot(stored), true, nil
}

func (repository *AssessmentSnapshotRepository) CreateLegacyProjection(ctx context.Context, snapshot *assessmentsnapshot.Snapshot) (*assessmentsnapshot.Snapshot, bool, error) {
	if snapshot == nil || snapshot.Provenance != assessmentsnapshot.ProvenanceLegacy {
		return nil, false, fmt.Errorf("%w: legacy assessment snapshot is required", shared.ErrValidation)
	}
	if err := snapshot.Validate(); err != nil {
		return nil, false, err
	}
	tenantID := shared.TenantOrDefault(snapshot.TenantID)
	repository.mu.Lock()
	defer repository.mu.Unlock()
	if err := repository.checkWriter(ctx, tenantID); err != nil {
		return nil, false, err
	}

	if tenantRequests := repository.requests[tenantID]; tenantRequests != nil {
		if assessmentRequests := tenantRequests[snapshot.AssessmentID]; assessmentRequests != nil {
			if existingID, ok := assessmentRequests[snapshot.RequestKey]; ok {
				existing := repository.byID[tenantID][existingID]
				if existing.RequestHash != snapshot.RequestHash {
					return nil, false, fmt.Errorf("%w: snapshot request key was reused with different content", shared.ErrConflict)
				}
				return cloneAssessmentSnapshot(existing), false, nil
			}
		}
	}
	if repository.byID[tenantID] != nil {
		if _, exists := repository.byID[tenantID][snapshot.ID]; exists {
			return nil, false, fmt.Errorf("%w: assessment snapshot %q already exists", shared.ErrConflict, snapshot.ID)
		}
	}
	repository.registerRollback(ctx)
	if repository.counters[tenantID] == nil {
		repository.counters[tenantID] = map[shared.ID]int{}
	}
	next := repository.counters[tenantID][snapshot.AssessmentID] + 1
	repository.counters[tenantID][snapshot.AssessmentID] = next
	stored := cloneAssessmentSnapshot(snapshot)
	stored.SnapshotNumber = next
	if repository.byID[tenantID] == nil {
		repository.byID[tenantID] = map[shared.ID]*assessmentsnapshot.Snapshot{}
	}
	repository.byID[tenantID][stored.ID] = stored
	if repository.requests[tenantID] == nil {
		repository.requests[tenantID] = map[shared.ID]map[string]shared.ID{}
	}
	if repository.requests[tenantID][stored.AssessmentID] == nil {
		repository.requests[tenantID][stored.AssessmentID] = map[string]shared.ID{}
	}
	repository.requests[tenantID][stored.AssessmentID][stored.RequestKey] = stored.ID
	return cloneAssessmentSnapshot(stored), true, nil
}

func (repository *AssessmentSnapshotRepository) Get(ctx context.Context, tenantID, snapshotID shared.ID) (*assessmentsnapshot.Snapshot, error) {
	tenantID = shared.TenantOrDefault(tenantID)
	repository.mu.RLock()
	defer repository.mu.RUnlock()
	view := repository.view(ctx, tenantID)
	snapshot := view.byID[snapshotID]
	if snapshot == nil {
		return nil, fmt.Errorf("assessment snapshot %s: %w", snapshotID, shared.ErrNotFound)
	}
	return cloneAssessmentSnapshot(snapshot), nil
}

func (repository *AssessmentSnapshotRepository) GetByRequestKey(ctx context.Context, tenantID, assessmentID shared.ID, requestKey string) (*assessmentsnapshot.Snapshot, error) {
	tenantID = shared.TenantOrDefault(tenantID)
	repository.mu.RLock()
	defer repository.mu.RUnlock()
	view := repository.view(ctx, tenantID)
	id, ok := view.requests[assessmentID][strings.TrimSpace(requestKey)]
	if !ok {
		return nil, shared.ErrNotFound
	}
	return cloneAssessmentSnapshot(view.byID[id]), nil
}

func (repository *AssessmentSnapshotRepository) GetDefaultBeforeSnapshot(ctx context.Context, tenantID, _, snapshotID shared.ID) (shared.ID, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	tenantID = shared.TenantOrDefault(tenantID)
	repository.mu.RLock()
	defer repository.mu.RUnlock()
	view := repository.view(ctx, tenantID)
	baseline, ok := view.baseline[snapshotID]
	if !ok {
		return "", shared.ErrNotFound
	}
	return baseline, nil
}

func (repository *AssessmentSnapshotRepository) GetPredecessorSnapshotID(ctx context.Context, tenantID, assessmentID shared.ID, beforeNumber int, defaultVersion int64) (shared.ID, error) {
	tenantID = shared.TenantOrDefault(tenantID)
	repository.mu.RLock()
	defer repository.mu.RUnlock()
	view := repository.view(ctx, tenantID)
	for _, id := range view.requests[assessmentID] {
		snapshot := view.byID[id]
		if snapshot.SnapshotNumber < beforeNumber && snapshot.DefaultVersion > 0 && snapshot.DefaultVersion == defaultVersion {
			return id, nil
		}
	}
	return "", shared.ErrNotFound
}

func (repository *AssessmentSnapshotRepository) GetDefault(ctx context.Context, tenantID, assessmentID shared.ID) (*assessmentsnapshot.Snapshot, ports.AssessmentSnapshotDefault, error) {
	tenantID = shared.TenantOrDefault(tenantID)
	repository.mu.RLock()
	defer repository.mu.RUnlock()
	view := repository.view(ctx, tenantID)
	pointer, ok := view.defaults[assessmentID]
	if !ok {
		return nil, ports.AssessmentSnapshotDefault{}, shared.ErrNotFound
	}
	snapshot := view.byID[pointer.SnapshotID]
	if snapshot == nil {
		return nil, ports.AssessmentSnapshotDefault{}, fmt.Errorf("default assessment snapshot: %w", shared.ErrNotFound)
	}
	return cloneAssessmentSnapshot(snapshot), pointer, nil
}

func (repository *AssessmentSnapshotRepository) ListByAssessment(ctx context.Context, tenantID, assessmentID shared.ID) ([]assessmentsnapshot.Snapshot, error) {
	page, err := repository.ListAssessmentSnapshots(ctx, ports.AssessmentSnapshotListQuery{TenantID: tenantID, AssessmentID: assessmentID, Limit: 100})
	return page.Items, err
}

func (repository *AssessmentSnapshotRepository) ListAssessmentSnapshots(ctx context.Context, query ports.AssessmentSnapshotListQuery) (ports.AssessmentSnapshotPage, error) {
	if query.Limit < 1 || query.Limit > 100 || query.AfterSnapshotNumber < 0 {
		return ports.AssessmentSnapshotPage{}, fmt.Errorf("%w: assessment snapshot page is invalid", shared.ErrValidation)
	}
	tenantID, assessmentID := shared.TenantOrDefault(query.TenantID), query.AssessmentID
	repository.mu.RLock()
	defer repository.mu.RUnlock()
	view := repository.view(ctx, tenantID)
	var out []assessmentsnapshot.Snapshot
	for _, snapshot := range view.byID {
		if snapshot.AssessmentID == assessmentID && snapshot.SnapshotNumber > query.AfterSnapshotNumber {
			out = append(out, *cloneAssessmentSnapshot(snapshot))
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].SnapshotNumber < out[j].SnapshotNumber })
	page := ports.AssessmentSnapshotPage{Items: out}
	if len(page.Items) > query.Limit {
		page.Items, page.HasMore = page.Items[:query.Limit], true
	}
	return page, nil
}

func cloneAssessmentSnapshot(snapshot *assessmentsnapshot.Snapshot) *assessmentsnapshot.Snapshot {
	if snapshot == nil {
		return nil
	}
	copySnapshot := *snapshot
	copySnapshot.RunReferences = append([]assessmentsnapshot.RunReference(nil), snapshot.RunReferences...)
	for index := range copySnapshot.RunReferences {
		copySnapshot.RunReferences[index].LaneReferences = append([]assessmentsnapshot.LaneReference(nil), snapshot.RunReferences[index].LaneReferences...)
	}
	copySnapshot.Dimensions = append([]assessmentsnapshot.Dimension(nil), snapshot.Dimensions...)
	for index := range copySnapshot.Dimensions {
		copySnapshot.Dimensions[index].IncludedScope = cloneSnapshotStrings(snapshot.Dimensions[index].IncludedScope)
		copySnapshot.Dimensions[index].ExcludedScope = cloneSnapshotStrings(snapshot.Dimensions[index].ExcludedScope)
		copySnapshot.Dimensions[index].Versions = append([]assessmentsnapshot.Version(nil), snapshot.Dimensions[index].Versions...)
	}
	if snapshot.FinalizedAt != nil {
		value := *snapshot.FinalizedAt
		copySnapshot.FinalizedAt = &value
	}
	if snapshot.SupersededAt != nil {
		value := *snapshot.SupersededAt
		copySnapshot.SupersededAt = &value
	}
	return &copySnapshot
}

func cloneSnapshotStrings(values []string) []string {
	if values == nil {
		return nil
	}
	cloned := make([]string, len(values))
	copy(cloned, values)
	return cloned
}

func (repository *AssessmentSnapshotRepository) registerRollback(ctx context.Context) {
	registerTenantCheckpoint(ctx, repository, func(tenantID shared.ID) func() {
		snapshots := cloneMapValues(repository.byID[tenantID], cloneAssessmentSnapshot)
		requests := cloneMapValues(repository.requests[tenantID], func(items map[string]shared.ID) map[string]shared.ID {
			return cloneMapValues(items, func(id shared.ID) shared.ID { return id })
		})
		defaults := cloneMapValues(repository.defaults[tenantID], func(pointer ports.AssessmentSnapshotDefault) ports.AssessmentSnapshotDefault { return pointer })
		baseline := cloneMapValues(repository.baseline[tenantID], func(id shared.ID) shared.ID { return id })
		counters := cloneMapValues(repository.counters[tenantID], func(count int) int { return count })
		tx, _ := ctx.Value(tenantTransactionKey{}).(*tenantTransaction)
		repository.pending[tenantID] = snapshotCheckpoint{owner: tx, byID: snapshots, requests: requests, defaults: defaults, baseline: baseline}
		registerTenantCommit(ctx, func() {
			repository.mu.Lock()
			defer repository.mu.Unlock()
			delete(repository.pending, tenantID)
		})
		return func() {
			repository.mu.Lock()
			defer repository.mu.Unlock()
			delete(repository.pending, tenantID)
			repository.baseline[tenantID] = baseline
			repository.byID[tenantID], repository.requests[tenantID], repository.defaults[tenantID], repository.counters[tenantID] = snapshots, requests, defaults, counters
		}
	})
}
