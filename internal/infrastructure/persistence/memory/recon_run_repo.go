package memory

import (
	"context"
	"fmt"
	"sort"
	"sync"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/recon"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

// ReconRunRepository is an in-memory ports.ReconRunStore for dev/tests.
type ReconRunRepository struct {
	mu         sync.Mutex
	byID       map[shared.ID]recon.Run
	tenantByID map[shared.ID]shared.ID
}

// NewReconRunRepository returns an empty in-memory recon-run store.
func NewReconRunRepository() *ReconRunRepository {
	return &ReconRunRepository{byID: map[shared.ID]recon.Run{}, tenantByID: map[shared.ID]shared.ID{}}
}

var _ ports.ReconRunStore = (*ReconRunRepository)(nil)

// reconTenant is the tenant a call acts for: the bound tenant, or the default tenant for an
// unbound dev or test caller (the PostgreSQL store refuses an unbound call instead).
func reconTenant(ctx context.Context) shared.ID {
	if bound, ok := shared.TenantFrom(ctx); ok {
		return bound
	}
	return shared.DefaultTenant
}

// Save upserts a run. A run already terminal is left unchanged, and an id stored for another
// tenant or engagement is refused without changing it, as the PostgreSQL store does.
func (r *ReconRunRepository) Save(ctx context.Context, run recon.Run) error {
	if !run.ValidOutcomeCounts() {
		return fmt.Errorf("%w: inconsistent recon run result counts", shared.ErrValidation)
	}
	tenantID := reconTenant(ctx)
	r.mu.Lock()
	defer r.mu.Unlock()
	if storedTenant, exists := r.tenantByID[run.ID]; exists && storedTenant != tenantID {
		return fmt.Errorf("recon run %s: %w", run.ID, shared.ErrNotFound)
	}
	if stored, exists := r.byID[run.ID]; exists && stored.EngagementID != run.EngagementID {
		return fmt.Errorf("%w: recon run engagement does not match stored run", shared.ErrValidation)
	}
	if stored, exists := r.byID[run.ID]; exists && stored.Status.Terminal() {
		return nil // a terminal run is final, as the PostgreSQL upsert enforces
	}
	r.byID[run.ID] = cloneReconRun(run)
	r.tenantByID[run.ID] = tenantID
	return nil
}

// Get returns a run of the caller's tenant by id, or shared.ErrNotFound for a missing or
// foreign run.
func (r *ReconRunRepository) Get(ctx context.Context, id shared.ID) (recon.Run, error) {
	tenantID := reconTenant(ctx)
	r.mu.Lock()
	defer r.mu.Unlock()
	run, ok := r.byID[id]
	if !ok || r.tenantByID[id] != tenantID {
		return recon.Run{}, fmt.Errorf("recon run %s: %w", id, shared.ErrNotFound)
	}
	return cloneReconRun(run), nil
}

// ListByEngagement returns the caller's tenant's runs for an engagement, newest first.
func (r *ReconRunRepository) ListByEngagement(ctx context.Context, engagementID shared.ID) ([]recon.Run, error) {
	tenantID := reconTenant(ctx)
	r.mu.Lock()
	defer r.mu.Unlock()
	out := []recon.Run{}
	for id, run := range r.byID {
		if run.EngagementID == engagementID && r.tenantByID[id] == tenantID {
			out = append(out, cloneReconRun(run))
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].StartedAt.After(out[j].StartedAt) })
	return out, nil
}

// ListStaleRunning returns runs still 'running' that started before olderThan (≤ limit),
// oldest first.
func (r *ReconRunRepository) ListStaleRunning(_ context.Context, olderThan time.Time, limit int) ([]ports.StaleReconRun, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := []ports.StaleReconRun{}
	for _, run := range r.byID {
		if run.Status == recon.StatusRunning && run.StartedAt.Before(olderThan) {
			out = append(out, ports.StaleReconRun{Run: cloneReconRun(run), TenantID: r.tenantByID[run.ID]})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Run.StartedAt.Before(out[j].Run.StartedAt) })
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

// cloneReconRun copies the pointer fields so a caller mutating its run cannot change the stored one.
func cloneReconRun(run recon.Run) recon.Run {
	if run.ObservedCount != nil {
		count := *run.ObservedCount
		run.ObservedCount = &count
	}
	if run.FinishedAt != nil {
		at := *run.FinishedAt
		run.FinishedAt = &at
	}
	return run
}
