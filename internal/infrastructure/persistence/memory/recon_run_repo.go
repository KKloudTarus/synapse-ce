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

// Save upserts a run. A run already terminal is left unchanged.
func (r *ReconRunRepository) Save(ctx context.Context, run recon.Run) error {
	if !run.ValidOutcomeCounts() {
		return fmt.Errorf("%w: inconsistent recon run result counts", shared.ErrValidation)
	}
	tenantID := shared.DefaultTenant
	if bound, ok := shared.TenantFrom(ctx); ok {
		tenantID = bound
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if storedTenant, exists := r.tenantByID[run.ID]; exists && storedTenant != tenantID {
		return fmt.Errorf("recon run %s: %w", run.ID, shared.ErrNotFound)
	}
	if stored, exists := r.byID[run.ID]; exists && stored.Status.Terminal() {
		return nil // a terminal run is final, as the PostgreSQL upsert enforces
	}
	r.byID[run.ID] = cloneReconRun(run)
	r.tenantByID[run.ID] = tenantID
	return nil
}

// Get returns a run by id, or shared.ErrNotFound.
func (r *ReconRunRepository) Get(_ context.Context, id shared.ID) (recon.Run, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	run, ok := r.byID[id]
	if !ok {
		return recon.Run{}, fmt.Errorf("recon run %s: %w", id, shared.ErrNotFound)
	}
	return cloneReconRun(run), nil
}

// ListByEngagement returns an engagement's runs, newest first.
func (r *ReconRunRepository) ListByEngagement(_ context.Context, engagementID shared.ID) ([]recon.Run, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := []recon.Run{}
	for _, run := range r.byID {
		if run.EngagementID == engagementID {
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
