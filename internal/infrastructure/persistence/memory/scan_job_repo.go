package memory

import (
	"context"
	"fmt"
	"sort"
	"sync"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/notification"
	"github.com/KKloudTarus/synapse-ce/internal/domain/scanrun"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

// ScanJobStore is an in-memory store of asynchronous scan-job status.
type ScanJobStore struct {
	mu     sync.RWMutex
	byID   map[string]ports.ScanJob
	owners map[string]shared.ID // job id -> immutable admission tenant
	latest map[shared.ID]string // engagement -> latest job id
	// pending holds each open tenant transaction's uncommitted writes. Only that
	// transaction reads them. Every other context reads the committed maps above,
	// as it would read committed PostgreSQL rows.
	pending map[*tenantTransaction]*scanJobWrites
	// locks names the transaction holding an uncommitted write to a job.
	// PostgreSQL keeps that row locked until commit or rollback. The memory store
	// rejects a conflicting write from any other context with ErrConflict.
	locks map[string]*tenantTransaction
}

// scanJobWrites is one transaction's private view of the rows it has written.
type scanJobWrites struct {
	jobs   map[string]ports.ScanJob
	owners map[string]shared.ID
	latest map[shared.ID]string
}

// NewScanJobStore returns an empty in-memory scan-job store.
func NewScanJobStore() *ScanJobStore {
	return &ScanJobStore{
		byID:    map[string]ports.ScanJob{},
		owners:  map[string]shared.ID{},
		latest:  map[shared.ID]string{},
		pending: map[*tenantTransaction]*scanJobWrites{},
		locks:   map[string]*tenantTransaction{},
	}
}

var _ ports.ScanJobStore = (*ScanJobStore)(nil)

func (s *ScanJobStore) CreateRunning(ctx context.Context, j ports.ScanJob) error {
	if err := validateScanJobPurpose(j.Purpose); err != nil {
		return err
	}
	if _, err := scanrun.CanonicalEngineOutcomes(j.EngineOutcomes); err != nil {
		return err
	}
	// A notification snapshot is completion evidence. Admission and progress
	// updates must never create one before the first successful terminal save.
	j.NotificationSnapshot = notification.ScanSummary{}
	s.mu.Lock()
	defer s.mu.Unlock()
	transaction := scanJobTransaction(ctx)
	if s.lockedByAnother(transaction, j.ID) {
		return shared.ErrConflict
	}
	if j.Kind != "ci-import" && s.runningSlotTaken(transaction, j.EngagementID) {
		return shared.ErrConflict
	}
	s.put(ctx, transaction, cloneScanJobSource(j), scanJobOwnerTenant(ctx, j), true)
	return nil
}

// Save upserts a job; a newly-seen id becomes the latest for its engagement.
func (s *ScanJobStore) Save(ctx context.Context, j ports.ScanJob) error {
	if err := validateScanJobPurpose(j.Purpose); err != nil {
		return err
	}
	if _, err := scanrun.CanonicalEngineOutcomes(j.EngineOutcomes); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	transaction := scanJobTransaction(ctx)
	if s.lockedByAnother(transaction, j.ID) {
		return shared.ErrConflict
	}
	frozenTerminal := false
	stored, existed := s.lookup(transaction, j.ID)
	if existed {
		// A first terminal snapshot has to belong to the engagement admitted at
		// CreateRunning. Preserve ordinary status-only corrections, but reject a
		// supplied completion snapshot before normalizing its caller fields.
		if stored.NotificationSnapshot.TargetKey == "" && j.NotificationSnapshot.TargetKey != "" && j.EngagementID != stored.EngagementID {
			return fmt.Errorf("%w: scan notification snapshot does not match admitted engagement", shared.ErrValidation)
		}
		// Match the PostgreSQL status-only upsert: admission identity and source
		// cannot be rewritten by a later progress/status update.
		if j.Purpose != stored.Purpose {
			return fmt.Errorf("%w: scan job purpose is immutable", shared.ErrValidation)
		}
		j.EngagementID, j.Target, j.Kind = stored.EngagementID, stored.Target, stored.Kind
		j.StartedAt = stored.StartedAt
		j.SourcePackage = stored.SourcePackage
		if stored.NotificationSnapshot.TargetKey != "" {
			frozenTerminal = true
			j.FinishedAt = stored.FinishedAt
			j.NotificationSnapshot = stored.NotificationSnapshot.Clone()
		}
	}
	if j.Status != ports.ScanSucceeded && !frozenTerminal {
		// A failed attempt may carry a partial result, but it cannot become
		// notification evidence. A later first success is still allowed to
		// capture its own snapshot.
		j.NotificationSnapshot = notification.ScanSummary{}
	}
	if j.Status == ports.ScanSucceeded && !frozenTerminal {
		if err := validateMemoryScanSnapshotAdmission(j); err != nil {
			return err
		}
		j = withMemoryScanBaseline(s.jobsFor(transaction), j)
	}
	s.put(ctx, transaction, cloneScanJobSource(j), scanJobOwnerTenant(ctx, j), !existed)
	return nil
}

// scanJobTransaction returns the tenant transaction a context writes in, or nil.
func scanJobTransaction(ctx context.Context) *tenantTransaction {
	transaction, _ := ctx.Value(tenantTransactionKey{}).(*tenantTransaction)
	return transaction
}

// lookup returns a job as the transaction sees it: its own uncommitted write
// first, then the committed row. The caller holds s.mu.
func (s *ScanJobStore) lookup(transaction *tenantTransaction, id string) (ports.ScanJob, bool) {
	if writes := s.pending[transaction]; writes != nil {
		if job, ok := writes.jobs[id]; ok {
			return job, true
		}
	}
	job, ok := s.byID[id]
	return job, ok
}

// latestID returns the engagement's latest job id as the transaction sees it.
// The transaction's own admission is latest only when the committed latest did
// not start after it, so a newer job committed by another context stays latest.
// The caller holds s.mu.
func (s *ScanJobStore) latestID(transaction *tenantTransaction, engagement shared.ID) (string, bool) {
	if writes := s.pending[transaction]; writes != nil {
		if id, ok := writes.latest[engagement]; ok && s.supersedesCommittedLatest(engagement, writes.jobs[id]) {
			return id, true
		}
	}
	id, ok := s.latest[engagement]
	return id, ok
}

// supersedesCommittedLatest reports whether an admitted job may replace the
// engagement's committed latest pointer. The PostgreSQL latest-job queries order
// by started_at descending, so a job loses only to a committed latest that
// started strictly after it. On equal start times the later admission wins, as
// before. The caller holds s.mu.
func (s *ScanJobStore) supersedesCommittedLatest(engagement shared.ID, job ports.ScanJob) bool {
	id, ok := s.latest[engagement]
	if !ok || id == job.ID {
		return true
	}
	current, ok := s.byID[id]
	if !ok {
		return true
	}
	return !current.StartedAt.After(job.StartedAt)
}

// ownerOf returns a job's admission tenant as the transaction sees it. The
// caller holds s.mu.
func (s *ScanJobStore) ownerOf(transaction *tenantTransaction, id string) shared.ID {
	if writes := s.pending[transaction]; writes != nil {
		if owner, ok := writes.owners[id]; ok {
			return owner
		}
	}
	return s.owners[id]
}

// jobsFor returns every job as the transaction sees it. With no pending write
// it returns the committed map itself, which callers only read. The caller
// holds s.mu.
func (s *ScanJobStore) jobsFor(transaction *tenantTransaction) map[string]ports.ScanJob {
	writes := s.pending[transaction]
	if writes == nil || len(writes.jobs) == 0 {
		return s.byID
	}
	merged := make(map[string]ports.ScanJob, len(s.byID)+len(writes.jobs))
	for id, job := range s.byID {
		merged[id] = job
	}
	for id, job := range writes.jobs {
		merged[id] = job
	}
	return merged
}

// lockedByAnother reports whether a transaction other than the caller's holds
// an uncommitted write to the job. A context outside any transaction never
// holds one. The caller holds s.mu.
func (s *ScanJobStore) lockedByAnother(transaction *tenantTransaction, id string) bool {
	holder, ok := s.locks[id]
	return ok && holder != transaction
}

// runningSlotTaken reports whether the engagement already has a running job.
// The caller's own view decides first. A running row committed by others stays
// taken until a move out of running commits, and another transaction's pending
// admission takes the slot too, as the PostgreSQL unique index would until that
// transaction ends. The caller holds s.mu.
func (s *ScanJobStore) runningSlotTaken(transaction *tenantTransaction, engagement string) bool {
	occupies := func(job ports.ScanJob) bool {
		return job.Kind != "ci-import" && job.EngagementID == engagement && job.Status == ports.ScanRunning
	}
	for _, job := range s.jobsFor(transaction) {
		if occupies(job) {
			return true
		}
	}
	for holder, writes := range s.pending {
		if holder == transaction {
			continue
		}
		for id, job := range writes.jobs {
			if occupies(job) {
				return true
			}
			// Another transaction moving a running row out of running has not
			// committed, so that row still holds the slot for everyone else.
			if committed, ok := s.byID[id]; ok && occupies(committed) {
				return true
			}
		}
	}
	return false
}

// put stores a write. Inside a tenant transaction the write stays private to
// that transaction and locks the job until commit or rollback. Outside one it
// is final at once. admitted marks a newly-seen job, which records its owner
// and becomes the engagement's latest. The caller holds s.mu.
func (s *ScanJobStore) put(ctx context.Context, transaction *tenantTransaction, job ports.ScanJob, owner shared.ID, admitted bool) {
	engagement := shared.ID(job.EngagementID)
	if transaction == nil {
		s.byID[job.ID] = job
		if admitted {
			s.owners[job.ID] = owner
			if s.supersedesCommittedLatest(engagement, job) {
				s.latest[engagement] = job.ID
			}
		}
		return
	}
	writes := s.pending[transaction]
	if writes == nil {
		writes = &scanJobWrites{jobs: map[string]ports.ScanJob{}, owners: map[string]shared.ID{}, latest: map[shared.ID]string{}}
		s.pending[transaction] = writes
		registerTenantCommit(ctx, func() { s.commit(transaction) })
		registerTenantRollback(ctx, func() { s.discard(transaction) })
	}
	writes.jobs[job.ID] = job
	if admitted {
		writes.owners[job.ID] = owner
		// Among this transaction's own admissions, keep the one that started last.
		if pendingID, ok := writes.latest[engagement]; !ok || !writes.jobs[pendingID].StartedAt.After(job.StartedAt) {
			writes.latest[engagement] = job.ID
		}
	}
	s.locks[job.ID] = transaction
}

// commit publishes a transaction's writes to every context and releases its
// locks. It runs after the transaction's work has returned and unlocked s.mu.
func (s *ScanJobStore) commit(transaction *tenantTransaction) {
	s.mu.Lock()
	defer s.mu.Unlock()
	writes := s.pending[transaction]
	delete(s.pending, transaction)
	if writes == nil {
		return
	}
	for id, job := range writes.jobs {
		s.byID[id] = job
		if s.locks[id] == transaction {
			delete(s.locks, id)
		}
	}
	for id, owner := range writes.owners {
		s.owners[id] = owner
	}
	// A pending admission replaces the committed pointer only when no job that
	// started after it was committed meanwhile.
	for engagement, id := range writes.latest {
		if s.supersedesCommittedLatest(engagement, writes.jobs[id]) {
			s.latest[engagement] = id
		}
	}
}

// discard drops a rolled-back transaction's writes and releases its locks. The
// committed rows were never touched, so a write another context made and saw
// succeed stays in place.
func (s *ScanJobStore) discard(transaction *tenantTransaction) {
	s.mu.Lock()
	defer s.mu.Unlock()
	writes := s.pending[transaction]
	delete(s.pending, transaction)
	if writes == nil {
		return
	}
	for id := range writes.jobs {
		if s.locks[id] == transaction {
			delete(s.locks, id)
		}
	}
}

// validateMemoryScanSnapshotAdmission makes the in-memory adapter enforce the
// same immutable target/kind binding as the PostgreSQL terminal writer. Empty
// snapshots remain supported for legacy jobs, but a supplied snapshot must be
// the one the stored admission can legitimately produce.
func validateMemoryScanSnapshotAdmission(job ports.ScanJob) error {
	if job.NotificationSnapshot.TargetKey == "" {
		return nil
	}
	expected := notification.NewScanSummary(notification.CanonicalScanTarget(job.Target, job.Kind), job.Kind, false, nil)
	if expected.TargetKey == "" || expected.Kind == "" ||
		job.NotificationSnapshot.TargetKey != expected.TargetKey || job.NotificationSnapshot.Kind != expected.Kind {
		return fmt.Errorf("%w: scan notification snapshot does not match admitted target", shared.ErrValidation)
	}
	return nil
}

// withMemoryScanBaseline mirrors the PostgreSQL terminal-save comparison. The
// store lock protects both the predecessor lookup and replacement, so concurrent
// completions for the same target observe a deterministic predecessor.
func withMemoryScanBaseline(jobs map[string]ports.ScanJob, current ports.ScanJob) ports.ScanJob {
	best := ports.ScanJob{}
	for _, candidate := range jobs {
		candidateTargetKey := candidate.NotificationSnapshot.TargetKey
		if candidateTargetKey == "" {
			candidateTargetKey = notification.CanonicalScanTarget(candidate.Target, candidate.Kind)
		}
		if candidate.ID == current.ID || candidate.Status != ports.ScanSucceeded ||
			candidate.EngagementID != current.EngagementID || candidate.Kind != current.Kind ||
			candidateTargetKey != current.NotificationSnapshot.TargetKey ||
			candidate.FinishedAt == nil || current.FinishedAt == nil ||
			candidate.FinishedAt.After(*current.FinishedAt) ||
			(candidate.FinishedAt.Equal(*current.FinishedAt) && candidate.ID >= current.ID) {
			continue
		}
		if best.FinishedAt == nil || candidate.FinishedAt.After(*best.FinishedAt) ||
			(candidate.FinishedAt.Equal(*best.FinishedAt) && candidate.ID > best.ID) {
			best = candidate
		}
	}
	if best.FinishedAt != nil {
		if best.NotificationSnapshot.TargetKey == "" {
			return current
		}
		current.NotificationSnapshot = current.NotificationSnapshot.WithBaselineID(best.NotificationSnapshot, best.ID)
	}
	return current
}

// ListStaleRunning returns jobs still 'running' that started before olderThan (≤ limit),
// oldest first. Owners are frozen at admission because the in-memory store has
// no engagement table to join during global daemon recovery.
func (s *ScanJobStore) ListStaleRunning(ctx context.Context, olderThan time.Time, limit int) ([]ports.StaleScanJob, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	transaction := scanJobTransaction(ctx)
	out := []ports.StaleScanJob{}
	for _, j := range s.jobsFor(transaction) {
		if j.Status == ports.ScanRunning && j.StartedAt.Before(olderThan) {
			out = append(out, ports.StaleScanJob{TenantID: s.ownerOf(transaction, j.ID), Job: cloneScanJobSource(j)})
		}
	}
	sort.Slice(out, func(i, k int) bool { return out[i].Job.StartedAt.Before(out[k].Job.StartedAt) })
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

func scanJobOwnerTenant(ctx context.Context, job ports.ScanJob) shared.ID {
	if job.SourcePackage != nil && !job.SourcePackage.TenantID.IsZero() {
		return job.SourcePackage.TenantID
	}
	if tenantID, ok := shared.TenantFrom(ctx); ok {
		return tenantID
	}
	return shared.DefaultTenant
}

// GetJob returns a job by its own id, or ErrNotFound.
func (s *ScanJobStore) GetJob(ctx context.Context, id string) (ports.ScanJob, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	j, ok := s.lookup(scanJobTransaction(ctx), id)
	if !ok {
		return ports.ScanJob{}, fmt.Errorf("scan job %s: %w", id, shared.ErrNotFound)
	}
	return cloneScanJobSource(j), nil
}

// LatestForEngagement returns the engagement's most recent job, or ErrNotFound.
func (s *ScanJobStore) LatestForEngagement(ctx context.Context, engagementID shared.ID) (ports.ScanJob, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	transaction := scanJobTransaction(ctx)
	id, ok := s.latestID(transaction, engagementID)
	if !ok {
		return ports.ScanJob{}, fmt.Errorf("scan job for %s: %w", engagementID, shared.ErrNotFound)
	}
	job, _ := s.lookup(transaction, id)
	return cloneScanJobSource(job), nil
}

func (s *ScanJobStore) LatestForEngagements(ctx context.Context, engagementIDs []shared.ID) (map[shared.ID]ports.ScanJob, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	transaction := scanJobTransaction(ctx)
	out := map[shared.ID]ports.ScanJob{}
	for _, engagementID := range engagementIDs {
		if id, ok := s.latestID(transaction, engagementID); ok {
			job, _ := s.lookup(transaction, id)
			out[engagementID] = cloneScanJobSource(job)
		}
	}
	return out, nil
}

func (s *ScanJobStore) LatestProjectAnalysisForEngagement(ctx context.Context, engagementID shared.ID) (ports.ScanJob, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	job, found := latestProjectAnalysisJob(s.jobsFor(scanJobTransaction(ctx)), engagementID)
	if !found {
		return ports.ScanJob{}, fmt.Errorf("project analysis scan job: %w", shared.ErrNotFound)
	}
	return cloneScanJobSource(job), nil
}

func (s *ScanJobStore) LatestProjectAnalysisForEngagements(ctx context.Context, engagementIDs []shared.ID) (map[shared.ID]ports.ScanJob, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	jobs := s.jobsFor(scanJobTransaction(ctx))
	out := make(map[shared.ID]ports.ScanJob, len(engagementIDs))
	for _, engagementID := range engagementIDs {
		if job, found := latestProjectAnalysisJob(jobs, engagementID); found {
			out[engagementID] = cloneScanJobSource(job)
		}
	}
	return out, nil
}

func latestProjectAnalysisJob(jobs map[string]ports.ScanJob, engagementID shared.ID) (ports.ScanJob, bool) {
	var latest ports.ScanJob
	found := false
	for _, candidate := range jobs {
		if candidate.EngagementID != engagementID.String() || candidate.Purpose == ports.ScanPurposeProjectSource {
			continue
		}
		if !found || candidate.StartedAt.After(latest.StartedAt) || (candidate.StartedAt.Equal(latest.StartedAt) && candidate.ID > latest.ID) {
			latest, found = candidate, true
		}
	}
	return latest, found
}

func validateScanJobPurpose(purpose string) error {
	if purpose == "" || purpose == ports.ScanPurposeProjectSource {
		return nil
	}
	return fmt.Errorf("%w: invalid scan job purpose", shared.ErrValidation)
}

func cloneScanJobSource(job ports.ScanJob) ports.ScanJob {
	job.EngineOutcomes = scanrun.CloneEngineOutcomes(job.EngineOutcomes)
	job.EngineCoverage = scanrun.ComputeEngineCoverage(job.EngineOutcomes)
	job.NotificationSnapshot = job.NotificationSnapshot.Clone()
	if job.SourcePackage != nil {
		item := *job.SourcePackage
		item.Locator, item.ObjectKey = "", ""
		job.SourcePackage = &item
	}
	return job
}
