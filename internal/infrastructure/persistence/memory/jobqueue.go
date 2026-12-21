package memory

import (
	"context"
	"fmt"
	"sort"
	"sync"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

// JobQueue is an in-memory ports.JobQueue for dev/single-process + tests, with the same
// visibility-lease + reclaim semantics as the Postgres adapter (not durable across
// restarts). Time is injected so tests can exercise lease expiry deterministically.
type JobQueue struct {
	ids   ports.IDGenerator
	now   func() time.Time
	mu    sync.Mutex
	jobs  map[string]*memJob
	order []string // insertion order, for stable FIFO-ish claiming by available_at
}

type memJob struct {
	id           string
	tenantID     shared.ID
	kind         string
	payload      []byte
	status       string // queued | claimed | done | failed
	pendingAck   *tenantTransaction
	attempts     int
	claimFence   int64
	availableAt  time.Time
	claimedUntil time.Time
}

// NewJobQueue returns an in-memory job queue. now may be nil (uses time.Now).
func NewJobQueue(ids ports.IDGenerator, now func() time.Time) *JobQueue {
	if now == nil {
		now = time.Now
	}
	return &JobQueue{ids: ids, now: now, jobs: map[string]*memJob{}}
}

var _ ports.JobQueue = (*JobQueue)(nil)
var _ ports.JobStatusReader = (*JobQueue)(nil)
var _ ports.AggregateJobQueueStatsReader = (*JobQueue)(nil)
var _ ports.ImportedLicenseQueue = (*JobQueue)(nil)

func (q *JobQueue) EnqueueImportedLicense(ctx context.Context, scanID string, payload []byte) (string, error) {
	if scanID == "" {
		return "", fmt.Errorf("%w: imported license scan ID is required", shared.ErrValidation)
	}
	return q.enqueue(ctx, ports.ImportedLicenseQueueID(scanID), "sca", payload)
}

func (q *JobQueue) Enqueue(ctx context.Context, kind string, payload []byte) (string, error) {
	return q.enqueue(ctx, "", kind, payload)
}

func (q *JobQueue) enqueue(ctx context.Context, id, kind string, payload []byte) (string, error) {
	if kind == "" {
		return "", fmt.Errorf("%w: job kind is required", shared.ErrValidation)
	}
	tenantID, ok := shared.TenantFrom(ctx)
	if !ok {
		return "", fmt.Errorf("%w: tenant context is required for durable job", shared.ErrValidation)
	}
	if id == "" {
		id = q.ids.NewID().String()
	} else {
		// Reserve a linked ID until commit so a duplicate cannot replace a live claim.
		q.mu.Lock()
		if _, exists := q.jobs[id]; exists {
			q.mu.Unlock()
			return "", fmt.Errorf("enqueue job: %w", shared.ErrConflict)
		}
		q.jobs[id] = nil
		q.mu.Unlock()
		registerTenantRollback(ctx, func() {
			q.mu.Lock()
			defer q.mu.Unlock()
			delete(q.jobs, id)
		})
	}
	job := &memJob{id: id, tenantID: tenantID, kind: kind, payload: append([]byte(nil), payload...), status: "queued", availableAt: q.now()}
	publish := func() {
		q.mu.Lock()
		defer q.mu.Unlock()
		q.jobs[id] = job
		q.order = append(q.order, id)
	}
	if !registerTenantCommit(ctx, publish) {
		publish()
	}
	return id, nil
}

// kindWanted reports whether kind is in the filter (empty filter = any kind).
func kindWanted(kind string, kinds []string) bool {
	if len(kinds) == 0 {
		return true
	}
	for _, k := range kinds {
		if k == kind {
			return true
		}
	}
	return false
}

func (q *JobQueue) Claim(_ context.Context, visibility time.Duration, kinds ...string) (*ports.QueuedJob, error) {
	now := q.now()
	q.mu.Lock()
	defer q.mu.Unlock()
	// Candidates: not done, available, of a wanted kind, and either queued or lease-expired.
	var ready []*memJob
	for _, id := range q.order {
		j := q.jobs[id]
		if j == nil || j.pendingAck != nil || j.status == "done" || j.availableAt.After(now) || !kindWanted(j.kind, kinds) {
			continue
		}
		if j.status == "queued" || (j.status == "claimed" && j.claimedUntil.Before(now)) {
			ready = append(ready, j)
		}
	}
	if len(ready) == 0 {
		return nil, nil
	}
	sort.SliceStable(ready, func(i, k int) bool { return ready[i].availableAt.Before(ready[k].availableAt) })
	j := ready[0]
	j.status = "claimed"
	j.attempts++
	j.claimFence++
	j.claimedUntil = now.Add(visibility)
	return &ports.QueuedJob{ID: j.id, TenantID: j.tenantID, Kind: j.kind, Payload: j.payload, Attempts: j.attempts, Fence: j.claimFence}, nil
}

func (q *JobQueue) Heartbeat(_ context.Context, id string, fence int64, extend time.Duration) error {
	q.mu.Lock()
	defer q.mu.Unlock()
	j := q.jobs[id]
	if j == nil {
		return fmt.Errorf("job %s: %w", id, shared.ErrNotFound)
	}
	if !j.canTransition(fence) {
		return fmt.Errorf("job %s fence %d: %w", id, fence, ports.ErrStaleLease)
	}
	j.claimedUntil = q.now().Add(extend)
	return nil
}

func (q *JobQueue) Complete(ctx context.Context, id string, fence int64) error {
	q.mu.Lock()
	defer q.mu.Unlock()
	j := q.jobs[id]
	if j == nil {
		return fmt.Errorf("job %s: %w", id, shared.ErrNotFound)
	}
	if !j.canTransition(fence) {
		return fmt.Errorf("job %s fence %d: %w", id, fence, ports.ErrStaleLease)
	}
	q.markDoneLocked(ctx, j)
	return nil
}

func (j *memJob) canTransition(fence int64) bool {
	return j.status == "claimed" && j.claimFence == fence && j.pendingAck == nil
}

func (j *memJob) statusFor(ctx context.Context) string {
	if j.pendingAck != nil && ctx.Value(tenantTransactionKey{}) == j.pendingAck {
		return "done"
	}
	return j.status
}

// Reserve the claim under q.mu until the transaction ends. Invalidation can
// supersede the reservation without waiting for a caller holding another lock.
func (q *JobQueue) markDoneLocked(ctx context.Context, j *memJob) {
	tx, _ := ctx.Value(tenantTransactionKey{}).(*tenantTransaction)
	if tx == nil {
		j.status, j.claimedUntil = "done", time.Time{}
		return
	}
	j.pendingAck = tx
	finish := func(commit bool) {
		q.mu.Lock()
		defer q.mu.Unlock()
		if j.pendingAck != tx {
			return
		}
		j.pendingAck = nil
		if commit {
			j.status, j.claimedUntil = "done", time.Time{}
		}
	}
	registerTenantCommit(ctx, func() { finish(true) })
	registerTenantRollback(ctx, func() { finish(false) })
}

var _ ports.LeasedJobCompleter = (*JobQueue)(nil)

// CompleteLeased marks the job done only while it is claimed at fence with an unexpired lease.
func (q *JobQueue) CompleteLeased(ctx context.Context, id string, fence int64) error {
	q.mu.Lock()
	defer q.mu.Unlock()
	j := q.jobs[id]
	if j == nil {
		return fmt.Errorf("job %s: %w", id, shared.ErrNotFound)
	}
	if !j.canTransition(fence) || !j.claimedUntil.After(q.now()) {
		return fmt.Errorf("job %s fence %d: %w", id, fence, ports.ErrStaleLease)
	}
	q.markDoneLocked(ctx, j)
	return nil
}

// VerifyClaim requires the claim to be current, with an unexpired lease.
func (q *JobQueue) VerifyClaim(ctx context.Context, id string, fence int64) error {
	q.mu.Lock()
	defer q.mu.Unlock()
	j := q.jobs[id]
	if j == nil {
		return fmt.Errorf("job %s: %w", id, shared.ErrNotFound)
	}
	if j.statusFor(ctx) != "claimed" || j.claimFence != fence || !j.claimedUntil.After(q.now()) {
		return fmt.Errorf("job %s fence %d: %w", id, fence, ports.ErrStaleLease)
	}
	return nil
}

func (q *JobQueue) Deadletter(_ context.Context, id string, fence int64) error {
	q.mu.Lock()
	defer q.mu.Unlock()
	j := q.jobs[id]
	if j == nil {
		return fmt.Errorf("job %s: %w", id, shared.ErrNotFound)
	}
	if !j.canTransition(fence) {
		return fmt.Errorf("job %s fence %d: %w", id, fence, ports.ErrStaleLease)
	}
	j.status = "failed" // terminal, distinct from done (gave up after MaxAttempts)
	j.claimedUntil = time.Time{}
	return nil
}

// Invalidate makes queued or claimed work permanently unclaimable and advances
// its fence so a worker holding an older claim cannot acknowledge it.
func (q *JobQueue) Invalidate(_ context.Context, id string) error {
	q.mu.Lock()
	defer q.mu.Unlock()
	job := q.jobs[id]
	if job == nil {
		return fmt.Errorf("job %s: %w", id, shared.ErrNotFound)
	}
	if job.status == "queued" || job.status == "claimed" {
		job.pendingAck = nil
		job.status = "done"
		job.claimFence++
		job.claimedUntil = time.Time{}
	}
	return nil
}

// Depth counts not-yet-terminal jobs (queued or claimed); 'done'/'failed' are excluded.
// Optional kind filter (empty = any). Mirrors the Postgres adapter.
func (q *JobQueue) Depth(ctx context.Context, kinds ...string) (int, error) {
	q.mu.Lock()
	defer q.mu.Unlock()
	n := 0
	for _, j := range q.jobs {
		if j == nil || !kindWanted(j.kind, kinds) {
			continue
		}
		if status := j.statusFor(ctx); status == "queued" || status == "claimed" {
			n++
		}
	}
	return n, nil
}

func (q *JobQueue) Stats(ctx context.Context, kinds ...string) (ports.JobStats, error) {
	q.mu.Lock()
	defer q.mu.Unlock()
	var stats ports.JobStats
	for _, job := range q.jobs {
		if job == nil || !kindWanted(job.kind, kinds) {
			continue
		}
		status := job.statusFor(ctx)
		switch status {
		case "queued":
			stats.Queued++
		case "claimed":
			stats.Claimed++
		case "failed":
			stats.Failed++
		case "done":
			stats.Done++
		}
		if status == "queued" || status == "claimed" {
			at := job.availableAt.UTC()
			if stats.OldestActiveAt == nil || at.Before(*stats.OldestActiveAt) {
				stats.OldestActiveAt = &at
			}
		}
	}
	return stats, nil
}

func (q *JobQueue) JobStatus(ctx context.Context, id string) (ports.JobStatus, error) {
	tenantID, ok := shared.TenantFrom(ctx)
	if !ok {
		return ports.JobStatus{}, fmt.Errorf("%w: tenant context is required for job status", shared.ErrValidation)
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	job := q.jobs[id]
	if job == nil || job.tenantID != shared.TenantOrDefault(tenantID) {
		return ports.JobStatus{}, fmt.Errorf("job %s: %w", id, shared.ErrNotFound)
	}
	state := job.statusFor(ctx)
	return ports.JobStatus{Attempts: job.attempts, DeadLettered: state == "failed", Active: state == "queued" || state == "claimed"}, nil
}

func (q *JobQueue) Fail(_ context.Context, id string, fence int64, retryIn time.Duration) error {
	q.mu.Lock()
	defer q.mu.Unlock()
	j := q.jobs[id]
	if j == nil {
		return fmt.Errorf("job %s: %w", id, shared.ErrNotFound)
	}
	if !j.canTransition(fence) {
		return fmt.Errorf("job %s fence %d: %w", id, fence, ports.ErrStaleLease)
	}
	j.status = "queued"
	j.claimedUntil = time.Time{}
	j.availableAt = q.now().Add(retryIn)
	return nil
}

// Retry releases a contention delivery without charging it against the job's attempt budget.
func (q *JobQueue) Retry(_ context.Context, id string, fence int64, retryIn time.Duration) error {
	q.mu.Lock()
	defer q.mu.Unlock()
	j := q.jobs[id]
	if j == nil {
		return fmt.Errorf("job %s: %w", id, shared.ErrNotFound)
	}
	if !j.canTransition(fence) {
		return fmt.Errorf("job %s fence %d: %w", id, fence, ports.ErrStaleLease)
	}
	j.status = "queued"
	j.claimedUntil = time.Time{}
	j.availableAt = q.now().Add(retryIn)
	if j.attempts > 0 {
		j.attempts--
	}
	return nil
}

// AggregateJobQueueStats aggregates every in-memory job without tenant scoping. It is
// intended solely for the operator metrics collector and never returns tenant labels.
func (q *JobQueue) AggregateJobQueueStats(ctx context.Context, kinds ...string) (ports.JobStats, error) {
	return q.Stats(ctx, kinds...)
}

// holdsClaim reports whether fence is the live claim on the tenant's job: the job is claimed with
// that fence and the lease has not expired. It is the check the Postgres notification repository
// runs against the jobs table before every attempt transition.
func (q *JobQueue) holdsClaim(id string, tenant shared.ID, fence int64) bool {
	now := q.now()
	q.mu.Lock()
	defer q.mu.Unlock()
	j := q.jobs[id]
	return j != nil && j.tenantID == tenant && j.status == "claimed" && j.claimFence == fence && j.claimedUntil.After(now)
}
