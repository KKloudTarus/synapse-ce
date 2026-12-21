package ports

import (
	"context"
	"errors"
	"sync/atomic"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
)

// The stale-job sweeper allows for cleanup before a retry becomes visible and is claimed.
const (
	TenantRollbackTimeout = 5 * time.Second
	RunLockReleaseTimeout = 5 * time.Second
	DefaultJobBackoff     = 10 * time.Second
	DefaultJobPoll        = time.Second
)

// QueuedJob is a unit of deferred work claimed from the JobQueue. Payload is an opaque,
// JSON-encoded job spec the worker decodes by Kind. Attempts counts deliveries (it has
// been incremented for this claim), so a handler can give up after N tries.
type QueuedJob struct {
	ID       string
	TenantID shared.ID
	Kind     string // e.g. "recon" | "sca"
	Payload  []byte
	Attempts int
	Fence    int64 // monotonically increasing generation assigned by Claim
}

// ErrStaleLease indicates that the claimed job was reclaimed by another worker.
var (
	// ErrInvalidScanJobRecord identifies a stored scan job that cannot be decoded.
	ErrInvalidScanJobRecord = errors.New("invalid stored scan job")
	// ErrStaleLease indicates that the claimed job was reclaimed by another worker.
	ErrStaleLease = errors.New("job lease is stale: the job was reclaimed by another worker")
	// ErrRetryable tells the claim loop to release the current delivery without consuming an
	// attempt. It is used when another worker owns the run-level execution lease.
	ErrRetryable = errors.New("job execution is temporarily owned by another worker")
	// ErrDrainExpired is the cancellation cause of a run the worker cut off when its drain deadline
	// passed during shutdown. The claim is still held: the handler must not commit a terminal state,
	// and returns ErrRetryable so the job is released for another worker.
	ErrDrainExpired = errors.New("worker drain deadline passed")
)

type JobStats struct {
	Queued         int        `json:"queued"`
	Claimed        int        `json:"claimed"`
	Failed         int        `json:"failed"`
	Done           int        `json:"done"`
	OldestActiveAt *time.Time `json:"oldest_active_at,omitempty"`
}

type JobStatus struct {
	Attempts     int
	DeadLettered bool
	Active       bool // queued or claimed, including a refunded delivery with zero attempts
}

type JobStatusReader interface {
	JobStatus(ctx context.Context, id string) (JobStatus, error)
}

// ImportedLicenseQueue lets the sweeper check one license delivery via JobStatus
// before a native run exists. Other jobs keep their independently generated IDs.
type ImportedLicenseQueue interface {
	EnqueueImportedLicense(ctx context.Context, scanID string, payload []byte) (string, error)
}

// ImportedLicenseQueueID namespaces the server-issued, globally unique scan ID
// separately from generated queue IDs. JobStatus still requires the owning tenant.
func ImportedLicenseQueueID(scanID string) string { return "sca-license:" + scanID }

// AggregateJobQueueStatsReader reads queue totals across all tenants for
// operator-only telemetry. Implementations retain tenant isolation internally
// (mirroring Claim's per-tenant RLS scoping) and never expose tenant labels.
type AggregateJobQueueStatsReader interface {
	AggregateJobQueueStats(ctx context.Context, kinds ...string) (JobStats, error)
}

// SCAObserver receives terminal SCA outcomes. Durations are recorded only for
// completed synchronous or asynchronous scan execution, not queue/gate failures.
type SCAObserver interface {
	ObserveSCAOutcome(outcome string)
	ObserveSCAScan(duration time.Duration, outcome string)
}

// JobQueue is a durable, at-least-once work queue with a visibility timeout.
// It replaces the in-process jobs.Pool (which loses queued work on restart and
// cannot reach a separate worker process). Claim hands a job to exactly one worker for
// the visibility window; if the worker dies without Complete/Fail, the lease expires and
// the job is redelivered (hence at-least-once – handlers must be idempotent). A Postgres
// adapter (SELECT … FOR UPDATE SKIP LOCKED) is the durable implementation; an in-memory
// adapter is the single-process/dev degrade.
type JobQueue interface {
	// Enqueue persists a new job and returns its id.
	Enqueue(ctx context.Context, kind string, payload []byte) (string, error)
	// Claim atomically leases the next available job for visibility, or returns
	// (nil, nil) when none is ready. A claimed job whose lease has expired is eligible
	// again (crash recovery). Each claim increments and returns a fence generation; callers
	// must supply it to Heartbeat, Complete, Fail, and Deadletter. When kinds are given, only
	// jobs of those kinds are claimed
	// – so specialized workers (a privileged recon worker, an in-process SCA worker) draw
	// only the kinds they can handle and never park each other's jobs; empty = any kind.
	Claim(ctx context.Context, visibility time.Duration, kinds ...string) (*QueuedJob, error)
	// Heartbeat extends a claimed job's lease only when fence is still its current claim
	// generation. ErrStaleLease means another worker owns this job now; abandon it silently
	// and do not publish terminal state or evidence.
	Heartbeat(ctx context.Context, id string, fence int64, extend time.Duration) error
	// Complete marks a job done only when fence is still its current claim generation.
	// ErrStaleLease means another worker owns this job now; abandon it silently and do not
	// publish terminal state or evidence.
	Complete(ctx context.Context, id string, fence int64) error
	// Fail requeues a job only when fence is still its current claim generation. The caller
	// decides when Attempts is high enough to stop retrying. ErrStaleLease means another
	// worker owns this job now; abandon it silently and do not publish terminal state or evidence.
	Fail(ctx context.Context, id string, fence int64, retryIn time.Duration) error
	// Retry releases a claimed job with backoff without consuming a delivery attempt. It is
	// reserved for contention outcomes such as a live run-level execution lease.
	Retry(ctx context.Context, id string, fence int64, retryIn time.Duration) error
	// Deadletter marks a job permanently FAILED only when fence is still its current claim
	// generation. This terminal state is distinct from done so an abandoned authorized scan is
	// operator-visible and queryable, not silently indistinguishable from success. ErrStaleLease
	// means another worker owns this job now; abandon it silently and do not publish terminal state
	// or evidence.
	Deadletter(ctx context.Context, id string, fence int64) error
	// Depth returns the number of NOT-yet-terminal jobs (queued or claimed/in-flight) – the
	// admission signal for durable backpressure. When kinds are given only those kinds are
	// counted (empty = any). 'done' and 'failed' (dead-lettered) are terminal and excluded.
	Depth(ctx context.Context, kinds ...string) (int, error)
	Stats(ctx context.Context, kinds ...string) (JobStats, error)
}

// RunLocker guards a SINGLE ACTIVE execution per run across processes (F9). The durable
// queue is at-least-once, so a redelivery (lease expiry / crash / heartbeat failure) can
// re-invoke a run another worker is STILL executing – duplicating a live scan and its
// custody entries. TryLock acquires an exclusive lease on runID held for the execution;
// a concurrent delivery gets ok=false and skips. release frees the lease.
type RunLocker interface {
	TryLock(ctx context.Context, runID string) (release func(), ok bool, err error)
}

// LeaseRunLocker is an optional RunLocker capability for locks whose lease can be LOST mid-run
// – a row lease (renewed by a background goroutine), unlike a connection-pinned advisory lock
// that cannot expire while held. TryLockLeased is TryLock that also returns a context cancelled
// when the lease is lost (renew matched no owned row, or repeated renew failure past the TTL so
// another worker could steal it) – so the caller ABORTS the in-flight execution instead of
// continuing against a host another worker may now own (the double-live-run hazard). The
// returned context is also cancelled when the parent ctx is (shutdown) and on release.
type LeaseRunLocker interface {
	RunLocker
	TryLockLeased(ctx context.Context, runID string) (leaseCtx context.Context, release func(), ok bool, err error)
}

// LeasedJobCompleter marks a claimed job done only while the caller still owns it: the job is claimed at
// this fence and its lease has not expired by the store's clock. Called inside a tenant transaction it
// joins that transaction, so a handler commits its terminal domain state and the queue acknowledgement
// together or not at all (#1559 section 2). It returns ErrStaleLease when the claim is no longer held.
//
// Complete is the fence-only acknowledgement. A caller whose first transaction held the job's row lock
// and rolled back may use it for its fallback commit: a reclaim always advances the fence under that
// lock, so an unchanged fence proves no other worker owns the job even if the lease expired meanwhile.
//
// VerifyClaim locks the job's row and checks the same claim without completing it, so a handler can
// fence an intermediate write (a run marked running or requeued) inside its own transaction.
type LeasedJobCompleter interface {
	CompleteLeased(ctx context.Context, id string, fence int64) error
	Complete(ctx context.Context, id string, fence int64) error
	VerifyClaim(ctx context.Context, id string, fence int64) error
}

// QueueClaim is the claim a handler runs under. The worker binds it to the handler's context; a handler
// that completes the job itself, inside its own transaction, calls MarkCompleted so the worker does not
// acknowledge the job a second time.
type QueueClaim struct {
	ID         string
	Fence      int64
	completed  *atomic.Bool
	completing *atomic.Bool
}

type queueClaimKey struct{}

// WithQueueClaim binds a claim to ctx.
func WithQueueClaim(ctx context.Context, id string, fence int64) (context.Context, QueueClaim) {
	claim := QueueClaim{ID: id, Fence: fence, completed: new(atomic.Bool), completing: new(atomic.Bool)}
	return context.WithValue(ctx, queueClaimKey{}, claim), claim
}

// QueueClaimFrom returns the claim bound to ctx, if any.
func QueueClaimFrom(ctx context.Context) (QueueClaim, bool) {
	claim, ok := ctx.Value(queueClaimKey{}).(QueueClaim)
	return claim, ok && claim.completed != nil
}

// MarkCompleted records that the handler committed the job's completion itself.
func (c QueueClaim) MarkCompleted() {
	if c.completed != nil {
		c.completed.Store(true)
	}
}

// MarkCompleting records that the handler is committing the job's completion. Its transaction holds the
// job's row lock, so a heartbeat would only wait on it; the worker skips heartbeats from here on.
func (c QueueClaim) MarkCompleting() {
	if c.completing != nil {
		c.completing.Store(true)
	}
}

// Completing reports whether the handler has started committing the job's completion.
func (c QueueClaim) Completing() bool { return c.completing != nil && c.completing.Load() }

// Completed reports whether the handler committed the job's completion itself.
func (c QueueClaim) Completed() bool { return c.completed != nil && c.completed.Load() }
