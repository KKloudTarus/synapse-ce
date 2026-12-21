// Package worker is the durable-queue claim-loop: it pulls jobs from a
// ports.JobQueue, dispatches each to a Handler registered by Kind, heartbeats long runs
// so their lease does not expire mid-flight, and Completes or Fails (with backoff) the
// job. It is the process body of synapse-worker, and reusable in-process. It owns no
// business logic – the handlers (recon/SCA) carry the same gate/audit/
// evidence invariants as the synchronous path.
package worker

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"runtime/debug"
	"sync"
	"sync/atomic"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

// Handler processes one claimed job. A nil error means success (the job is Completed);
// any error requeues the job with backoff until MaxAttempts is reached. Handlers must be
// IDEMPOTENT: at-least-once delivery means a job can run more than once (e.g. after a
// crash mid-run), and recon hits real hosts.
type Handler interface {
	Handle(ctx context.Context, job ports.QueuedJob) error
}

// HandlerFunc adapts a function to Handler.
type HandlerFunc func(ctx context.Context, job ports.QueuedJob) error

// Handle calls f.
func (f HandlerFunc) Handle(ctx context.Context, job ports.QueuedJob) error { return f(ctx, job) }

// DeadLetterer is an optional capability a Handler may implement after the fenced queue
// transition has successfully dead-lettered a terminally failed job. Running it after the
// fence check prevents a stale worker from finalizing entity state owned by a newer claim.
// Best-effort: an OnDeadLetter error is logged after the authoritative queue transition.
type DeadLetterer interface {
	OnDeadLetter(ctx context.Context, job ports.QueuedJob, cause error) error
}

// RetryDirective lets a handler classify a transport failure without changing
// retry behavior for existing job kinds. Terminal failures dead-letter now;
// RetryAfter schedules the durable queue without sleeping a worker goroutine.
type RetryDirective interface {
	error
	RetryAfter() time.Duration
	Terminal() bool
}

type retryBudget interface{ MaxAttempts() int }

// ErrCleanupTimeout reports a run that did not stop within Config.CleanupTimeout after the worker
// cancelled it. Run returns it at once and claims nothing more: the run may still be executing, so
// the caller must end the process and leave the claim to recover through its lease.
var ErrCleanupTimeout = errors.New("worker: cancelled run did not stop within the cleanup timeout")

// Config tunes the loop; zero values fall back to sane defaults.
//
// The context passed to Run is the stop-claim context. Cancelling it stops new claims at once. A run
// in flight keeps its own context, heartbeat, and handler limits for up to DrainTimeout, and is then
// cancelled. Once the worker cancels a run, on drain expiry or on lease loss, it waits at most
// CleanupTimeout for the handler to return.
type Config struct {
	Visibility  time.Duration // lease per claim
	Poll        time.Duration // idle sleep when the queue is empty
	Heartbeat   time.Duration // lease-extension interval for an in-flight job
	Backoff     time.Duration // base requeue delay on failure
	MaxAttempts int           // give up (dead-letter) after this many deliveries
	// DrainTimeout (D) is how long an in-flight run may continue after claims stop. Zero cancels the
	// run as soon as claims stop.
	DrainTimeout time.Duration
	// CleanupTimeout (C) bounds the wait for a cancelled run to return. Zero waits without a bound.
	CleanupTimeout time.Duration
	// StopTimeout is the time from the start of a stop to the process's own shutdown deadline. Once
	// claims stop, every lease extension ends exactly there: a run that outlives C keeps executing
	// until the process exits, and its claim must not be free for another worker before then. Zero,
	// or a value below D + C, uses D + C.
	StopTimeout time.Duration
	// Observer receives claim-loop telemetry. Nil observes nothing.
	Observer Observer
}

// stopBudget is the lease budget from the start of a stop: StopTimeout, never less than D + C.
func (c Config) stopBudget() time.Duration {
	if floor := c.DrainTimeout + c.CleanupTimeout; c.StopTimeout < floor {
		return floor
	}
	return c.StopTimeout
}

func (c *Config) withDefaults() {
	if c.Visibility <= 0 {
		c.Visibility = 2 * time.Minute
	}
	if c.Poll <= 0 {
		c.Poll = ports.DefaultJobPoll
	}
	if c.Heartbeat <= 0 {
		c.Heartbeat = c.Visibility / 3
	}
	if c.Backoff <= 0 {
		c.Backoff = ports.DefaultJobBackoff
	}
	if c.MaxAttempts <= 0 {
		c.MaxAttempts = 5
	}
	if c.Observer == nil {
		c.Observer = noopObserver{}
	}
}

// Worker runs the claim/dispatch/complete loop over a JobQueue.
type Worker struct {
	queue    ports.JobQueue
	handlers map[string]Handler
	cfg      Config
	log      *slog.Logger
}

// New builds a worker. handlers maps job Kind → Handler.
func New(queue ports.JobQueue, handlers map[string]Handler, cfg Config, log *slog.Logger) *Worker {
	cfg.withDefaults()
	if log == nil {
		log = slog.Default()
	}
	return &Worker{queue: queue, handlers: handlers, cfg: cfg, log: log}
}

// Run claims and processes jobs until ctx is cancelled. ctx only stops claims: the job in flight
// drains for up to Config.DrainTimeout, then Run returns. It never returns on a transient queue
// error – it logs and keeps polling – so a brief DB blip doesn't kill the worker. It returns
// ErrCleanupTimeout when a cancelled run outlives Config.CleanupTimeout.
func (w *Worker) Run(ctx context.Context) error {
	// The handler set is fixed for the worker's life, so the claim filter is built once.
	kinds := w.kinds()
	w.log.Info("worker started", "kinds", kinds, "visibility", w.cfg.Visibility)
	for {
		if ctx.Err() != nil {
			w.log.Info("worker stopped")
			return ctx.Err()
		}
		started := time.Now()
		job, err := w.queue.Claim(ctx, w.cfg.Visibility, kinds...)
		elapsed := time.Since(started)
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			w.cfg.Observer.ObserveClaim(ClaimError, "", elapsed)
			w.log.Error("claim failed", "err", err)
			w.sleep(ctx, w.cfg.Poll)
			continue
		}
		if job == nil {
			w.cfg.Observer.ObserveClaim(ClaimEmpty, "", elapsed)
			w.sleep(ctx, w.cfg.Poll) // queue empty
			continue
		}
		w.cfg.Observer.ObserveClaim(ClaimJob, job.Kind, elapsed)
		if err := w.process(ctx, *job); err != nil {
			return err
		}
	}
}

// safeHandle runs a job handler, converting a PANIC into an error so one poisoned job – e.g. a crafted
// container image that panics a stdlib binary/archive parser in the SCA handler – fails and retries through
// the normal path instead of unwinding out of the claim loop and crashing the shared worker process.
func (w *Worker) safeHandle(ctx context.Context, h Handler, job ports.QueuedJob) (err error) {
	defer func() {
		if r := recover(); r != nil {
			w.log.Error("job handler panicked – failing job", "kind", job.Kind, "job", job.ID, "panic", r, "stack", string(debug.Stack()))
			err = fmt.Errorf("handler panicked: %v", r)
		}
	}()
	return h.Handle(ctx, job)
}

// process dispatches one job, heartbeating its lease until the handler returns, then
// Completes or Fails it. stop is the stop-claim context: the run does not inherit its
// cancellation. Once stop ends, the run drains for up to Config.DrainTimeout. It returns
// ErrCleanupTimeout when a run the worker cancelled does not return within Config.CleanupTimeout.
func (w *Worker) process(stop context.Context, job ports.QueuedJob) error {
	obs := w.cfg.Observer
	if job.TenantID.IsZero() {
		// Defensive guard: durable Enqueue requires a tenant and the tenant-scoped claim never
		// returns a tenant-less row, so this is unreachable in practice. If it ever fired we could
		// not park the job either — every queue mutation is tenant-scoped (RLS) and there is no
		// tenant to scope one with – so skip it and log loudly rather than claim a terminal
		// transition we cannot make.
		w.log.Error("job has no tenant – skipping (cannot tenant-scope a terminal transition)", "kind", job.Kind, "job", job.ID)
		obs.ObserveRunResult(job.Kind, ResultAbandoned, 0)
		return nil
	}
	// The run keeps the stop context's values and drops its cancellation: a shutdown stops claims,
	// and the drain deadline decides when the run itself is cancelled.
	jobCtx := shared.WithTenant(context.WithoutCancel(stop), job.TenantID)
	// Every queue transition below runs under txCtx: once claims stop it ends D + C later, so a hung
	// queue call cannot hold the worker past its stop budget.
	txCtx, endTransitions := w.transitionContext(stop, jobCtx)
	defer endTransitions()
	h, ok := w.handlers[job.Kind]
	if !ok {
		// Unknown kind: there is no handler in this build. The claim filters by the handler kinds, so
		// this is a handler-set mismatch, not routing. Dead-letter it so it neither spins nor reads as
		// done: a completed job that no handler ran would hide a misconfigured role (#1559).
		w.log.Error("no handler for job kind, dead-lettering job", "reason", "unsupported_kind", "kind", job.Kind, "job", job.ID)
		err := w.queue.Deadletter(txCtx, job.ID, job.Fence)
		if err != nil {
			w.log.Error("dead-letter unsupported job kind failed", "kind", job.Kind, "job", job.ID, "err", err)
		}
		obs.ObserveRunResult(job.Kind, w.settle(job.Kind, TransitionDeadletter, err, ResultUnsupported), 0)
		return nil
	}

	// The handler runs under a claim-scoped context the heartbeat cancels the moment the lease
	// is lost. Without this a reclaimed job's handler keeps executing – hitting real hosts and
	// publishing domain state or evidence – while another worker owns the job at a newer fence.
	// The cancellation cause tells the handler why its run stopped: ports.ErrStaleLease on lease loss,
	// ports.ErrDrainExpired when the drain deadline passed.
	claimCtx, abandonClaim := context.WithCancelCause(jobCtx)
	defer abandonClaim(nil)
	// The claim travels with the handler so a handler that commits its terminal state and the queue
	// acknowledgement in one transaction can say so; the worker then does not complete the job again.
	claimCtx, claim := ports.WithQueueClaim(claimCtx, job.ID, job.Fence)
	// Lease loss is recorded explicitly: the claim context is also cancelled on the normal path
	// (handler returned, shutdown), so its error cannot distinguish the two.
	var leaseLost atomic.Bool
	// stopDeadline is the process's shutdown deadline in Unix nanoseconds, zero until claims stop. The
	// heartbeat reads it so the lease ends exactly there; kick makes it renew at once when the drain
	// starts, so the claim covers a run that outlives C until the process exits.
	var stopDeadline atomic.Int64
	kick := make(chan struct{}, 1)
	hbDone := make(chan struct{})
	go func() {
		defer close(hbDone)
		w.heartbeat(claimCtx, claim, func() {
			leaseLost.Store(true)
			abandonClaim(ports.ErrStaleLease)
		}, func() (time.Time, bool) {
			if n := stopDeadline.Load(); n != 0 {
				return time.Unix(0, n), true
			}
			return time.Time{}, false
		}, kick, job.Kind)
	}()
	onDrain := func(start time.Time) {
		stopDeadline.Store(start.Add(w.cfg.stopBudget()).UnixNano())
		select {
		case kick <- struct{}{}:
		default:
		}
	}
	// With no drain (D == 0) the shutdown cancels the run plainly, as before this contract existed, so
	// handlers keep their old accounting. Only a real drain deadline carries ports.ErrDrainExpired.
	var drainCause error
	if w.cfg.DrainTimeout > 0 {
		drainCause = ports.ErrDrainExpired
	}

	phase := &phaseTracker{observer: obs, kind: job.Kind}
	phase.move(PhaseRunning)
	started := time.Now()
	result := make(chan error, 1) // buffered: a handler that outlives the cleanup bound must not block
	go func() { result <- w.safeHandle(claimCtx, h, job) }()
	out := w.await(stop, claimCtx, func() { abandonClaim(drainCause) }, onDrain, job, result, phase)
	// Stop heartbeating and join the goroutine before acting on the result, so the lease-loss
	// signal cannot land after we have decided the job's terminal state.
	abandonClaim(nil)
	<-hbDone
	if !out.returned {
		// The handler ignored its cancellation past the cleanup bound. Publish nothing: the claim
		// recovers through its lease once this process exits. The run stays in the cleanup phase, since
		// its handler still executes until the process exits, and it has no handler wall time.
		w.log.Error("cancelled job did not stop within the cleanup timeout – leaving the claim to lease recovery",
			"kind", job.Kind, "job", job.ID, "cleanup_timeout", w.cfg.CleanupTimeout, "lease_lost", leaseLost.Load())
		obs.ObserveRunResult(job.Kind, ResultCleanupTimeout, 0)
		return ErrCleanupTimeout
	}
	elapsed := time.Since(started)
	phase.move(PhaseNone)
	outcome := ResultCompleted
	defer func() { obs.ObserveRunResult(job.Kind, outcome, elapsed) }()
	err := out.err

	// A handler that committed the job's completion itself is done, whatever the heartbeat saw after
	// the commit: a heartbeat against a job already marked done reads as a lost lease.
	if err == nil && claim.Completed() {
		return nil
	}
	// The lease was lost mid-flight: another worker owns this job at a newer fence. Abandon it
	// silently without publishing terminal state or evidence.
	if leaseLost.Load() {
		w.log.Warn("job claim was lost during execution – abandoning", "kind", job.Kind, "job", job.ID)
		outcome = ResultAbandoned
		return nil
	}
	if out.drainExpired && w.cfg.DrainTimeout > 0 {
		// The drain deadline cancelled this run, so its result says nothing about the job: a handler
		// that swallowed the cancellation may report success for work it never finished. Release the
		// claim through its fence without spending an attempt, so a live worker reruns it. A stale
		// owner gets ErrStaleLease and publishes nothing. With no drain (D == 0) the result takes the
		// paths below, exactly as before: ErrRetryable is retried, any other error fails the attempt.
		outcome = w.settle(job.Kind, TransitionRelease, w.release(txCtx, job, err), ResultReleased)
		return nil
	}
	if errors.Is(err, ports.ErrStaleLease) {
		// The handler found its claim already lost when it tried to commit: another worker owns the job,
		// or its lease expired. Acknowledging it now would mark done a job whose outcome was never written.
		w.log.Warn("handler reports the job claim was lost – abandoning", "kind", job.Kind, "job", job.ID, "err", err)
		outcome = ResultAbandoned
		return nil
	}
	if errors.Is(err, ports.ErrRetryable) {
		rerr := w.queue.Retry(txCtx, job.ID, job.Fence, w.cfg.Backoff)
		if rerr != nil {
			if errors.Is(rerr, ports.ErrStaleLease) {
				w.log.Warn("job was reclaimed by another worker – abandoning", "job", job.ID, "err", rerr)
			} else {
				w.log.Error("retryable job release failed", "job", job.ID, "err", rerr)
			}
		}
		outcome = w.settle(job.Kind, TransitionRetry, rerr, ResultRetried)
		return nil
	}
	if err == nil {
		outcome = w.settle(job.Kind, TransitionComplete, w.complete(txCtx, job.ID, job.Fence), ResultCompleted)
		return nil
	}
	retryIn := w.cfg.Backoff
	terminal := false
	maxAttempts := w.cfg.MaxAttempts
	var directive RetryDirective
	if errors.As(err, &directive) {
		terminal = directive.Terminal()
		if directive.RetryAfter() > 0 {
			retryIn = directive.RetryAfter()
		}
		if budget, ok := directive.(retryBudget); ok && budget.MaxAttempts() > 0 {
			maxAttempts = budget.MaxAttempts()
		}
	}
	if terminal || job.Attempts >= maxAttempts {
		w.log.Error("job failed permanently – dead-lettering", "kind", job.Kind, "job", job.ID, "attempts", job.Attempts, "err", err)
		// Claim the terminal transition through the fence FIRST. A worker whose lease expired
		// must never drive the backing entity terminal: another worker may already own this job
		// at a newer fence, and the domain repositories are unconditional upserts that would
		// clobber its live run. ErrStaleLease here means we lost the job – abandon silently.
		if derr := w.queue.Deadletter(txCtx, job.ID, job.Fence); derr != nil {
			if errors.Is(derr, ports.ErrStaleLease) {
				w.log.Warn("job was reclaimed by another worker – abandoning", "job", job.ID, "err", derr)
			} else {
				w.log.Error("dead-letter failed", "job", job.ID, "err", derr)
			}
			outcome = w.settle(job.Kind, TransitionDeadletter, derr, ResultDeadlettered)
			return nil
		}
		outcome = ResultDeadlettered
		// Terminal FAILED state (not done) is now recorded, so an abandoned authorized scan stays
		// operator-visible + queryable. Drive the backing domain entity terminal too, so a
		// reconciler keyed on the entity's status stops re-enqueuing it – closing the
		// dead-letter → re-drive livelock. Best-effort + logged; a crash between the two leaves
		// the entity to the existing stranded-job reconciler.
		if dl, ok := h.(DeadLetterer); ok {
			if derr := dl.OnDeadLetter(txCtx, job, err); derr != nil {
				obs.ObserveTransitionError(job.Kind, TransitionDeadletterFinalize)
				w.log.Error("dead-letter entity finalize failed", "kind", job.Kind, "job", job.ID, "err", derr)
			}
		}
		return nil
	}
	w.log.Warn("job failed – requeueing with backoff", "kind", job.Kind, "job", job.ID, "attempt", job.Attempts, "err", err)
	ferr := w.queue.Fail(txCtx, job.ID, job.Fence, retryIn)
	if ferr != nil {
		if errors.Is(ferr, ports.ErrStaleLease) {
			w.log.Warn("job was reclaimed by another worker – abandoning", "job", job.ID, "err", ferr)
		} else {
			w.log.Error("requeue failed", "job", job.ID, "err", ferr)
		}
	}
	outcome = w.settle(job.Kind, TransitionFail, ferr, ResultFailed)
	return nil
}

// settle maps a queue transition's error onto the run result: success keeps want, a lost claim is
// abandoned, and any other error is a transition failure the observer counts.
func (w *Worker) settle(kind string, transition Transition, err error, want RunResult) RunResult {
	switch {
	case err == nil:
		return want
	case errors.Is(err, ports.ErrStaleLease):
		return ResultAbandoned
	default:
		w.cfg.Observer.ObserveTransitionError(kind, transition)
		return ResultTransitionFailed
	}
}

// phaseTracker reports one run's phase changes. Only the goroutine running process touches it.
type phaseTracker struct {
	observer Observer
	kind     string
	phase    RunPhase
}

func (p *phaseTracker) move(to RunPhase) {
	if p == nil || p.phase == to {
		return
	}
	p.observer.ObserveRunPhase(p.kind, p.phase, to)
	p.phase = to
}

// heartbeat extends the job's lease on an interval until its context is cancelled (the
// handler returned). Each extension runs under a bounded timeout derived from the visibility
// lease so a stalled queue call cannot leak this goroutine or delay lease-loss detection.
// Losing the lease calls abandon, cancelling the handler: another worker owns the job now, and
// continued execution would hit real hosts and publish state behind that worker's back.
//
// deadline reports the process's shutdown deadline once claims have stopped. From then on every
// extension ends exactly at it, whatever Visibility is: the claim covers a run that outlives C until
// the process exits, and is free for another worker right after. No heartbeat is sent at or after
// it. kick requests one renewal at once, when the drain starts.
func (w *Worker) heartbeat(ctx context.Context, claim ports.QueueClaim, abandon context.CancelFunc, deadline func() (time.Time, bool), kick <-chan struct{}, kind string) {
	id, fence := claim.ID, claim.Fence
	t := time.NewTicker(w.cfg.Heartbeat)
	defer t.Stop()
	leaseDeadline := time.Now().Add(w.cfg.Visibility)
	for {
		select {
		case <-ctx.Done():
			return
		case <-kick:
			kick = nil
		case <-t.C:
		}
		if ctx.Err() != nil {
			// The run ended while the tick was pending; select picks among ready cases at random.
			return
		}
		extend := w.cfg.Visibility
		if until, ok := deadline(); ok {
			extend = time.Until(until)
			if extend <= 0 {
				return
			}
		}
		if claim.Completing() {
			// The handler's completion transaction holds this job's row lock and decides its fate:
			// a heartbeat would block on it and then read the committed job as a lost lease.
			continue
		}
		remaining := time.Until(leaseDeadline)
		if remaining <= 0 {
			w.log.Warn("job lease expired after heartbeat failure – abandoning", "job", id)
			abandon()
			return
		}
		// A heartbeat cannot wait beyond the last lease known to be authoritative. If the
		// queue is unavailable through that deadline, another worker may reclaim this job.
		hbCtx, cancel := context.WithTimeout(ctx, remaining)
		err := w.queue.Heartbeat(hbCtx, id, fence, extend)
		cancel()
		if err == nil {
			leaseDeadline = time.Now().Add(extend)
			continue
		}
		if errors.Is(err, ports.ErrStaleLease) {
			w.log.Warn("job was reclaimed by another worker – abandoning", "job", id, "err", err)
			abandon()
			return
		}
		if ctx.Err() == nil {
			// A call cut off because the run ended is not a failed heartbeat.
			w.cfg.Observer.ObserveTransitionError(kind, TransitionHeartbeat)
		}
		w.log.Warn("heartbeat failed", "job", id, "err", err)
		if time.Now().After(leaseDeadline) {
			w.log.Warn("job lease expired after heartbeat failure – abandoning", "job", id)
			abandon()
			return
		}
	}
}

// runOutcome is how a run ended. returned is false when the handler outlived the cleanup bound;
// err is then meaningless. drainExpired is true when the drain deadline cancelled the run.
type runOutcome struct {
	err          error
	returned     bool
	drainExpired bool
}

// transitionContext bounds the queue transitions that follow a run. It has no deadline while the
// worker claims. Once stop ends it ends D + C later, the same budget the run itself has, so the
// worker never outlives its stop timeout on a hung queue call. With no cleanup bound (C == 0) it
// never ends, as before.
func (w *Worker) transitionContext(stop, base context.Context) (context.Context, func()) {
	ctx, cancel := context.WithCancel(context.WithoutCancel(base))
	if w.cfg.CleanupTimeout <= 0 {
		return ctx, cancel
	}
	budget := w.cfg.DrainTimeout + w.cfg.CleanupTimeout
	var mu sync.Mutex
	var timer *time.Timer
	ended := false
	unwatch := context.AfterFunc(stop, func() {
		mu.Lock()
		defer mu.Unlock()
		if !ended {
			timer = time.AfterFunc(budget, cancel)
		}
	})
	return ctx, func() {
		unwatch()
		mu.Lock()
		ended = true
		if timer != nil {
			timer.Stop()
		}
		mu.Unlock()
		cancel()
	}
}

// await waits for the handler's result. It starts the drain deadline when stop ends, cancels the run
// when that deadline passes, and bounds the wait for a cancelled run by Config.CleanupTimeout. The
// run is cancelled by the drain deadline or by the heartbeat on lease loss; either starts the bound.
// onDrain is called with the time the drain started.
func (w *Worker) await(stop, run context.Context, cancelRun context.CancelFunc, onDrain func(time.Time), job ports.QueuedJob, result <-chan error, phase *phaseTracker) runOutcome {
	var out runOutcome
	draining := stop.Done()
	cancelled := run.Done()
	var drainExpired, cleanupExpired <-chan time.Time
	var timers []*time.Timer
	defer func() {
		for _, t := range timers {
			t.Stop()
		}
	}()
	after := func(d time.Duration) <-chan time.Time {
		t := time.NewTimer(d)
		timers = append(timers, t)
		return t.C
	}
	for {
		select {
		case err := <-result:
			out.err, out.returned = err, true
			return out
		case <-draining:
			draining = nil
			phase.move(PhaseDraining)
			onDrain(time.Now())
			w.log.Info("claims stopped – draining in-flight job", "kind", job.Kind, "job", job.ID, "drain_timeout", w.cfg.DrainTimeout)
			drainExpired = after(w.cfg.DrainTimeout)
		case <-drainExpired:
			drainExpired = nil
			// A handler that returned just as the deadline fired keeps its result.
			select {
			case err := <-result:
				out.err, out.returned = err, true
				return out
			default:
			}
			out.drainExpired = true
			w.log.Warn("drain deadline passed – cancelling in-flight job", "kind", job.Kind, "job", job.ID, "drain_timeout", w.cfg.DrainTimeout)
			cancelRun()
		case <-cancelled:
			cancelled = nil
			draining, drainExpired = nil, nil // the run is already cancelled; nothing is left to drain
			phase.move(PhaseCleanup)
			if w.cfg.CleanupTimeout > 0 {
				cleanupExpired = after(w.cfg.CleanupTimeout)
			}
		case <-cleanupExpired:
			return out
		}
	}
}

// release hands a drained job back to the queue through its fence without consuming an attempt. ctx
// is the transition context, so the release cannot stretch shutdown past D + C. It returns the
// queue's error so the caller can classify the run.
func (w *Worker) release(ctx context.Context, job ports.QueuedJob, cause error) error {
	if err := w.queue.Retry(ctx, job.ID, job.Fence, 0); err != nil {
		if errors.Is(err, ports.ErrStaleLease) {
			w.log.Warn("drained job was reclaimed by another worker – abandoning", "job", job.ID, "err", err)
			return err
		}
		w.log.Error("drained job release failed – leaving the claim to lease recovery", "job", job.ID, "err", err)
		return err
	}
	w.log.Info("drained job released for another worker", "kind", job.Kind, "job", job.ID, "cause", cause)
	return nil
}

func (w *Worker) complete(ctx context.Context, id string, fence int64) error {
	err := w.queue.Complete(ctx, id, fence)
	if err != nil {
		if errors.Is(err, ports.ErrStaleLease) {
			w.log.Warn("job was reclaimed by another worker – abandoning", "job", id, "err", err)
			return err
		}
		w.log.Error("complete failed", "job", id, "err", err)
	}
	return err
}

// sleep waits d, returning early if ctx is cancelled.
func (w *Worker) sleep(ctx context.Context, d time.Duration) {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
	case <-t.C:
	}
}

func (w *Worker) kinds() []string {
	out := make([]string, 0, len(w.handlers))
	for k := range w.handlers {
		out = append(out, k)
	}
	return out
}

// Enqueuer is the write side a use case uses to defer work to the worker. It is
// the subset of ports.JobQueue producers need.
type Enqueuer interface {
	Enqueue(ctx context.Context, kind string, payload []byte) (string, error)
}

var _ Enqueuer = (ports.JobQueue)(nil)
