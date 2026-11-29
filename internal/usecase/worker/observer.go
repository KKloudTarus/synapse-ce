package worker

import "time"

// ClaimOutcome is how one Claim call ended.
type ClaimOutcome string

// Claim outcomes. The set is closed: an Observer may rely on it to bound a label.
const (
	ClaimJob   ClaimOutcome = "claimed"
	ClaimEmpty ClaimOutcome = "empty"
	ClaimError ClaimOutcome = "error"
)

// ClaimOutcomes lists every ClaimOutcome.
func ClaimOutcomes() []ClaimOutcome { return []ClaimOutcome{ClaimJob, ClaimEmpty, ClaimError} }

// RunPhase is where a claimed run is in its life. PhaseNone is before it starts and after it ends.
type RunPhase string

// Run phases. Running is the normal phase. Draining starts when claims stop with the run in flight.
// Cleanup starts when the worker cancelled the run (drain expiry or lease loss) and waits for it.
const (
	PhaseNone     RunPhase = ""
	PhaseRunning  RunPhase = "running"
	PhaseDraining RunPhase = "draining"
	PhaseCleanup  RunPhase = "cleanup"
)

// RunPhases lists every phase a run can be in while it is in flight.
func RunPhases() []RunPhase { return []RunPhase{PhaseRunning, PhaseDraining, PhaseCleanup} }

// RunResult is the outcome of one claimed job as this worker saw it.
type RunResult string

// Run results.
const (
	// ResultCompleted: the job is done, acknowledged by the worker or by the handler's own transaction.
	ResultCompleted RunResult = "completed"
	// ResultRetried: the handler asked for a release without spending an attempt (ErrRetryable).
	ResultRetried RunResult = "retried"
	// ResultFailed: the run failed and the job was requeued with backoff.
	ResultFailed RunResult = "failed"
	// ResultDeadlettered: the run failed terminally and the job is dead-lettered.
	ResultDeadlettered RunResult = "deadlettered"
	// ResultReleased: the drain deadline cancelled the run and the claim was released.
	ResultReleased RunResult = "released"
	// ResultAbandoned: the claim was lost to another worker or to lease expiry; nothing was published.
	ResultAbandoned RunResult = "abandoned"
	// ResultUnsupported: no handler exists for the claimed kind; the job was dead-lettered.
	ResultUnsupported RunResult = "unsupported"
	// ResultCleanupTimeout: a cancelled run did not return within the cleanup bound.
	ResultCleanupTimeout RunResult = "cleanup_timeout"
	// ResultTransitionFailed: the queue transition after the run failed; the claim recovers by lease.
	ResultTransitionFailed RunResult = "transition_failed"
)

// RunResults lists every RunResult.
func RunResults() []RunResult {
	return []RunResult{ResultCompleted, ResultRetried, ResultFailed, ResultDeadlettered, ResultReleased, ResultAbandoned, ResultUnsupported, ResultCleanupTimeout, ResultTransitionFailed}
}

// Transition names a queue or recovery call the worker makes for a claimed job.
type Transition string

// Transitions. DeadletterFinalize is the handler's OnDeadLetter recovery of the backing entity.
const (
	TransitionHeartbeat          Transition = "heartbeat"
	TransitionComplete           Transition = "complete"
	TransitionRetry              Transition = "retry"
	TransitionFail               Transition = "fail"
	TransitionDeadletter         Transition = "deadletter"
	TransitionRelease            Transition = "release"
	TransitionDeadletterFinalize Transition = "deadletter_finalize"
)

// Transitions lists every Transition.
func Transitions() []Transition {
	return []Transition{TransitionHeartbeat, TransitionComplete, TransitionRetry, TransitionFail, TransitionDeadletter, TransitionRelease, TransitionDeadletterFinalize}
}

// Observer receives claim-loop telemetry. Its methods run on the claim path and inside the heartbeat,
// from several claim loops at once: an implementation must be safe for concurrent use, must not block,
// and must do no I/O. kind is a claimed job's Kind, read from the queue row: an implementation that
// turns it into a metric label must map every value outside a fixed set to one overflow value.
type Observer interface {
	// ObserveClaim records one Claim call. kind is empty unless outcome is ClaimJob.
	ObserveClaim(outcome ClaimOutcome, kind string, elapsed time.Duration)
	// ObserveRunPhase records a run moving between phases. A run starts with from == PhaseNone and
	// ends with to == PhaseNone; every start has exactly one end.
	ObserveRunPhase(kind string, from, to RunPhase)
	// ObserveRunResult records a claimed job's outcome and the handler's wall time (zero when no
	// handler ran).
	ObserveRunResult(kind string, result RunResult, elapsed time.Duration)
	// ObserveTransitionError records a queue or recovery call that failed for a reason other than a
	// lost claim.
	ObserveTransitionError(kind string, transition Transition)
}

type noopObserver struct{}

func (noopObserver) ObserveClaim(ClaimOutcome, string, time.Duration)  {}
func (noopObserver) ObserveRunPhase(string, RunPhase, RunPhase)        {}
func (noopObserver) ObserveRunResult(string, RunResult, time.Duration) {}
func (noopObserver) ObserveTransitionError(string, Transition)         {}
