package worker

import (
	"context"
	"errors"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

type phaseStep struct{ from, to RunPhase }

// recordingObserver keeps every observation in order.
type recordingObserver struct {
	mu          sync.Mutex
	claims      []ClaimOutcome
	claimKinds  []string
	phases      []phaseStep
	results     []RunResult
	transitions []Transition
}

func (o *recordingObserver) ObserveClaim(outcome ClaimOutcome, kind string, _ time.Duration) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.claims = append(o.claims, outcome)
	o.claimKinds = append(o.claimKinds, kind)
}

func (o *recordingObserver) ObserveRunPhase(_ string, from, to RunPhase) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.phases = append(o.phases, phaseStep{from, to})
}

func (o *recordingObserver) ObserveRunResult(_ string, result RunResult, _ time.Duration) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.results = append(o.results, result)
}

func (o *recordingObserver) ObserveTransitionError(_ string, transition Transition) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.transitions = append(o.transitions, transition)
}

func (o *recordingObserver) snapshot() ([]phaseStep, []RunResult, []Transition) {
	o.mu.Lock()
	defer o.mu.Unlock()
	return slices.Clone(o.phases), slices.Clone(o.results), slices.Clone(o.transitions)
}

// errQueue fails one transition with a configured error.
type errQueue struct {
	staleCompleteQueue
	complete, retry, fail, deadletter error
}

func (q *errQueue) Complete(context.Context, string, int64) error { return q.complete }
func (q *errQueue) Retry(context.Context, string, int64, time.Duration) error {
	return q.retry
}
func (q *errQueue) Fail(context.Context, string, int64, time.Duration) error { return q.fail }
func (q *errQueue) Deadletter(context.Context, string, int64) error          { return q.deadletter }

type finalizeFailingHandler struct{}

func (finalizeFailingHandler) Handle(context.Context, ports.QueuedJob) error {
	return errors.New("tool failed")
}
func (finalizeFailingHandler) OnDeadLetter(context.Context, ports.QueuedJob, error) error {
	return errors.New("entity write failed")
}

// TestObserverSeesEveryRunResult: each path through process reports exactly one result, the run
// phases open and close once, and a failed queue or recovery call is counted under its transition.
func TestObserverSeesEveryRunResult(t *testing.T) {
	down := errors.New("database down")
	for _, tc := range []struct {
		name       string
		queue      *errQueue
		handler    Handler
		kind       string
		attempts   int
		want       RunResult
		transition []Transition
		noRun      bool
	}{
		{name: "completed", queue: &errQueue{}, handler: HandlerFunc(func(context.Context, ports.QueuedJob) error { return nil }), want: ResultCompleted},
		{name: "complete lost the claim", queue: &errQueue{complete: ports.ErrStaleLease}, handler: HandlerFunc(func(context.Context, ports.QueuedJob) error { return nil }), want: ResultAbandoned},
		{name: "complete failed", queue: &errQueue{complete: down}, handler: HandlerFunc(func(context.Context, ports.QueuedJob) error { return nil }), want: ResultTransitionFailed, transition: []Transition{TransitionComplete}},
		{name: "retried", queue: &errQueue{}, handler: HandlerFunc(func(context.Context, ports.QueuedJob) error { return ports.ErrRetryable }), want: ResultRetried},
		{name: "retry failed", queue: &errQueue{retry: down}, handler: HandlerFunc(func(context.Context, ports.QueuedJob) error { return ports.ErrRetryable }), want: ResultTransitionFailed, transition: []Transition{TransitionRetry}},
		{name: "requeued", queue: &errQueue{}, handler: HandlerFunc(func(context.Context, ports.QueuedJob) error { return errors.New("x") }), attempts: 1, want: ResultFailed},
		{name: "requeue failed", queue: &errQueue{fail: down}, handler: HandlerFunc(func(context.Context, ports.QueuedJob) error { return errors.New("x") }), attempts: 1, want: ResultTransitionFailed, transition: []Transition{TransitionFail}},
		{name: "dead-lettered", queue: &errQueue{}, handler: HandlerFunc(func(context.Context, ports.QueuedJob) error { return errors.New("x") }), attempts: 3, want: ResultDeadlettered},
		{name: "dead-letter failed", queue: &errQueue{deadletter: down}, handler: HandlerFunc(func(context.Context, ports.QueuedJob) error { return errors.New("x") }), attempts: 3, want: ResultTransitionFailed, transition: []Transition{TransitionDeadletter}},
		{name: "finalize failed", queue: &errQueue{}, handler: finalizeFailingHandler{}, attempts: 3, want: ResultDeadlettered, transition: []Transition{TransitionDeadletterFinalize}},
		{name: "handler lost the claim", queue: &errQueue{}, handler: HandlerFunc(func(context.Context, ports.QueuedJob) error { return ports.ErrStaleLease }), want: ResultAbandoned},
		{name: "unsupported kind", queue: &errQueue{}, kind: "unknown", want: ResultUnsupported, noRun: true},
		{name: "unsupported kind dead-letter failed", queue: &errQueue{deadletter: down}, kind: "unknown", want: ResultTransitionFailed, transition: []Transition{TransitionDeadletter}, noRun: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			obs := &recordingObserver{}
			c := cfg()
			c.Observer = obs
			handlers := map[string]Handler{}
			if tc.handler != nil {
				handlers["scan"] = tc.handler
			}
			kind := tc.kind
			if kind == "" {
				kind = "scan"
			}
			w := New(tc.queue, handlers, c, nil)
			if err := w.process(context.Background(), ports.QueuedJob{ID: "job", Kind: kind, TenantID: "tenant", Fence: 1, Attempts: tc.attempts}); err != nil {
				t.Fatalf("process: %v", err)
			}
			phases, results, transitions := obs.snapshot()
			if len(results) != 1 || results[0] != tc.want {
				t.Fatalf("results = %v, want [%s]", results, tc.want)
			}
			if !slices.Equal(transitions, tc.transition) {
				t.Fatalf("transition errors = %v, want %v", transitions, tc.transition)
			}
			wantPhases := []phaseStep{{PhaseNone, PhaseRunning}, {PhaseRunning, PhaseNone}}
			if tc.noRun {
				wantPhases = nil
			}
			if !slices.Equal(phases, wantPhases) {
				t.Fatalf("phases = %v, want %v", phases, wantPhases)
			}
		})
	}
}

// TestObserverSeesDrainPhases: a run cut off by the drain deadline moves running, draining, cleanup,
// and ends released; the claim loop reports the claim and the empty polls.
func TestObserverSeesDrainPhases(t *testing.T) {
	q := &drainQueue{}
	obs := &recordingObserver{}
	started := make(chan struct{})
	c := drainConfig(40*time.Millisecond, 500*time.Millisecond)
	c.Observer = obs
	w := New(q, map[string]Handler{"scan": HandlerFunc(func(ctx context.Context, _ ports.QueuedJob) error {
		close(started)
		<-ctx.Done()
		return ctx.Err()
	})}, c, nil)
	stop, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := startWorker(w, stop)
	waitFor(t, started, "the handler to start")
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("Run did not return")
	}
	phases, results, _ := obs.snapshot()
	want := []phaseStep{{PhaseNone, PhaseRunning}, {PhaseRunning, PhaseDraining}, {PhaseDraining, PhaseCleanup}, {PhaseCleanup, PhaseNone}}
	if !slices.Equal(phases, want) {
		t.Fatalf("phases = %v, want %v", phases, want)
	}
	if !slices.Equal(results, []RunResult{ResultReleased}) {
		t.Fatalf("results = %v, want [released]", results)
	}
	obs.mu.Lock()
	defer obs.mu.Unlock()
	if len(obs.claims) == 0 || obs.claims[0] != ClaimJob || obs.claimKinds[0] != "scan" {
		t.Fatalf("first claim = %v %v, want claimed scan", obs.claims, obs.claimKinds)
	}
}

type errClaimQueue struct{ staleCompleteQueue }

func (*errClaimQueue) Claim(context.Context, time.Duration, ...string) (*ports.QueuedJob, error) {
	return nil, errors.New("database down")
}

// TestObserverSeesClaimErrorsAndEmptyPolls: a failing claim and an empty queue report their outcome
// with no kind.
func TestObserverSeesClaimErrorsAndEmptyPolls(t *testing.T) {
	for _, tc := range []struct {
		name  string
		queue ports.JobQueue
		want  ClaimOutcome
	}{
		{"error", &errClaimQueue{}, ClaimError},
		{"empty", &staleCompleteQueue{}, ClaimEmpty},
	} {
		t.Run(tc.name, func(t *testing.T) {
			obs := &recordingObserver{}
			c := cfg()
			c.Observer = obs
			w := New(tc.queue, map[string]Handler{"scan": HandlerFunc(func(context.Context, ports.QueuedJob) error { return nil })}, c, nil)
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
			defer cancel()
			_ = w.Run(ctx)
			obs.mu.Lock()
			defer obs.mu.Unlock()
			if len(obs.claims) == 0 {
				t.Fatal("no claim observed")
			}
			for i, outcome := range obs.claims {
				if outcome != tc.want || obs.claimKinds[i] != "" {
					t.Fatalf("claim %d = %s %q, want %s with no kind", i, outcome, obs.claimKinds[i], tc.want)
				}
			}
		})
	}
}

// TestObserverCountsHeartbeatFailures: a heartbeat that fails for a reason other than a lost claim is
// counted, and the run whose lease then expires ends abandoned.
func TestObserverCountsHeartbeatFailures(t *testing.T) {
	q := &failingHeartbeatQueue{}
	obs := &recordingObserver{}
	w := New(q, map[string]Handler{"recon": HandlerFunc(func(ctx context.Context, _ ports.QueuedJob) error {
		<-ctx.Done()
		return ctx.Err()
	})}, Config{Visibility: 40 * time.Millisecond, Poll: 5 * time.Millisecond, Heartbeat: 5 * time.Millisecond, Backoff: 10 * time.Millisecond, MaxAttempts: 3, Observer: obs}, nil)
	if err := w.process(context.Background(), ports.QueuedJob{ID: "job-1", TenantID: "tenant-test", Kind: "recon", Fence: 5}); err != nil {
		t.Fatalf("process: %v", err)
	}
	_, results, transitions := obs.snapshot()
	if len(transitions) == 0 {
		t.Fatal("no heartbeat failure observed")
	}
	for _, transition := range transitions {
		if transition != TransitionHeartbeat {
			t.Fatalf("transition errors = %v, want only heartbeat", transitions)
		}
	}
	if !slices.Equal(results, []RunResult{ResultAbandoned}) {
		t.Fatalf("results = %v, want [abandoned]", results)
	}
}

// TestObserverKeepsAStuckRunInCleanup: a run that outlives the cleanup bound ends cleanup_timeout with
// no handler time, and stays in the cleanup phase because its handler still executes.
func TestObserverKeepsAStuckRunInCleanup(t *testing.T) {
	q := &drainQueue{}
	obs := &recordingObserver{}
	started, release := make(chan struct{}), make(chan struct{})
	defer close(release)
	c := drainConfig(20*time.Millisecond, 40*time.Millisecond)
	c.Observer = obs
	w := New(q, map[string]Handler{"scan": HandlerFunc(func(context.Context, ports.QueuedJob) error {
		close(started)
		<-release // ignores its cancellation
		return nil
	})}, c, nil)
	stop, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := startWorker(w, stop)
	waitFor(t, started, "the handler to start")
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, ErrCleanupTimeout) {
			t.Fatalf("Run() = %v, want ErrCleanupTimeout", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Run did not return")
	}
	phases, results, _ := obs.snapshot()
	want := []phaseStep{{PhaseNone, PhaseRunning}, {PhaseRunning, PhaseDraining}, {PhaseDraining, PhaseCleanup}}
	if !slices.Equal(phases, want) {
		t.Fatalf("phases = %v, want %v (the stuck run stays in cleanup)", phases, want)
	}
	if !slices.Equal(results, []RunResult{ResultCleanupTimeout}) {
		t.Fatalf("results = %v, want [cleanup_timeout]", results)
	}
}

// cancelledHeartbeatQueue holds every heartbeat until its context ends and reports the cancellation.
type cancelledHeartbeatQueue struct {
	errQueue
	inFlight chan struct{}
	once     sync.Once
}

func (q *cancelledHeartbeatQueue) Heartbeat(ctx context.Context, _ string, _ int64, _ time.Duration) error {
	q.once.Do(func() { close(q.inFlight) })
	<-ctx.Done()
	return ctx.Err()
}

// TestObserverIgnoresAHeartbeatCutOffByTheRunEnd: a heartbeat in flight when the handler returns is
// cancelled with the run; that is not a failed heartbeat.
func TestObserverIgnoresAHeartbeatCutOffByTheRunEnd(t *testing.T) {
	q := &cancelledHeartbeatQueue{inFlight: make(chan struct{})}
	obs := &recordingObserver{}
	w := New(q, map[string]Handler{"scan": HandlerFunc(func(context.Context, ports.QueuedJob) error {
		<-q.inFlight
		return nil
	})}, Config{Visibility: time.Second, Heartbeat: 2 * time.Millisecond, Poll: 5 * time.Millisecond, Backoff: 10 * time.Millisecond, MaxAttempts: 3, Observer: obs}, nil)
	if err := w.process(context.Background(), ports.QueuedJob{ID: "job", Kind: "scan", TenantID: "tenant", Fence: 1}); err != nil {
		t.Fatalf("process: %v", err)
	}
	_, results, transitions := obs.snapshot()
	if len(transitions) != 0 || !slices.Equal(results, []RunResult{ResultCompleted}) {
		t.Fatalf("transitions = %v results = %v, want none and [completed]", transitions, results)
	}
}

// releaseFailingQueue fails the drain release with a database error.
type releaseFailingQueue struct{ drainQueue }

func (q *releaseFailingQueue) Retry(context.Context, string, int64, time.Duration) error {
	return errors.New("database down")
}

// TestObserverCountsAFailedRelease: a drained run whose release fails is a transition failure.
func TestObserverCountsAFailedRelease(t *testing.T) {
	q := &releaseFailingQueue{}
	obs := &recordingObserver{}
	started := make(chan struct{})
	c := drainConfig(20*time.Millisecond, 500*time.Millisecond)
	c.Observer = obs
	w := New(q, map[string]Handler{"scan": HandlerFunc(func(ctx context.Context, _ ports.QueuedJob) error {
		close(started)
		<-ctx.Done()
		return ctx.Err()
	})}, c, nil)
	stop, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := startWorker(w, stop)
	waitFor(t, started, "the handler to start")
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("Run did not return")
	}
	_, results, transitions := obs.snapshot()
	if !slices.Equal(results, []RunResult{ResultTransitionFailed}) || !slices.Equal(transitions, []Transition{TransitionRelease}) {
		t.Fatalf("results = %v transitions = %v, want [transition_failed] and [release]", results, transitions)
	}
}
