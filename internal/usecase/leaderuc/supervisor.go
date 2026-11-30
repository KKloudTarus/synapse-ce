package leaderuc

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"runtime/debug"
	"sync"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
)

// Leadership is the view of a lease a Supervisor needs: whether this instance holds it, and a way to give
// it up. *Elector implements it.
type Leadership interface {
	IsLeader() bool
	Relinquish(ctx context.Context, reason string)
}

// Task is one singleton the group runs while this instance leads. It runs until ctx ends; returning
// before that is a failure of the group.
type Task struct {
	Name string
	Run  func(ctx context.Context)
}

// Restart policy of a task that returns or panics while the group runs: it is restarted alone after a
// backoff that doubles from restartBackoff, and a task that fails failureLimit times within
// failureWindow escalates to the whole group.
const (
	restartBackoff = time.Second
	maxBackoff     = 30 * time.Second
	failureLimit   = 3
	failureWindow  = 10 * time.Minute
)

// Supervisor runs a group of singleton tasks only while this instance holds the lease (#1559 section 4).
// When leadership is lost it cancels the whole group and waits for every task to return within
// StopBound. A task that returns or panics while it leads is restarted on its own with a backoff, so one
// faulty singleton does not starve the others; once it has failed failureLimit times within
// failureWindow the supervisor stops the group and relinquishes the lease, so another instance takes
// over with a fresh group. A task that escalates a second time on the same instance is quarantined
// rather than escalated again: a failure that follows the lease is in shared state, and handing the
// lease around would only stop every other singleton with it. A quarantined task is still retried at
// the longest backoff. A group that does not stop
// within StopBound calls Stuck: its tasks may still be mutating, so the process must not keep running
// them alongside the next leader's.
type Supervisor struct {
	leadership Leadership
	tasks      []Task
	stopBound  time.Duration
	poll       time.Duration
	stuck      func(error)
	log        *slog.Logger
	// backoff is the first restart delay of a failed task; tests shorten it.
	backoff time.Duration
	// escalated names the tasks that already made this instance relinquish once. A task that escalates
	// again fails on whichever instance runs it, as a fault in shared data does, so it is quarantined
	// instead: the lease and the other singletons stay. Guarded by escalatedMu.
	escalatedMu sync.Mutex
	escalated   map[string]time.Time
	// now reads the time for the restart policy; tests replace it.
	now func() time.Time
	// observer receives telemetry; set before Run.
	observer Observer
}

// escalationMemory is how long a task's escalation is remembered. A task that escalates again within it
// is quarantined; one that escalates after it is treated as a new failure and may move the lease again.
const escalationMemory = time.Hour

// NewSupervisor validates its inputs. stuck is called at most once, from the supervisor's goroutine,
// when a group outlives stopBound; the composition root exits the process there.
func NewSupervisor(leadership Leadership, tasks []Task, stopBound, poll time.Duration, stuck func(error), log *slog.Logger) (*Supervisor, error) {
	if leadership == nil || stuck == nil || log == nil {
		return nil, fmt.Errorf("%w: supervisor needs leadership, a stuck handler and a logger", shared.ErrValidation)
	}
	if stopBound <= 0 || poll <= 0 {
		return nil, fmt.Errorf("%w: supervisor needs a positive stop bound and poll interval", shared.ErrValidation)
	}
	for _, task := range tasks {
		if task.Name == "" || task.Run == nil {
			return nil, fmt.Errorf("%w: every singleton task needs a name and a function", shared.ErrValidation)
		}
	}
	return &Supervisor{leadership: leadership, tasks: tasks, stopBound: stopBound, poll: poll, stuck: stuck, log: log, backoff: restartBackoff, escalated: map[string]time.Time{}, now: time.Now, observer: noopObserver{}}, nil
}

// SetObserver installs the telemetry observer. Call it before Run; nil keeps the no-op observer.
func (s *Supervisor) SetObserver(observer Observer) {
	if observer != nil {
		s.observer = observer
	}
}

// group is one run of every task under one leadership term.
type group struct {
	cancel context.CancelFunc
	done   chan struct{} // closed when every task has returned
	failed chan string   // receives the name of the first task that ended while the group ran
}

func (s *Supervisor) start(ctx context.Context) *group {
	groupCtx, cancel := context.WithCancel(ctx)
	g := &group{cancel: cancel, done: make(chan struct{}), failed: make(chan string, 1)}
	var wait sync.WaitGroup
	for _, task := range s.tasks {
		wait.Add(1)
		// topology: exempt=runs one singleton the leader owns; each task carries its own marker
		go func(task Task) {
			defer wait.Done()
			s.keep(groupCtx, task, g.failed)
		}(task)
	}
	// topology: exempt=joins the singleton group so stop can wait on it
	go func() {
		wait.Wait()
		close(g.done)
	}()
	return g
}

// keep runs task until groupCtx ends, restarting it after each unexpected end with a growing backoff.
// When it has ended failureLimit times within failureWindow it reports its name on failed and stops.
func (s *Supervisor) keep(groupCtx context.Context, task Task, failed chan<- string) {
	var failures []time.Time
	backoff := s.backoff
	for {
		s.runOnce(groupCtx, task)
		if groupCtx.Err() != nil {
			return
		}
		now := s.now()
		recent := failures[:0]
		for _, at := range failures {
			if now.Sub(at) < failureWindow {
				recent = append(recent, at)
			}
		}
		failures = append(recent, now)
		if len(failures) >= failureLimit {
			s.escalatedMu.Lock()
			last, seen := s.escalated[task.Name]
			again := seen && now.Sub(last) < escalationMemory
			s.escalated[task.Name] = now
			s.escalatedMu.Unlock()
			if again {
				s.observer.ObserveSingletonTaskEnd(TaskQuarantined)
				// Quarantined: it no longer escalates, and it is retried at the longest backoff so a fix
				// in the shared state it trips over is picked up without a restart.
				s.log.Error("singleton task quarantined: it kept failing after a takeover; retrying it every backoff while the other singletons keep running", "task", task.Name, "backoff", maxBackoff)
				failures = failures[:0]
				backoff = maxBackoff
				if !sleepCtx(groupCtx, backoff) {
					return
				}
				continue
			}
			s.observer.ObserveSingletonTaskEnd(TaskEscalated)
			select {
			case failed <- task.Name:
			default:
			}
			return
		}
		s.observer.ObserveSingletonTaskEnd(TaskRestarted)
		s.log.Warn("singleton task ended while leading; restarting it", "task", task.Name, "failures", len(failures), "backoff", backoff)
		if !sleepCtx(groupCtx, backoff) {
			return
		}
		backoff = min(backoff*2, maxBackoff)
	}
}

// sleepCtx waits d or until ctx ends, and reports whether it waited the full d.
func sleepCtx(ctx context.Context, d time.Duration) bool {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}

// runOnce runs task, turning a panic into an ordinary end. The panic value can carry tenant data or
// credentials, so only its type and the stack are logged.
func (s *Supervisor) runOnce(ctx context.Context, task Task) {
	defer func() {
		if recovered := recover(); recovered != nil {
			s.log.Error("singleton task panicked", "task", task.Name, "panic_type", fmt.Sprintf("%T", recovered), "stack", string(debug.Stack()))
		}
	}()
	task.Run(ctx)
}

// stop cancels the group and waits for it within the stop bound. It reports whether the group stopped.
func (s *Supervisor) stop(g *group) bool {
	g.cancel()
	timer := time.NewTimer(s.stopBound)
	defer timer.Stop()
	select {
	case <-g.done:
		return true
	case <-timer.C:
		return false
	}
}

// Run supervises until ctx ends, then stops the running group within the bound. It returns when the
// group has stopped, or after calling stuck.
func (s *Supervisor) Run(ctx context.Context) {
	ticker := time.NewTicker(s.poll)
	defer ticker.Stop()
	var running *group
	halt := func(why string) bool {
		if running == nil {
			return true
		}
		g := running
		running = nil
		if s.stop(g) {
			s.observer.ObserveSingletonGroup(false)
			s.log.Info("singleton group stopped", "reason", why)
			return true
		}
		err := fmt.Errorf("singleton group did not stop within %s after %s", s.stopBound, why)
		s.log.Error("singleton group outlived its stop bound", "reason", why, "bound", s.stopBound)
		s.stuck(err)
		return false
	}
	for {
		var failed <-chan string
		if running != nil {
			failed = running.failed
		}
		select {
		case <-ctx.Done():
			// A LeaseGate cancels with ErrGateClosed when another owner took its lease; anything else is
			// a shutdown.
			reason := "shutdown"
			if errors.Is(context.Cause(ctx), ErrGateClosed) {
				reason = ErrGateClosed.Error()
			}
			halt(reason)
			// The elector resigns the lease once Run returns; this instance leads no more.
			s.observer.ObserveSingletonLeader(false)
			return
		case name := <-failed:
			s.log.Error("singleton task kept failing; stopping the group and relinquishing the lease", "task", name, "failures", failureLimit, "window", failureWindow)
			if !halt("task " + name + " ended") {
				return
			}
			s.leadership.Relinquish(ctx, "singleton "+name+" ended")
			s.observer.ObserveSingletonLeader(false)
		case <-ticker.C:
			leader := s.leadership.IsLeader()
			s.observer.ObserveSingletonLeader(leader)
			switch {
			case leader && running == nil:
				running = s.start(ctx)
				s.observer.ObserveSingletonGroup(true)
				s.log.Info("singleton group started", "tasks", len(s.tasks))
			case !leader && running != nil:
				if !halt("leadership lost") {
					return
				}
			}
		}
	}
}
