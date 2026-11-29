package leaderuc

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
)

type recordingObserver struct {
	leader  atomic.Bool
	running atomic.Bool
	mu      sync.Mutex
	ends    map[TaskEnd]int
}

func (o *recordingObserver) ObserveSingletonLeader(leader bool) { o.leader.Store(leader) }
func (o *recordingObserver) ObserveSingletonGroup(running bool) { o.running.Store(running) }
func (o *recordingObserver) ObserveSingletonTaskEnd(outcome TaskEnd) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.ends == nil {
		o.ends = map[TaskEnd]int{}
	}
	o.ends[outcome]++
}

func (o *recordingObserver) count(outcome TaskEnd) int {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.ends[outcome]
}

// TestSupervisorReportsLeadershipGroupAndTaskEnds: the observer sees the leadership view, the group
// start and stop, each restart before escalation, the escalation, and a quarantine on the second one.
func TestSupervisorReportsLeadershipGroupAndTaskEnds(t *testing.T) {
	leadership := &fakeLeadership{}
	obs := &recordingObserver{}
	var failingStarts atomic.Int32
	s := newTestSupervisor(t, leadership, []Task{
		{Name: "survivor", Run: untilCancelled},
		{Name: "failing", Run: func(context.Context) { failingStarts.Add(1) }},
	}, nil)
	s.SetObserver(obs)
	s.SetObserver(nil) // nil keeps the installed observer
	runSupervisor(t, s)
	leadership.leader.Store(true)
	eventually(t, "the leader view", obs.leader.Load)
	eventually(t, "the first escalation", func() bool { return leadership.relinquished.Load() == 1 })
	eventually(t, "the group to be reported stopped", func() bool { return !obs.running.Load() })
	if obs.count(TaskRestarted) != failureLimit-1 || obs.count(TaskEscalated) != 1 {
		t.Fatalf("restarted=%d escalated=%d, want %d and 1", obs.count(TaskRestarted), obs.count(TaskEscalated), failureLimit-1)
	}
	leadership.leader.Store(true)
	eventually(t, "the group to run again", obs.running.Load)
	eventually(t, "the quarantine", func() bool { return obs.count(TaskQuarantined) == 1 })
	leadership.leader.Store(false)
	eventually(t, "the follower view", func() bool { return !obs.leader.Load() })
	eventually(t, "the group to stop on loss", func() bool { return !obs.running.Load() })
}

// TestSupervisorReportsNoLeaderAfterShutdown: a leader that stops reports leader=0 and the group
// stopped, because the elector resigns the lease once Run returns.
func TestSupervisorReportsNoLeaderAfterShutdown(t *testing.T) {
	leadership := &fakeLeadership{}
	obs := &recordingObserver{}
	s := newTestSupervisor(t, leadership, []Task{{Name: "a", Run: untilCancelled}}, nil)
	s.SetObserver(obs)
	cancel, done := runSupervisor(t, s)
	leadership.leader.Store(true)
	eventually(t, "the group to run", obs.running.Load)
	cancel()
	<-done
	if obs.leader.Load() || obs.running.Load() {
		t.Fatalf("leader=%v running=%v after shutdown, want both false", obs.leader.Load(), obs.running.Load())
	}
}
