package leaderuc

// TaskEnd is what the supervisor did after a singleton task ended while its group ran.
type TaskEnd string

// Task end outcomes. The set is closed so an Observer can bound a label with it.
const (
	// TaskRestarted: the task is restarted alone after a backoff.
	TaskRestarted TaskEnd = "restarted"
	// TaskEscalated: the task failed too often; the group stops and the lease is relinquished.
	TaskEscalated TaskEnd = "escalated"
	// TaskQuarantined: the task escalated again after a takeover and is retried at the longest backoff.
	TaskQuarantined TaskEnd = "quarantined"
)

// TaskEnds lists every TaskEnd.
func TaskEnds() []TaskEnd { return []TaskEnd{TaskRestarted, TaskEscalated, TaskQuarantined} }

// Observer receives singleton supervision telemetry. Methods run on the supervisor's goroutines and
// must not block or do I/O.
type Observer interface {
	// ObserveSingletonLeader reports the leadership view the supervisor read on its last poll.
	ObserveSingletonLeader(leader bool)
	// ObserveSingletonGroup reports whether the singleton group runs on this instance.
	ObserveSingletonGroup(running bool)
	// ObserveSingletonTaskEnd reports a task that ended while its group ran.
	ObserveSingletonTaskEnd(outcome TaskEnd)
}

type noopObserver struct{}

func (noopObserver) ObserveSingletonLeader(bool)     {}
func (noopObserver) ObserveSingletonGroup(bool)      {}
func (noopObserver) ObserveSingletonTaskEnd(TaskEnd) {}
