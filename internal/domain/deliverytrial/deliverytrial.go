// Package deliverytrial reduces recorded fleet delivery trials to per-client evidence.
//
// A trial is one run of a matched workload through one ingress arrangement: either a dedicated
// ingress per peer or one shared ingress. The input is what the drivers and the store recorded:
// the offered event identities with their schedule, every send attempt with its outcome, and the
// identities the store holds after the drain deadline. Nothing here measures anything live; it
// only reconciles recorded evidence, so the same input always yields the same result.
//
// The reduction keeps client-level and aggregate outcomes apart, gives every offered event one
// exclusive final status after drain, and refuses to pair trials whose workloads differ.
package deliverytrial

import (
	"errors"
	"fmt"
	"slices"
	"sort"
	"time"
)

// Arm names the ingress arrangement a trial ran under.
type Arm string

const (
	// ArmDedicated gives each peer its own ingress to the shared backend.
	ArmDedicated Arm = "dedicated"
	// ArmShared routes every peer through one ingress to the same backend.
	ArmShared Arm = "shared"
)

// Outcome is the recorded result of one send attempt.
type Outcome string

const (
	// OutcomeAccepted means the ingress acknowledged every event in the attempt.
	OutcomeAccepted Outcome = "accepted"
	// OutcomeRateLimited means the ingress refused the attempt with a rate-limit response.
	OutcomeRateLimited Outcome = "rate_limited"
	// OutcomeFailed means the attempt failed for another recorded reason.
	OutcomeFailed Outcome = "failed"
)

// EventStatus is the exclusive final status of one offered event after the drain deadline.
type EventStatus string

const (
	// StatusTimely: acknowledged by the end of the observation interval and stored by drain.
	StatusTimely EventStatus = "timely"
	// StatusLate: stored between trial start and the drain deadline without an acknowledgement
	// inside the interval.
	StatusLate EventStatus = "late"
	// StatusAcknowledgedNotStored: acknowledged, but the store does not hold it after drain.
	StatusAcknowledgedNotStored EventStatus = "acknowledged_not_stored"
	// StatusUnresolved: neither stored by the drain deadline nor acknowledged.
	StatusUnresolved EventStatus = "unresolved"
)

// Statuses lists every final status in report order.
var Statuses = []EventStatus{StatusTimely, StatusLate, StatusAcknowledgedNotStored, StatusUnresolved}

// ErrInvalidTrial reports a trial record that cannot be reconciled.
var ErrInvalidTrial = errors.New("invalid delivery trial")

// ErrUnmatched reports trials that cannot be paired because their workloads differ.
var ErrUnmatched = errors.New("unmatched delivery trials")

// OfferedEvent is one event identity a client was scheduled to send.
type OfferedEvent struct {
	Client      string
	EventID     string
	ScheduledAt time.Time
}

// Attempt is one recorded send of a batch of event identities by one client.
type Attempt struct {
	Client      string
	EventIDs    []string
	SentAt      time.Time
	RespondedAt time.Time
	Outcome     Outcome
	// RetryWait is the wait the client scheduled before this attempt because an earlier
	// attempt was refused. It is zero for a first send.
	RetryWait time.Duration
}

// StoredEvent is one identity the store holds, with the time it was written.
type StoredEvent struct {
	Client   string
	EventID  string
	StoredAt time.Time
}

// Trial is one recorded run of a workload under one arm.
type Trial struct {
	ID string
	// Order is the position of this trial in the original run sequence.
	Order int
	// Pair groups one dedicated and one shared trial of the same workload.
	Pair     int
	Arm      Arm
	Workload string

	Start          time.Time
	ObservationEnd time.Time
	DrainDeadline  time.Time

	Offered  []OfferedEvent
	Attempts []Attempt
	Stored   []StoredEvent

	// Failure preserves recorded failure evidence, such as a driver error. A trial with failure
	// evidence still reduces, but its criteria evaluation is inconclusive.
	Failure string
}

// Latency summarizes acknowledgement latency: first accepted acknowledgement minus schedule.
type Latency struct {
	Samples int
	P50     time.Duration
	P95     time.Duration
	P99     time.Duration
}

// ClientResult is the reduced evidence for one client, or for the whole trial when Client is "".
type ClientResult struct {
	Client  string
	Offered int
	// ScheduledRate is offered events per second of the observation interval.
	ScheduledRate float64
	// AchievedRate is unique timely acknowledgements per second of the observation interval.
	AchievedRate float64
	// TimelyAcks counts unique events acknowledged by the end of the observation interval.
	TimelyAcks int
	// TimelyFraction is TimelyAcks divided by Offered.
	TimelyFraction float64
	// RepeatedAcks counts accepted acknowledgements for an event already acknowledged.
	RepeatedAcks int
	// Refused counts attempts the ingress did not accept.
	Refused int
	// Retries counts attempts that resent at least one event already attempted.
	Retries   int
	RetryWait time.Duration
	Latency   Latency
	Final     map[EventStatus]int
}

// TrialResult is the reduced evidence for one trial.
type TrialResult struct {
	TrialID   string
	Order     int
	Pair      int
	Arm       Arm
	Workload  string
	Failure   string
	Clients   []ClientResult
	Aggregate ClientResult
	// Statuses maps each offered event identity to its final status.
	Statuses map[string]EventStatus
}

type eventState struct {
	client      string
	scheduledAt time.Time
	firstAck    time.Time
	acked       bool
	attempted   bool
	stored      bool
}

// Reduce reconciles one trial. It refuses a record whose identities do not line up: an event
// offered twice, an attempt or stored row for an identity that was never offered, an attempt
// for an identity offered by a different client, or an attempt sent before an event's schedule.
func Reduce(t Trial) (TrialResult, error) {
	if t.ID == "" {
		return TrialResult{}, fmt.Errorf("%w: trial id is empty", ErrInvalidTrial)
	}
	if t.Arm != ArmDedicated && t.Arm != ArmShared {
		return TrialResult{}, fmt.Errorf("%w: trial %s has arm %q", ErrInvalidTrial, t.ID, t.Arm)
	}
	if !t.ObservationEnd.After(t.Start) || t.DrainDeadline.Before(t.ObservationEnd) {
		return TrialResult{}, fmt.Errorf("%w: trial %s needs start < observation end <= drain deadline", ErrInvalidTrial, t.ID)
	}
	events := make(map[string]*eventState, len(t.Offered))
	order := make([]string, 0, len(t.Offered))
	for _, o := range t.Offered {
		if o.Client == "" || o.EventID == "" {
			return TrialResult{}, fmt.Errorf("%w: trial %s offers an event without client or id", ErrInvalidTrial, t.ID)
		}
		if _, dup := events[o.EventID]; dup {
			return TrialResult{}, fmt.Errorf("%w: trial %s offers event %s twice", ErrInvalidTrial, t.ID, o.EventID)
		}
		events[o.EventID] = &eventState{client: o.Client, scheduledAt: o.ScheduledAt}
		order = append(order, o.EventID)
	}

	attempts := slices.Clone(t.Attempts)
	sort.SliceStable(attempts, func(i, j int) bool { return attempts[i].SentAt.Before(attempts[j].SentAt) })
	stats := map[string]*ClientResult{}
	clientStats := func(client string) *ClientResult {
		s, ok := stats[client]
		if !ok {
			s = &ClientResult{Client: client}
			stats[client] = s
		}
		return s
	}
	for _, o := range t.Offered {
		clientStats(o.Client).Offered++
	}
	for _, a := range attempts {
		if err := validAttempt(t.ID, a); err != nil {
			return TrialResult{}, err
		}
		s := clientStats(a.Client)
		resend := false
		for _, id := range a.EventIDs {
			ev, ok := events[id]
			if !ok {
				return TrialResult{}, fmt.Errorf("%w: trial %s attempts unoffered event %s", ErrInvalidTrial, t.ID, id)
			}
			if ev.client != a.Client {
				return TrialResult{}, fmt.Errorf("%w: trial %s: client %s sent event %s offered by %s", ErrInvalidTrial, t.ID, a.Client, id, ev.client)
			}
			// A send before the schedule is a misordered log, and its latency would read as negative.
			if a.SentAt.Before(ev.scheduledAt) {
				return TrialResult{}, fmt.Errorf("%w: trial %s: client %s sent event %s before its schedule", ErrInvalidTrial, t.ID, a.Client, id)
			}
			if ev.attempted {
				resend = true
			}
			ev.attempted = true
		}
		if resend {
			s.Retries++
		}
		s.RetryWait += a.RetryWait
		if a.Outcome != OutcomeAccepted {
			s.Refused++
			continue
		}
		for _, id := range a.EventIDs {
			ev := events[id]
			if ev.acked {
				s.RepeatedAcks++
				// Attempts are ordered by send time, but a later send can be answered first.
				// The first acknowledgement is the earliest response, whichever attempt it was.
				if a.RespondedAt.Before(ev.firstAck) {
					ev.firstAck = a.RespondedAt
				}
				continue
			}
			ev.acked = true
			ev.firstAck = a.RespondedAt
		}
	}
	for _, st := range t.Stored {
		ev, ok := events[st.EventID]
		if !ok {
			return TrialResult{}, fmt.Errorf("%w: trial %s stores unoffered event %s", ErrInvalidTrial, t.ID, st.EventID)
		}
		if ev.client != st.Client {
			return TrialResult{}, fmt.Errorf("%w: trial %s stores event %s for %s, offered by %s", ErrInvalidTrial, t.ID, st.EventID, st.Client, ev.client)
		}
		// A row written before the trial started belongs to an earlier run of the same identities.
		if !st.StoredAt.Before(t.Start) && !st.StoredAt.After(t.DrainDeadline) {
			ev.stored = true
		}
	}

	window := t.ObservationEnd.Sub(t.Start).Seconds()
	statuses := make(map[string]EventStatus, len(events))
	latencies := map[string][]time.Duration{}
	var all []time.Duration
	for _, id := range order {
		ev := events[id]
		timely := ev.acked && !ev.firstAck.After(t.ObservationEnd)
		status := finalStatus(ev, timely)
		statuses[id] = status
		s := clientStats(ev.client)
		if s.Final == nil {
			s.Final = emptyFinal()
		}
		s.Final[status]++
		if timely {
			s.TimelyAcks++
		}
		if ev.acked {
			d := ev.firstAck.Sub(ev.scheduledAt)
			latencies[ev.client] = append(latencies[ev.client], d)
			all = append(all, d)
		}
	}

	clients := make([]string, 0, len(stats))
	for c := range stats {
		clients = append(clients, c)
	}
	sort.Strings(clients)
	out := TrialResult{
		TrialID: t.ID, Order: t.Order, Pair: t.Pair, Arm: t.Arm, Workload: t.Workload, Failure: t.Failure,
		Statuses: statuses, Aggregate: ClientResult{Final: emptyFinal()},
	}
	for _, c := range clients {
		s := stats[c]
		if s.Final == nil {
			s.Final = emptyFinal()
		}
		finishRates(s, window)
		s.Latency = summarize(latencies[c])
		out.Clients = append(out.Clients, *s)

		agg := &out.Aggregate
		agg.Offered += s.Offered
		agg.TimelyAcks += s.TimelyAcks
		agg.RepeatedAcks += s.RepeatedAcks
		agg.Refused += s.Refused
		agg.Retries += s.Retries
		agg.RetryWait += s.RetryWait
		for k, v := range s.Final {
			agg.Final[k] += v
		}
	}
	finishRates(&out.Aggregate, window)
	out.Aggregate.Latency = summarize(all)
	return out, nil
}

// validAttempt refuses an attempt that cannot be attributed or timed: no client, no event,
// an event listed twice, an unknown outcome, an accepted attempt without a response time, or a
// response recorded before the send.
func validAttempt(trialID string, a Attempt) error {
	if a.Client == "" || len(a.EventIDs) == 0 {
		return fmt.Errorf("%w: trial %s has an attempt without client or events", ErrInvalidTrial, trialID)
	}
	seen := make(map[string]struct{}, len(a.EventIDs))
	for _, id := range a.EventIDs {
		if _, dup := seen[id]; dup {
			return fmt.Errorf("%w: trial %s: one attempt by %s lists event %s twice", ErrInvalidTrial, trialID, a.Client, id)
		}
		seen[id] = struct{}{}
	}
	switch a.Outcome {
	case OutcomeAccepted, OutcomeRateLimited, OutcomeFailed:
	default:
		return fmt.Errorf("%w: trial %s: attempt by %s has outcome %q", ErrInvalidTrial, trialID, a.Client, a.Outcome)
	}
	if a.Outcome == OutcomeAccepted && a.RespondedAt.IsZero() {
		return fmt.Errorf("%w: trial %s: accepted attempt by %s has no response time", ErrInvalidTrial, trialID, a.Client)
	}
	if !a.RespondedAt.IsZero() && a.RespondedAt.Before(a.SentAt) {
		return fmt.Errorf("%w: trial %s: attempt by %s was answered before it was sent", ErrInvalidTrial, trialID, a.Client)
	}
	return nil
}

func finalStatus(ev *eventState, timely bool) EventStatus {
	switch {
	case ev.stored && timely:
		return StatusTimely
	case ev.stored:
		return StatusLate
	case ev.acked:
		return StatusAcknowledgedNotStored
	default:
		return StatusUnresolved
	}
}

func emptyFinal() map[EventStatus]int {
	m := make(map[EventStatus]int, len(Statuses))
	for _, s := range Statuses {
		m[s] = 0
	}
	return m
}

func finishRates(s *ClientResult, window float64) {
	s.ScheduledRate = float64(s.Offered) / window
	s.AchievedRate = float64(s.TimelyAcks) / window
	if s.Offered > 0 {
		s.TimelyFraction = float64(s.TimelyAcks) / float64(s.Offered)
	}
}

// summarize returns nearest-rank percentiles. It sorts its own copy.
func summarize(samples []time.Duration) Latency {
	if len(samples) == 0 {
		return Latency{}
	}
	sorted := slices.Clone(samples)
	slices.Sort(sorted)
	return Latency{
		Samples: len(sorted),
		P50:     nearestRank(sorted, 50),
		P95:     nearestRank(sorted, 95),
		P99:     nearestRank(sorted, 99),
	}
}

func nearestRank(sorted []time.Duration, p int) time.Duration {
	rank := (p*len(sorted) + 99) / 100
	if rank < 1 {
		rank = 1
	}
	return sorted[rank-1]
}
