// Package deliverybench runs paired per-agent delivery trials and records the evidence the
// deliverytrial reduction reads.
//
// A protocol is frozen before any result is collected: the workload name, each peer's offered
// schedule and batch size, the retry policy, the warm-up, the observation interval, the drain
// deadline, the number of pairs and the acceptance criteria. The runner then drives the same
// peers under a dedicated arm (one ingress per peer) and a shared arm (one ingress for every
// peer) in a counterbalanced order, and records every send attempt and the identities the store
// holds after drain. A failed trial is kept with its failure evidence, never dropped.
//
// The runner measures nothing by itself. Its numbers describe whatever arrangement it drove: an
// in-process fake gives a deterministic replay of the protocol, and only a live arrangement with
// independently enrolled peers produces delivery measurements.
package deliverybench

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/deliverytrial"
)

// MinPairs is the fewest paired trials a protocol may run.
const MinPairs = 3

// ErrInvalidProtocol reports a protocol that cannot be frozen as written.
var ErrInvalidProtocol = errors.New("invalid delivery protocol")

// ErrProtocolMismatch reports a record that no longer matches the protocol it was frozen under.
var ErrProtocolMismatch = errors.New("delivery record does not match its frozen protocol")

// ProtocolVersion names the protocol layout that Digest hashes. Change it when a Protocol field is
// added or changes meaning, so a record frozen under the old layout is never read as the new one.
const ProtocolVersion = "synapse-delivery-protocol-v1"

// ClientPlan is one peer's offered schedule. Event k (0-based) is scheduled at
// trial start + Warmup + k*Interval. The peer ships a batch once its last event is due, and it
// resends a refused batch before shipping the next one, as the agent's telemetry shipper does.
type ClientPlan struct {
	Client    string
	Events    int
	Interval  time.Duration
	BatchSize int
}

// RetryPolicy is the matched retry behaviour of every peer.
type RetryPolicy struct {
	// Backoff is the wait after a refused or failed attempt.
	Backoff time.Duration
	// HonorRetryAfter waits for the ingress's Retry-After when it is longer than Backoff.
	HonorRetryAfter bool
	// MaxAttempts bounds the sends of one batch. A batch still refused after MaxAttempts is
	// abandoned; its events stay unresolved unless the store shows them.
	MaxAttempts int
}

// Protocol is the frozen description of one paired study.
type Protocol struct {
	Workload string
	Clients  []ClientPlan
	Retry    RetryPolicy

	// Warmup is the delay from trial start to the first scheduled event.
	Warmup time.Duration
	// Observation is the interval, from trial start, inside which an acknowledgement is timely.
	Observation time.Duration
	// Drain is the time after the observation interval the store gets to catch up before the
	// runner reads it.
	Drain time.Duration

	Pairs    int
	Criteria deliverytrial.Criteria

	// Calibration, when set, names one client from Clients to run alone through a dedicated
	// ingress before the pairs. Its trial is recorded separately and never enters a pair.
	Calibration string
}

// TrialSpec is one planned trial.
type TrialSpec struct {
	ID    string
	Order int
	Pair  int
	Arm   deliverytrial.Arm
	// Clients lists the peers the trial drives, in plan order.
	Clients []ClientPlan
}

// Validate refuses a protocol that would let the two arms differ or that cannot meet the
// paired-study minimum.
func (p Protocol) Validate() error {
	if p.Workload == "" {
		return fmt.Errorf("%w: workload is empty", ErrInvalidProtocol)
	}
	if len(p.Clients) == 0 {
		return fmt.Errorf("%w: no clients", ErrInvalidProtocol)
	}
	if p.Pairs < MinPairs {
		return fmt.Errorf("%w: %d pairs, need at least %d", ErrInvalidProtocol, p.Pairs, MinPairs)
	}
	if p.Criteria.MinPairs > p.Pairs {
		return fmt.Errorf("%w: criteria need %d pairs, protocol runs %d", ErrInvalidProtocol, p.Criteria.MinPairs, p.Pairs)
	}
	if p.Warmup < 0 || p.Observation <= 0 || p.Drain <= 0 {
		return fmt.Errorf("%w: warm-up must be >= 0, observation and drain > 0", ErrInvalidProtocol)
	}
	if p.Retry.Backoff <= 0 || p.Retry.MaxAttempts < 1 {
		return fmt.Errorf("%w: retry backoff must be > 0 and max attempts >= 1", ErrInvalidProtocol)
	}
	seen := make(map[string]bool, len(p.Clients))
	for _, c := range p.Clients {
		if c.Client == "" {
			return fmt.Errorf("%w: a client has no name", ErrInvalidProtocol)
		}
		if seen[c.Client] {
			return fmt.Errorf("%w: client %s is listed twice", ErrInvalidProtocol, c.Client)
		}
		seen[c.Client] = true
		if c.Events < 1 || c.Interval <= 0 || c.BatchSize < 1 {
			return fmt.Errorf("%w: client %s needs events >= 1, interval > 0 and batch size >= 1", ErrInvalidProtocol, c.Client)
		}
		last := p.Warmup + time.Duration(c.Events-1)*c.Interval
		if last >= p.Observation {
			return fmt.Errorf("%w: client %s schedules its last event at %s, after the %s observation interval", ErrInvalidProtocol, c.Client, last, p.Observation)
		}
	}
	if p.Calibration != "" && !seen[p.Calibration] {
		return fmt.Errorf("%w: calibration client %s is not in the protocol", ErrInvalidProtocol, p.Calibration)
	}
	return nil
}

// Digest returns the hex SHA-256 of ProtocolVersion and the protocol's JSON encoding. Any change
// to the workload, schedules, retry policy, intervals, pair count, criteria or calibration changes it.
func (p Protocol) Digest() (string, error) {
	body, err := json.Marshal(p)
	if err != nil {
		return "", fmt.Errorf("%w: encode protocol: %w", ErrInvalidProtocol, err)
	}
	sum := sha256.Sum256(append([]byte(ProtocolVersion+"\n"), body...))
	return hex.EncodeToString(sum[:]), nil
}

// Plan returns the paired trials in run order. Pairs alternate which arm runs first, so a drift
// across the session does not favour one arm: pair 1 runs dedicated then shared, pair 2 shared
// then dedicated, and so on. Every trial drives the same clients with the same plans.
func (p Protocol) Plan() []TrialSpec {
	specs := make([]TrialSpec, 0, 2*p.Pairs)
	order := 0
	for pair := 1; pair <= p.Pairs; pair++ {
		arms := []deliverytrial.Arm{deliverytrial.ArmDedicated, deliverytrial.ArmShared}
		if pair%2 == 0 {
			arms[0], arms[1] = arms[1], arms[0]
		}
		for _, arm := range arms {
			order++
			specs = append(specs, TrialSpec{
				ID:      fmt.Sprintf("%s-p%d-%s", p.Workload, pair, arm),
				Order:   order,
				Pair:    pair,
				Arm:     arm,
				Clients: append([]ClientPlan(nil), p.Clients...),
			})
		}
	}
	return specs
}

// CalibrationSpec returns the single-client calibration trial, or false when the protocol has
// none. It runs before the pairs with Order 0 and Pair 0, so it never matches a paired trial.
func (p Protocol) CalibrationSpec() (TrialSpec, bool) {
	if p.Calibration == "" {
		return TrialSpec{}, false
	}
	for _, c := range p.Clients {
		if c.Client == p.Calibration {
			return TrialSpec{
				ID:      fmt.Sprintf("%s-calibration-%s", p.Workload, c.Client),
				Arm:     deliverytrial.ArmDedicated,
				Clients: []ClientPlan{c},
			}, true
		}
	}
	return TrialSpec{}, false
}

// offered returns a client's scheduled events for one trial. Identities carry the trial ID and the
// trial's start, so rows a shared store keeps from another trial, or from an earlier run of the same
// protocol, never reconcile into this one. The same start always yields the same identities.
func offered(trialID string, start time.Time, warmup time.Duration, c ClientPlan) []deliverytrial.OfferedEvent {
	out := make([]deliverytrial.OfferedEvent, c.Events)
	for k := range c.Events {
		out[k] = deliverytrial.OfferedEvent{
			Client:      c.Client,
			EventID:     fmt.Sprintf("%s/%d/%s/%06d", trialID, start.UnixNano(), c.Client, k),
			ScheduledAt: start.Add(warmup + time.Duration(k)*c.Interval),
		}
	}
	return out
}
