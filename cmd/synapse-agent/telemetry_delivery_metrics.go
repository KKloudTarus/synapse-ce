package main

import (
	"sync"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/KKloudTarus/synapse-ce/internal/domain/fleetagent"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

// Request attempt labels. "first" is the first request that carries a batch this
// process issued, "retry" is every later request for that batch, and "recovered"
// is a request for a batch issued before this process started, whose earlier
// attempts were never observed here.
const (
	telemetryAttemptFirst     = "first"
	telemetryAttemptRetry     = "retry"
	telemetryAttemptRecovered = "recovered"
)

// Request outcome labels. "canceled" is a request cut short because the agent
// context was cancelled, for example at shutdown; it is neither a server
// rejection nor a retryable delivery failure.
const (
	telemetryOutcomeSuccess   = "success"
	telemetryOutcomeRetryable = "retryable"
	telemetryOutcomeRejected  = "rejected"
	telemetryOutcomeCanceled  = "canceled"
)

// telemetryDeliveryMetrics splits telemetry delivery latency into separate
// measures so a slow first send is not mistaken for a slow or retried request.
// Durations measured inside this process (request duration, retry wait) use the
// monotonic clock. Queue wait uses the wall clock, because it starts at the
// enqueue time persisted in the WAL, which survives restarts. The boundaries:
//
//   - queue wait at first send: from the time the record was written to the WAL
//     (the spool frame's enqueue time) to the start of the first request that
//     carries it. Time between kernel observation and enqueue is excluded.
//     Observed once per record, so retransmitting a batch never adds a first
//     attempt.
//   - request duration: from the call to the ingest endpoint until it returns,
//     per request, labelled first, retry or recovered.
//   - retries: requests after the first one before the batch was acknowledged,
//     observed per record when its batch is acknowledged.
//   - retry wait: from the end of the first failed request to the start of the
//     request that succeeded, observed per record with the retries. A record
//     whose batch succeeded on its first request observes zero.
//
// Per-record measures carry the record's event class and delivery priority. A
// batch issued before a restart observes only its request durations, because
// its first send and earlier retries happened in another process.
type telemetryDeliveryMetrics struct {
	now func() time.Time

	mu      sync.Mutex
	batches map[telemetryBatchKey]*telemetryBatchAttempts

	firstSendWait   *prometheus.HistogramVec
	requestDuration *prometheus.HistogramVec
	retries         *prometheus.HistogramVec
	retryWait       *prometheus.HistogramVec
}

type telemetryBatchKey struct {
	priority fleetagent.DeliveryPriority
	epoch    uint64
	sequence uint64
}

type telemetryBatchRecord struct {
	class      string
	enqueuedAt time.Time
}

type telemetryBatchAttempts struct {
	records         []telemetryBatchRecord
	requests        int
	firstFailureEnd time.Time
}

func newTelemetryDeliveryMetrics(now func() time.Time) *telemetryDeliveryMetrics {
	if now == nil {
		now = time.Now
	}
	waitBuckets := prometheus.ExponentialBuckets(0.01, 2, 16)
	return &telemetryDeliveryMetrics{
		now:     now,
		batches: make(map[telemetryBatchKey]*telemetryBatchAttempts),
		firstSendWait: prometheus.NewHistogramVec(prometheus.HistogramOpts{
			Name:    "synapse_agent_telemetry_first_send_queue_wait_seconds",
			Help:    "Time from WAL enqueue to the start of the first request carrying the record, by priority and event class.",
			Buckets: waitBuckets,
		}, []string{"priority", "class"}),
		requestDuration: prometheus.NewHistogramVec(prometheus.HistogramOpts{
			Name:    "synapse_agent_telemetry_send_request_duration_seconds",
			Help:    "Duration of each telemetry ingest request, by priority, attempt and outcome.",
			Buckets: prometheus.ExponentialBuckets(0.005, 2, 14),
		}, []string{"priority", "attempt", "outcome"}),
		retries: prometheus.NewHistogramVec(prometheus.HistogramOpts{
			Name:    "synapse_agent_telemetry_delivered_retries",
			Help:    "Requests after the first before the record's batch was acknowledged, by priority and event class.",
			Buckets: []float64{0, 1, 2, 3, 5, 8, 13, 21},
		}, []string{"priority", "class"}),
		retryWait: prometheus.NewHistogramVec(prometheus.HistogramOpts{
			Name:    "synapse_agent_telemetry_delivered_retry_wait_seconds",
			Help:    "Time from the end of the first failed request to the start of the successful request, by priority and event class.",
			Buckets: waitBuckets,
		}, []string{"priority", "class"}),
	}
}

// issued records the WAL records of a batch the shipper has just journaled.
// A lane holds at most one pending batch, so an earlier entry for the same
// priority is dropped and the map stays bounded by the number of lanes.
func (m *telemetryDeliveryMetrics) issued(priority fleetagent.DeliveryPriority, epoch, sequence uint64, records []ports.SpoolRecord) {
	if m == nil {
		return
	}
	attempts := &telemetryBatchAttempts{records: make([]telemetryBatchRecord, 0, len(records))}
	for _, record := range records {
		attempts.records = append(attempts.records, telemetryBatchRecord{
			class:      string(record.EventClass),
			enqueuedAt: record.EnqueuedAt,
		})
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	for key := range m.batches {
		if key.priority == priority {
			delete(m.batches, key)
		}
	}
	m.batches[telemetryBatchKey{priority: priority, epoch: epoch, sequence: sequence}] = attempts
}

// requestStarted returns the request start time. On the first request for a
// batch this process issued, it observes every record's queue wait.
func (m *telemetryDeliveryMetrics) requestStarted(key telemetryBatchKey) time.Time {
	if m == nil {
		return time.Time{}
	}
	start := m.now()
	m.mu.Lock()
	defer m.mu.Unlock()
	attempts, ok := m.batches[key]
	if !ok || attempts.requests > 0 {
		return start
	}
	priority := key.priority.String()
	for _, record := range attempts.records {
		if record.enqueuedAt.IsZero() {
			continue
		}
		m.firstSendWait.WithLabelValues(priority, record.class).Observe(nonNegativeSeconds(start.Sub(record.enqueuedAt)))
	}
	return start
}

// requestFinished observes one request. A successful request also observes the
// retries and retry wait of every record in its batch and forgets the batch.
func (m *telemetryDeliveryMetrics) requestFinished(key telemetryBatchKey, start time.Time, outcome string) {
	if m == nil {
		return
	}
	end := m.now()
	priority := key.priority.String()
	m.mu.Lock()
	defer m.mu.Unlock()
	attempts, ok := m.batches[key]
	attempt := telemetryAttemptRecovered
	if ok {
		attempt = telemetryAttemptRetry
		if attempts.requests == 0 {
			attempt = telemetryAttemptFirst
		}
		attempts.requests++
	}
	m.requestDuration.WithLabelValues(priority, attempt, outcome).Observe(nonNegativeSeconds(end.Sub(start)))
	if !ok {
		return
	}
	if outcome != telemetryOutcomeSuccess {
		if attempts.firstFailureEnd.IsZero() {
			attempts.firstFailureEnd = end
		}
		return
	}
	retries := float64(attempts.requests - 1)
	wait := 0.0
	if !attempts.firstFailureEnd.IsZero() {
		wait = nonNegativeSeconds(start.Sub(attempts.firstFailureEnd))
	}
	for _, record := range attempts.records {
		m.retries.WithLabelValues(priority, record.class).Observe(retries)
		m.retryWait.WithLabelValues(priority, record.class).Observe(wait)
	}
	delete(m.batches, key)
}

func nonNegativeSeconds(d time.Duration) float64 {
	if d < 0 {
		return 0
	}
	return d.Seconds()
}

func (m *telemetryDeliveryMetrics) Describe(ch chan<- *prometheus.Desc) {
	m.firstSendWait.Describe(ch)
	m.requestDuration.Describe(ch)
	m.retries.Describe(ch)
	m.retryWait.Describe(ch)
}

func (m *telemetryDeliveryMetrics) Collect(ch chan<- prometheus.Metric) {
	m.firstSendWait.Collect(ch)
	m.requestDuration.Collect(ch)
	m.retries.Collect(ch)
	m.retryWait.Collect(ch)
}

var _ prometheus.Collector = (*telemetryDeliveryMetrics)(nil)
