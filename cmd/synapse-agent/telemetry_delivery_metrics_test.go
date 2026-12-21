package main

import (
	"context"
	"errors"
	"fmt"
	"math"
	"runtime"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/KKloudTarus/synapse-ce/internal/domain/detection"
	"github.com/KKloudTarus/synapse-ce/internal/domain/fleetagent"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/fleetclient"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

type fakeDeliveryClock struct{ at time.Time }

func (c *fakeDeliveryClock) now() time.Time { return c.at }

func (c *fakeDeliveryClock) advance(d time.Duration) { c.at = c.at.Add(d) }

type histogramSample struct {
	count uint64
	sum   float64
}

// gatherHistogram returns the sample count and sum of one labelled histogram
// series, or a zero sample when the series was never observed.
func gatherHistogram(t *testing.T, collector prometheus.Collector, name string, labels map[string]string) histogramSample {
	t.Helper()
	registry := prometheus.NewPedanticRegistry()
	registry.MustRegister(collector)
	families, err := registry.Gather()
	if err != nil {
		t.Fatal(err)
	}
	for _, family := range families {
		if family.GetName() != name {
			continue
		}
		for _, metric := range family.GetMetric() {
			pairs := metric.GetLabel()
			match := len(pairs) == len(labels)
			for _, pair := range pairs {
				if labels[pair.GetName()] != pair.GetValue() {
					match = false
				}
			}
			if !match {
				continue
			}
			h := metric.GetHistogram()
			return histogramSample{count: h.GetSampleCount(), sum: h.GetSampleSum()}
		}
	}
	return histogramSample{}
}

func near(got, want float64) bool { return math.Abs(got-want) < 1e-9 }

func deliveryRecord(class detection.Class, enqueuedAt time.Time) ports.SpoolRecord {
	return ports.SpoolRecord{EventClass: class, EnqueuedAt: enqueuedAt}
}

const (
	processClass = detection.Class("process")
	fileClass    = detection.Class("file")
)

func TestTelemetryDeliveryMetricsAttributeRetriesToTheirOwnBatch(t *testing.T) {
	clock := &fakeDeliveryClock{at: time.Unix(1_700_000_000, 0).UTC()}
	m := newTelemetryDeliveryMetrics(clock.now)
	lane := fleetagent.PriorityP2
	p2 := lane.String()

	// Batch 1 holds two process events enqueued 2s and 1s before its first send.
	t0 := clock.at
	m.issued(lane, 1, 1, []ports.SpoolRecord{
		deliveryRecord(processClass, t0.Add(-2*time.Second)),
		deliveryRecord(processClass, t0.Add(-time.Second)),
	})
	first := telemetryBatchKey{priority: lane, epoch: 1, sequence: 1}
	start := m.requestStarted(first)
	clock.advance(100 * time.Millisecond)
	m.requestFinished(first, start, telemetryOutcomeRetryable)

	// A file event is enqueued while batch 1 backs off. It waits behind batch 1:
	// 1s of backoff plus the 150ms retry, so 1.15s before its own first send.
	waiting := clock.at
	clock.advance(time.Second) // backoff
	start = m.requestStarted(first)
	clock.advance(150 * time.Millisecond)
	m.requestFinished(first, start, telemetryOutcomeSuccess)

	m.issued(lane, 1, 2, []ports.SpoolRecord{deliveryRecord(fileClass, waiting)})
	second := telemetryBatchKey{priority: lane, epoch: 1, sequence: 2}
	start = m.requestStarted(second)
	clock.advance(50 * time.Millisecond)
	m.requestFinished(second, start, telemetryOutcomeSuccess)

	processWait := gatherHistogram(t, m, "synapse_agent_telemetry_first_send_queue_wait_seconds", map[string]string{"priority": p2, "class": "process"})
	if processWait.count != 2 || !near(processWait.sum, 3) {
		t.Fatalf("process first-send wait = %+v, want 2 records totalling 3s", processWait)
	}
	fileWait := gatherHistogram(t, m, "synapse_agent_telemetry_first_send_queue_wait_seconds", map[string]string{"priority": p2, "class": "file"})
	if fileWait.count != 1 || !near(fileWait.sum, 1.15) {
		t.Fatalf("file first-send wait = %+v, want one wait of 1.15s", fileWait)
	}

	processRetries := gatherHistogram(t, m, "synapse_agent_telemetry_delivered_retries", map[string]string{"priority": p2, "class": "process"})
	if processRetries.count != 2 || processRetries.sum != 2 {
		t.Fatalf("process retries = %+v, want one retry per record", processRetries)
	}
	processRetryWait := gatherHistogram(t, m, "synapse_agent_telemetry_delivered_retry_wait_seconds", map[string]string{"priority": p2, "class": "process"})
	if processRetryWait.count != 2 || !near(processRetryWait.sum, 2) {
		t.Fatalf("process retry wait = %+v, want 1s per record", processRetryWait)
	}
	fileRetries := gatherHistogram(t, m, "synapse_agent_telemetry_delivered_retries", map[string]string{"priority": p2, "class": "file"})
	if fileRetries.count != 1 || fileRetries.sum != 0 {
		t.Fatalf("file retries = %+v, want one record with zero retries", fileRetries)
	}
	fileRetryWait := gatherHistogram(t, m, "synapse_agent_telemetry_delivered_retry_wait_seconds", map[string]string{"priority": p2, "class": "file"})
	if fileRetryWait.count != 1 || fileRetryWait.sum != 0 {
		t.Fatalf("file retry wait = %+v, want zero", fileRetryWait)
	}

	for _, tc := range []struct {
		attempt, outcome string
		count            uint64
	}{
		{telemetryAttemptFirst, telemetryOutcomeRetryable, 1},
		{telemetryAttemptRetry, telemetryOutcomeSuccess, 1},
		{telemetryAttemptFirst, telemetryOutcomeSuccess, 1},
		{telemetryAttemptRecovered, telemetryOutcomeSuccess, 0},
	} {
		got := gatherHistogram(t, m, "synapse_agent_telemetry_send_request_duration_seconds", map[string]string{"priority": p2, "attempt": tc.attempt, "outcome": tc.outcome})
		if got.count != tc.count {
			t.Fatalf("requests attempt=%s outcome=%s = %d, want %d", tc.attempt, tc.outcome, got.count, tc.count)
		}
	}
}

func TestTelemetryDeliveryMetricsNeverRecountFirstAttempts(t *testing.T) {
	clock := &fakeDeliveryClock{at: time.Unix(1_700_000_000, 0).UTC()}
	m := newTelemetryDeliveryMetrics(clock.now)
	lane := fleetagent.PriorityP3
	key := telemetryBatchKey{priority: lane, epoch: 4, sequence: 9}
	m.issued(lane, 4, 9, []ports.SpoolRecord{deliveryRecord(processClass, clock.at)})
	for range 3 {
		start := m.requestStarted(key)
		clock.advance(time.Second)
		m.requestFinished(key, start, telemetryOutcomeRetryable)
	}
	start := m.requestStarted(key)
	m.requestFinished(key, start, telemetryOutcomeSuccess)

	labels := map[string]string{"priority": lane.String(), "class": "process"}
	if got := gatherHistogram(t, m, "synapse_agent_telemetry_first_send_queue_wait_seconds", labels); got.count != 1 || got.sum != 0 {
		t.Fatalf("first-send wait = %+v, want one observation", got)
	}
	if got := gatherHistogram(t, m, "synapse_agent_telemetry_delivered_retries", labels); got.count != 1 || got.sum != 3 {
		t.Fatalf("retries = %+v, want 3", got)
	}
	// Retry wait runs from the end of the first failed request (t+1s) to the
	// start of the successful one (t+3s).
	if got := gatherHistogram(t, m, "synapse_agent_telemetry_delivered_retry_wait_seconds", labels); got.count != 1 || !near(got.sum, 2) {
		t.Fatalf("retry wait = %+v, want 2s", got)
	}
	// A late resend for an acknowledged batch is not a new first attempt.
	start = m.requestStarted(key)
	m.requestFinished(key, start, telemetryOutcomeSuccess)
	if got := gatherHistogram(t, m, "synapse_agent_telemetry_first_send_queue_wait_seconds", labels); got.count != 1 {
		t.Fatalf("resend added a first attempt: %+v", got)
	}
}

func TestTelemetryDeliveryMetricsRecoveredBatchObservesOnlyRequests(t *testing.T) {
	clock := &fakeDeliveryClock{at: time.Unix(1_700_000_000, 0).UTC()}
	m := newTelemetryDeliveryMetrics(clock.now)
	lane := fleetagent.PriorityP2
	key := telemetryBatchKey{priority: lane, epoch: 2, sequence: 5}
	start := m.requestStarted(key)
	clock.advance(200 * time.Millisecond)
	m.requestFinished(key, start, telemetryOutcomeSuccess)

	recovered := gatherHistogram(t, m, "synapse_agent_telemetry_send_request_duration_seconds", map[string]string{"priority": lane.String(), "attempt": telemetryAttemptRecovered, "outcome": telemetryOutcomeSuccess})
	if recovered.count != 1 || !near(recovered.sum, 0.2) {
		t.Fatalf("recovered request = %+v, want one 200ms request", recovered)
	}
	labels := map[string]string{"priority": lane.String(), "class": "process"}
	for _, name := range []string{
		"synapse_agent_telemetry_first_send_queue_wait_seconds",
		"synapse_agent_telemetry_delivered_retries",
		"synapse_agent_telemetry_delivered_retry_wait_seconds",
	} {
		if got := gatherHistogram(t, m, name, labels); got.count != 0 {
			t.Fatalf("%s observed a batch issued by another process: %+v", name, got)
		}
	}
}

func TestTelemetryDeliveryMetricsKeepOnePendingBatchPerLane(t *testing.T) {
	m := newTelemetryDeliveryMetrics(nil)
	for sequence := uint64(1); sequence <= 5; sequence++ {
		m.issued(fleetagent.PriorityP2, 1, sequence, []ports.SpoolRecord{deliveryRecord(processClass, time.Now())})
		m.issued(fleetagent.PriorityP3, 1, sequence, []ports.SpoolRecord{deliveryRecord(fileClass, time.Now())})
	}
	if len(m.batches) != 2 {
		t.Fatalf("tracked %d batches, want one per lane", len(m.batches))
	}
}

func TestTelemetryDeliveryMetricsNilIsInert(t *testing.T) {
	var m *telemetryDeliveryMetrics
	key := telemetryBatchKey{priority: fleetagent.PriorityP2, epoch: 1, sequence: 1}
	m.issued(fleetagent.PriorityP2, 1, 1, nil)
	m.requestFinished(key, m.requestStarted(key), telemetryOutcomeSuccess)
}

func TestTelemetryShipperRecordsRetryOnlyForTheRetriedBatch(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("live telemetry spool requires a Linux boot ID")
	}
	ctx := t.Context()
	dir := t.TempDir()
	metrics := newTelemetryDeliveryMetrics(time.Now)
	r := &runner{cfg: config{stateDir: dir, spoolBytes: 4 << 20}, telemetryDelivery: metrics}
	cred := fleetclient.Credential{AgentID: "agent-1", AssetID: "asset-1"}
	durable, _, err := r.openTelemetrySpool(ctx, cred)
	if err != nil {
		t.Fatal(err)
	}
	defer durable.Close()
	if _, err := durable.Enqueue(ctx, testTelemetrySpoolItem(cred.AgentID, 11, 2)); err != nil {
		t.Fatal(err)
	}
	signer := testTelemetrySigner(t, cred.AgentID)
	journal := newTelemetryBatchJournalStore(dir)
	const lane = fleetagent.PriorityP3
	api := &fakeTelemetryTransport{err: errors.New("connection reset")}
	if shipped, _, err := r.shipTelemetryPriority(ctx, durable, api, cred, signer, journal, lane); err == nil || shipped {
		t.Fatalf("first send should fail: shipped=%v err=%v", shipped, err)
	}
	// A new event arrives while the first batch is pending a retry.
	if _, err := durable.Enqueue(ctx, testTelemetrySpoolItem(cred.AgentID, 12, 2)); err != nil {
		t.Fatal(err)
	}
	api.err = nil
	api.response = fleetclient.TelemetryShipResponse{ACK: 1, Accepted: true}
	if shipped, _, err := r.shipTelemetryPriority(ctx, durable, api, cred, signer, journal, lane); err != nil || !shipped {
		t.Fatalf("retry: shipped=%v err=%v", shipped, err)
	}
	if len(api.last.Events) != 1 {
		t.Fatalf("retried batch changed content: %d events", len(api.last.Events))
	}
	api.response = fleetclient.TelemetryShipResponse{ACK: 2, Accepted: true}
	if shipped, _, err := r.shipTelemetryPriority(ctx, durable, api, cred, signer, journal, lane); err != nil || !shipped {
		t.Fatalf("second batch: shipped=%v err=%v", shipped, err)
	}

	class := string(api.last.Events[0].Class)
	labels := map[string]string{"priority": lane.String(), "class": class}
	if got := gatherHistogram(t, metrics, "synapse_agent_telemetry_first_send_queue_wait_seconds", labels); got.count != 2 {
		t.Fatalf("first-send waits = %d, want one per record", got.count)
	}
	// Record 11 retried once; record 12 succeeded on its only request.
	if got := gatherHistogram(t, metrics, "synapse_agent_telemetry_delivered_retries", labels); got.count != 2 || got.sum != 1 {
		t.Fatalf("delivered retries = %+v, want one retry across two records", got)
	}
	requests := map[[2]string]uint64{}
	for _, attempt := range []string{telemetryAttemptFirst, telemetryAttemptRetry, telemetryAttemptRecovered} {
		for _, outcome := range []string{telemetryOutcomeSuccess, telemetryOutcomeRetryable, telemetryOutcomeRejected} {
			got := gatherHistogram(t, metrics, "synapse_agent_telemetry_send_request_duration_seconds", map[string]string{"priority": lane.String(), "attempt": attempt, "outcome": outcome})
			if got.count > 0 {
				requests[[2]string{attempt, outcome}] = got.count
			}
		}
	}
	want := map[[2]string]uint64{
		{telemetryAttemptFirst, telemetryOutcomeRetryable}: 1,
		{telemetryAttemptRetry, telemetryOutcomeSuccess}:   1,
		{telemetryAttemptFirst, telemetryOutcomeSuccess}:   1,
	}
	if len(requests) != len(want) {
		t.Fatalf("request series = %v, want %v", requests, want)
	}
	for k, v := range want {
		if requests[k] != v {
			t.Fatalf("request series = %v, want %v", requests, want)
		}
	}
}

func TestTelemetryDeliveryMetricsLabelShutdownCancellationSeparately(t *testing.T) {
	clock := &fakeDeliveryClock{at: time.Unix(1_700_000_000, 0)}
	metrics := newTelemetryDeliveryMetrics(clock.now)
	const lane = fleetagent.PriorityP3
	metrics.issued(lane, 1, 1, []ports.SpoolRecord{deliveryRecord(detection.ClassFile, clock.at)})
	state := telemetryBatchLaneState{Priority: lane, Pending: &telemetryPendingBatch{Epoch: 1, Sequence: 1}}
	api := &fakeTelemetryTransport{err: fmt.Errorf("post telemetry: %w", context.Canceled)}
	if _, _, err := sendTelemetryPendingBatch(t.Context(), nil, api, fleetclient.Credential{}, nil, &state, metrics); !errors.Is(err, context.Canceled) {
		t.Fatalf("send error = %v, want context cancellation", err)
	}
	series := func(outcome string) uint64 {
		return gatherHistogram(t, metrics, "synapse_agent_telemetry_send_request_duration_seconds",
			map[string]string{"priority": lane.String(), "attempt": telemetryAttemptFirst, "outcome": outcome}).count
	}
	if got := series(telemetryOutcomeRejected); got != 0 {
		t.Fatalf("cancelled request recorded as rejected %d times", got)
	}
	if got := series(telemetryOutcomeCanceled); got != 1 {
		t.Fatalf("canceled requests = %d, want 1", got)
	}
	// A later send of the same batch is a retry: the cut-short request
	// already observed the batch's first-send wait.
	api.err = errors.New("post telemetry: connection reset")
	_, _, _ = sendTelemetryPendingBatch(t.Context(), nil, api, fleetclient.Credential{}, nil, &state, metrics)
	wait := gatherHistogram(t, metrics, "synapse_agent_telemetry_first_send_queue_wait_seconds",
		map[string]string{"priority": lane.String(), "class": "file"})
	if wait.count != 1 {
		t.Fatalf("first-send waits after a resend = %d, want 1", wait.count)
	}
}
