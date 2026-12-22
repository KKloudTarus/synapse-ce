package sensorstateship

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/detection"
	"github.com/KKloudTarus/synapse-ce/internal/domain/fleetagent"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

type testSpool struct {
	records  []ports.SpoolRecord
	ackCalls int
	lastACK  ports.SpoolACK
}

func (s *testSpool) PeekPriority(_ context.Context, priority fleetagent.DeliveryPriority, _ ports.PeekSpoolRequest) ([]ports.SpoolRecord, error) {
	if priority != fleetagent.PriorityP0 {
		return nil, errors.New("unexpected priority")
	}
	return append([]ports.SpoolRecord(nil), s.records...), nil
}

func (s *testSpool) Ack(_ context.Context, ack ports.SpoolACK) (ports.SpoolACKResult, error) {
	s.ackCalls++
	s.lastACK = ack
	s.records = nil
	return ports.SpoolACKResult{RemovedRecords: 1, HighestACKed: ack.Through}, nil
}

type testTransport struct {
	ack   ACK
	err   error
	calls int
	sent  []fleetagent.SensorStateReport
}

func (t *testTransport) ShipSensorState(_ context.Context, _ string, report fleetagent.SensorStateReport) (ACK, error) {
	t.calls++
	t.sent = append(t.sent, report)
	return t.ack, t.err
}

type testStateStore struct {
	state ports.SensorStateDeliveryState
	saves int
}

func (s *testStateStore) Load(context.Context) (ports.SensorStateDeliveryState, error) {
	return cloneState(s.state), nil
}

func (s *testStateStore) Save(_ context.Context, state ports.SensorStateDeliveryState) error {
	s.saves++
	s.state = cloneState(state)
	return nil
}

func cloneState(state ports.SensorStateDeliveryState) ports.SensorStateDeliveryState {
	if state.Pending == nil {
		return state
	}
	pending := *state.Pending
	pending.Report.States = append([]detection.ClassCoverage(nil), pending.Report.States...)
	state.Pending = &pending
	return state
}

func TestBuildReportBindsP0CoverageRecord(t *testing.T) {
	agent := shared.ID("agent-state-1")
	record := testCoverageRecord(t, agent)
	report, err := BuildReport(agent, "asset-state-1", testSigner(t), record)
	if err != nil {
		t.Fatal(err)
	}
	if report.Kind != "coverage" || report.ReportID != AgentReportID(agent, record.EventID) || len(report.States) != 1 || report.States[0].AgentID != report.AgentID {
		t.Fatalf("report = %+v", report)
	}
}

func TestACKedStateFinalizesWithoutNetworkReplay(t *testing.T) {
	agent := shared.ID("agent-state-1")
	record := testCoverageRecord(t, agent)
	signer := testSigner(t)
	report, err := BuildReport(agent, "asset-state-1", signer, record)
	if err != nil {
		t.Fatal(err)
	}
	spool := &testSpool{records: []ports.SpoolRecord{record}}
	transport := &testTransport{}
	state := &testStateStore{state: ports.SensorStateDeliveryState{Version: ports.SensorStateDeliveryStateVersion, Pending: &ports.PendingSensorStateReport{
		Epoch: record.Position.Epoch, WALThrough: record.Position.Sequence, Acked: true, Report: report,
	}}}
	service := newTestService(t, spool, transport, state, signer)
	delivered, err := service.DeliverOnce(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !delivered || transport.calls != 0 || spool.ackCalls != 1 || state.state.Pending != nil {
		t.Fatalf("ACK recovery delivered=%t transport=%d WAL ACKs=%d state=%+v", delivered, transport.calls, spool.ackCalls, state.state)
	}
}

func TestRetryRetainsExactPendingReportAndP0WAL(t *testing.T) {
	agent := shared.ID("agent-state-1")
	record := testCoverageRecord(t, agent)
	signer := testSigner(t)
	spool := &testSpool{records: []ports.SpoolRecord{record}}
	transport := &testTransport{err: errors.New("temporarily unavailable")}
	state := &testStateStore{state: ports.SensorStateDeliveryState{Version: ports.SensorStateDeliveryStateVersion}}
	service := newTestService(t, spool, transport, state, signer)
	if delivered, err := service.DeliverOnce(context.Background()); delivered || err == nil {
		t.Fatalf("first delivery = %t, %v; want retained failure", delivered, err)
	}
	if state.state.Pending == nil || state.state.Pending.Acked || spool.ackCalls != 0 || len(spool.records) != 1 {
		t.Fatalf("retryable failure lost pending report or WAL: state=%+v ACKs=%d records=%d", state.state, spool.ackCalls, len(spool.records))
	}
	first := state.state.Pending.Report
	transport.err = nil
	transport.ack = ACK{Acknowledged: true, ReportID: first.ReportID}
	if delivered, err := service.DeliverOnce(context.Background()); err != nil || !delivered {
		t.Fatalf("retry delivery = %t, %v", delivered, err)
	}
	if len(transport.sent) != 2 || !sameReport(transport.sent[0], transport.sent[1]) {
		t.Fatalf("retry changed exact signed report: first=%+v retry=%+v", transport.sent[0], transport.sent[1])
	}
	if spool.ackCalls != 1 || state.state.Pending != nil {
		t.Fatalf("successful retry did not finalize WAL/state: ACKs=%d state=%+v", spool.ackCalls, state.state)
	}
}

func TestMismatchedACKRetainsPendingReportAndWAL(t *testing.T) {
	agent := shared.ID("agent-state-1")
	record := testCoverageRecord(t, agent)
	signer := testSigner(t)
	spool := &testSpool{records: []ports.SpoolRecord{record}}
	transport := &testTransport{ack: ACK{Acknowledged: true, ReportID: "other-report"}}
	state := &testStateStore{state: ports.SensorStateDeliveryState{Version: ports.SensorStateDeliveryStateVersion}}
	service := newTestService(t, spool, transport, state, signer)
	if delivered, err := service.DeliverOnce(context.Background()); delivered || !errors.Is(err, ErrProtocol) {
		t.Fatalf("mismatched ACK = %t, %v; want protocol error", delivered, err)
	}
	if state.state.Pending == nil || state.state.Pending.Acked || spool.ackCalls != 0 || len(spool.records) != 1 {
		t.Fatalf("mismatched ACK changed durable state: state=%+v ACKs=%d records=%d", state.state, spool.ackCalls, len(spool.records))
	}
}

func newTestService(t *testing.T, spool PrioritySpool, transport Transport, state ports.SensorStateJournal, signer Signer) *Service {
	t.Helper()
	service, err := NewService(spool, transport, state, Config{
		AgentID: "agent-state-1", AssetID: "asset-state-1", Token: "token", Signer: signer,
	})
	if err != nil {
		t.Fatal(err)
	}
	return service
}

func testCoverageRecord(t *testing.T, agent shared.ID) ports.SpoolRecord {
	t.Helper()
	at := time.Unix(1_700_000_000, 0).UTC()
	payload, err := json.Marshal(struct {
		SchemaVersion int                       `json:"schema_version"`
		ObservedAt    time.Time                 `json:"observed_at"`
		Classes       []detection.ClassCoverage `json:"classes"`
	}{
		SchemaVersion: 1,
		ObservedAt:    at,
		Classes:       []detection.ClassCoverage{{Class: detection.ClassProcess, HostID: agent, State: detection.StateActive, Since: at}},
	})
	if err != nil {
		t.Fatal(err)
	}
	return ports.SpoolRecord{
		Kind: ports.SpoolRecordCoverage,
		Position: fleetagent.StreamPosition{Priority: fleetagent.PriorityP0, Epoch: 1, Sequence: 1,
			Session: fleetagent.CanonicalSessionID(agent), Boot: "boot-1"},
		EventID: "coverage-1", ContentType: "application/json", Payload: payload,
		ObservedAt: at, EnqueuedAt: at, MustNotShed: true, SchemaVersion: 1,
	}
}

func testSigner(t *testing.T) Signer {
	t.Helper()
	_, privateKey, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	return Signer{PrivateKey: privateKey, KeyID: "sensor-state-key"}
}

func sameReport(left, right fleetagent.SensorStateReport) bool {
	leftJSON, _ := json.Marshal(left)
	rightJSON, _ := json.Marshal(right)
	return string(leftJSON) == string(rightJSON)
}

// queueSpool hands out records one at a time and removes acknowledged ones, like the disk WAL.
type queueSpool struct {
	records []ports.SpoolRecord
}

func (s *queueSpool) PeekPriority(_ context.Context, priority fleetagent.DeliveryPriority, _ ports.PeekSpoolRequest) ([]ports.SpoolRecord, error) {
	if priority != fleetagent.PriorityP0 {
		return nil, errors.New("unexpected priority")
	}
	if len(s.records) == 0 {
		return nil, nil
	}
	return []ports.SpoolRecord{s.records[0]}, nil
}

func (s *queueSpool) Ack(_ context.Context, ack ports.SpoolACK) (ports.SpoolACKResult, error) {
	kept := s.records[:0]
	removed := 0
	for _, record := range s.records {
		if record.Position.Epoch == ack.Epoch && record.Position.Sequence <= ack.Through {
			removed++
			continue
		}
		kept = append(kept, record)
	}
	s.records = kept
	return ports.SpoolACKResult{RemovedRecords: removed, HighestACKed: ack.Through}, nil
}

// echoTransport acknowledges the exact report it received.
type echoTransport struct {
	sent []fleetagent.SensorStateReport
}

func (t *echoTransport) ShipSensorState(_ context.Context, _ string, report fleetagent.SensorStateReport) (ACK, error) {
	t.sent = append(t.sent, report)
	return ACK{Acknowledged: true, ReportID: report.ReportID}, nil
}

func coverageRecordWithClasses(t *testing.T, agent shared.ID, id shared.ID, sequence uint64, classesJSON string) ports.SpoolRecord {
	t.Helper()
	at := time.Unix(1_700_000_000+int64(sequence), 0).UTC()
	stamp, err := json.Marshal(at)
	if err != nil {
		t.Fatal(err)
	}
	payload := []byte(`{"schema_version":1,"observed_at":` + string(stamp) + `,"classes":` + classesJSON + `}`)
	return ports.SpoolRecord{
		Kind: ports.SpoolRecordCoverage,
		Position: fleetagent.StreamPosition{Priority: fleetagent.PriorityP0, Epoch: 1, Sequence: sequence,
			Session: fleetagent.CanonicalSessionID(agent), Boot: "boot-1"},
		EventID: id, ContentType: "application/json", Payload: payload,
		ObservedAt: at, EnqueuedAt: at, MustNotShed: true, SchemaVersion: 1,
	}
}

func populatedClasses(agent shared.ID) string {
	return `[{"Class":"process","HostID":"` + agent.String() + `","State":"active","Since":"2023-11-14T22:13:20Z"}]`
}

func TestBuildReportExpandsEmptyCoverageToUnobservedGaps(t *testing.T) {
	agent := shared.ID("agent-state-1")
	for _, tc := range []struct {
		name    string
		classes string
	}{
		{name: "empty list", classes: `[]`},
		{name: "null list", classes: `null`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			record := coverageRecordWithClasses(t, agent, "coverage-empty", 7, tc.classes)
			report, err := BuildReport(agent, "asset-state-1", testSigner(t), record)
			if err != nil {
				t.Fatalf("empty observation must build a report: %v", err)
			}
			digest := sha256.Sum256(record.Payload)
			if report.Kind != "coverage" || report.ReportID != AgentReportID(agent, record.EventID) || !report.ObservedAt.Equal(record.ObservedAt) ||
				report.PayloadDigest != hex.EncodeToString(digest[:]) {
				t.Fatalf("report lost the original identity or evidence: %+v", report)
			}
			if len(report.States) != len(detection.Classes()) {
				t.Fatalf("states = %d, want one gap per class (%d)", len(report.States), len(detection.Classes()))
			}
			for i, state := range report.States {
				if state.Class != detection.Classes()[i] || state.State != detection.StateFailed ||
					state.Reason != detection.ReasonCoverageUnobserved || !state.Since.Equal(record.ObservedAt) ||
					state.HostID != agent || state.AgentID != agent || state.Observing() {
					t.Fatalf("state[%d] = %+v, want an explicit unobserved gap", i, state)
				}
			}
		})
	}
}

func TestEmptyCoverageDoesNotBlockLaterReports(t *testing.T) {
	agent := shared.ID("agent-state-1")
	populated := populatedClasses(agent)
	for _, tc := range []struct {
		name    string
		classes []string
	}{
		{name: "three populated", classes: []string{populated, populated, populated}},
		{name: "empty then two populated", classes: []string{`[]`, populated, populated}},
		{name: "nil then two populated", classes: []string{`null`, populated, populated}},
		{name: "empty between two populated", classes: []string{populated, `[]`, populated}},
		{name: "two populated then empty", classes: []string{populated, populated, `[]`}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			spool := &queueSpool{}
			var want []shared.ID
			for i, classes := range tc.classes {
				id := shared.ID("coverage-" + string(rune('a'+i)))
				want = append(want, AgentReportID(agent, id))
				spool.records = append(spool.records, coverageRecordWithClasses(t, agent, id, uint64(i+1), classes))
			}
			transport := &echoTransport{}
			state := &testStateStore{state: ports.SensorStateDeliveryState{Version: ports.SensorStateDeliveryStateVersion}}
			service := newTestService(t, spool, transport, state, testSigner(t))
			for range tc.classes {
				delivered, err := service.DeliverOnce(context.Background())
				if err != nil || !delivered {
					t.Fatalf("delivery = %t, %v; queue=%d", delivered, err, len(spool.records))
				}
			}
			if delivered, err := service.DeliverOnce(context.Background()); delivered || err != nil {
				t.Fatalf("drained queue delivered=%t err=%v", delivered, err)
			}
			if len(spool.records) != 0 || state.state.Pending != nil || len(transport.sent) != len(want) {
				t.Fatalf("queue=%d pending=%+v sent=%d, want all %d delivered", len(spool.records), state.state.Pending, len(transport.sent), len(want))
			}
			for i, report := range transport.sent {
				if report.ReportID != want[i] {
					t.Fatalf("report %d = %q, want %q in WAL order", i, report.ReportID, want[i])
				}
				if tc.classes[i] != populated {
					for _, s := range report.States {
						if s.Observing() {
							t.Fatalf("empty observation %q shipped an active class: %+v", report.ReportID, s)
						}
					}
				}
			}
		})
	}
}

func TestMalformedCoverageRecordStillStopsDelivery(t *testing.T) {
	agent := shared.ID("agent-state-1")
	bad := coverageRecordWithClasses(t, agent, "coverage-bad", 1, `[]`)
	bad.Payload = []byte(`{"schema_version":0,"observed_at":"2023-11-14T22:13:20Z","classes":[]}`)
	good := coverageRecordWithClasses(t, agent, "coverage-good", 2, populatedClasses(agent))
	spool := &queueSpool{records: []ports.SpoolRecord{bad, good}}
	transport := &echoTransport{}
	state := &testStateStore{state: ports.SensorStateDeliveryState{Version: ports.SensorStateDeliveryStateVersion}}
	service := newTestService(t, spool, transport, state, testSigner(t))
	if delivered, err := service.DeliverOnce(context.Background()); delivered || !errors.Is(err, ErrProtocol) {
		t.Fatalf("malformed record = %t, %v; want protocol error", delivered, err)
	}
	if len(spool.records) != 2 || len(transport.sent) != 0 || state.state.Pending != nil {
		t.Fatalf("malformed record was skipped or shipped: queue=%d sent=%d pending=%+v", len(spool.records), len(transport.sent), state.state.Pending)
	}
}
