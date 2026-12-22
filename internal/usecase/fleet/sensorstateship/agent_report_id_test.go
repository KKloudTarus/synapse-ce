package sensorstateship

import (
	"context"
	"crypto/ed25519"
	"errors"
	"strings"
	"testing"

	"github.com/KKloudTarus/synapse-ce/internal/domain/fleetagent"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

func TestAgentReportIDSeparatesAgentsAndIsStable(t *testing.T) {
	const event = shared.ID("health_00112233445566778899aabbccddeeff")
	a := AgentReportID("agent-a", event)
	b := AgentReportID("agent-b", event)
	if a == b {
		t.Fatalf("two agents derived the same report id %q for one WAL event", a)
	}
	if again := AgentReportID("agent-a", event); again != a {
		t.Fatalf("report id is not stable across retries: %q then %q", a, again)
	}
	if other := AgentReportID("agent-a", "health_ffeeddccbbaa99887766554433221100"); other == a {
		t.Fatalf("two WAL events of one agent share report id %q", a)
	}
	for _, id := range []shared.ID{a, b} {
		if !isAgentReportID(id) || !strings.HasPrefix(id.String(), agentReportIDPrefix) || len(id.String()) != len(agentReportIDPrefix)+32 {
			t.Fatalf("report id %q is not an agent-scoped id", id)
		}
	}
	if isAgentReportID(event) {
		t.Fatalf("legacy WAL event id %q reads as agent-scoped", event)
	}
}

func TestIdenticalEmptyObservationsFromTwoAgentsGetDistinctReports(t *testing.T) {
	for _, classes := range []string{`[]`, `null`} {
		recordA := coverageRecordWithClasses(t, "agent-a", "health_same", 1, classes)
		recordB := coverageRecordWithClasses(t, "agent-b", "health_same", 1, classes)
		if string(recordA.Payload) != string(recordB.Payload) || recordA.EventID != recordB.EventID {
			t.Fatalf("fixture must reproduce two byte-identical empty observations")
		}
		reportA, err := BuildReport("agent-a", "asset-a", testSigner(t), recordA)
		if err != nil {
			t.Fatal(err)
		}
		reportB, err := BuildReport("agent-b", "asset-b", testSigner(t), recordB)
		if err != nil {
			t.Fatal(err)
		}
		if reportA.ReportID == reportB.ReportID {
			t.Fatalf("classes=%s: both agents issued report %q", classes, reportA.ReportID)
		}
		if reportA.PayloadDigest != reportB.PayloadDigest {
			t.Fatalf("classes=%s: scoping must not change the payload evidence", classes)
		}
	}
}

// conflictingTransport refuses the listed report IDs as held by different content, as the control
// plane answers when another agent of the tenant already stored that ID.
type conflictingTransport struct {
	taken map[shared.ID]bool
	sent  []fleetagent.SensorStateReport
	saved *testStateStore // when set, records reports sent before they were saved
	early []shared.ID
}

func (t *conflictingTransport) ShipSensorState(_ context.Context, _ string, report fleetagent.SensorStateReport) (ACK, error) {
	t.sent = append(t.sent, report)
	if t.saved != nil && (t.saved.state.Pending == nil || t.saved.state.Pending.Report.ReportID != report.ReportID) {
		t.early = append(t.early, report.ReportID)
	}
	if t.taken[report.ReportID] {
		return ACK{}, ErrReportConflict
	}
	return ACK{Acknowledged: true, ReportID: report.ReportID}, nil
}

func TestLegacyPendingReportStuckOnConflictIsReissuedUnderAgentID(t *testing.T) {
	agent := shared.ID("agent-state-1")
	signer := testSigner(t)
	record := coverageRecordWithClasses(t, agent, "health_legacyemptyobservation00", 3, `[]`)
	legacy, err := BuildReport(agent, "asset-state-1", signer, record)
	if err != nil {
		t.Fatal(err)
	}
	// An agent built before agent-scoped IDs saved its pending report under the bare WAL event ID.
	legacy.ReportID = record.EventID
	legacy.Signature = fleetagent.SignSensorState(signer.PrivateKey, legacy)
	spool := &queueSpool{records: []ports.SpoolRecord{record}}
	state := &testStateStore{state: ports.SensorStateDeliveryState{Version: ports.SensorStateDeliveryStateVersion,
		Pending: &ports.PendingSensorStateReport{Epoch: record.Position.Epoch, WALThrough: record.Position.Sequence, Report: legacy}}}
	transport := &conflictingTransport{taken: map[shared.ID]bool{record.EventID: true}, saved: state}
	service := newTestService(t, spool, transport, state, signer)

	delivered, err := service.DeliverOnce(context.Background())
	if err != nil || !delivered {
		t.Fatalf("stuck legacy report delivery = %t, %v", delivered, err)
	}
	if len(transport.sent) != 2 || transport.sent[0].ReportID != record.EventID {
		t.Fatalf("sent = %+v, want the saved legacy report first", transport.sent)
	}
	// A crash after the send must resend the scoped report, so it has to be on disk first.
	if len(transport.early) != 0 {
		t.Fatalf("sent before being saved: %v", transport.early)
	}
	reissued := transport.sent[1]
	if reissued.ReportID != AgentReportID(agent, record.EventID) {
		t.Fatalf("re-issued report id = %q, want %q", reissued.ReportID, AgentReportID(agent, record.EventID))
	}
	if reissued.PayloadDigest != legacy.PayloadDigest || !reissued.ObservedAt.Equal(legacy.ObservedAt) || len(reissued.States) != len(legacy.States) {
		t.Fatalf("re-issue changed the observation: legacy=%+v reissued=%+v", legacy, reissued)
	}
	if err := fleetagent.VerifySensorState(signer.PrivateKey.Public().(ed25519.PublicKey), reissued); err != nil {
		t.Fatalf("re-issued report signature does not verify: %v", err)
	}
	if fleetagent.VerifySensorState(signer.PrivateKey.Public().(ed25519.PublicKey), legacy) != nil {
		t.Fatalf("fixture legacy report must verify under its own id")
	}
	if len(spool.records) != 0 || state.state.Pending != nil {
		t.Fatalf("queue=%d pending=%+v after delivery", len(spool.records), state.state.Pending)
	}
}

func TestLegacyPendingReportAcceptedAsIsIsNotReissued(t *testing.T) {
	agent := shared.ID("agent-state-1")
	signer := testSigner(t)
	record := coverageRecordWithClasses(t, agent, "health_ownearliercopy0000000000", 4, `[]`)
	legacy, err := BuildReport(agent, "asset-state-1", signer, record)
	if err != nil {
		t.Fatal(err)
	}
	legacy.ReportID = record.EventID
	legacy.Signature = fleetagent.SignSensorState(signer.PrivateKey, legacy)
	spool := &queueSpool{records: []ports.SpoolRecord{record}}
	state := &testStateStore{state: ports.SensorStateDeliveryState{Version: ports.SensorStateDeliveryStateVersion,
		Pending: &ports.PendingSensorStateReport{Epoch: record.Position.Epoch, WALThrough: record.Position.Sequence, Report: legacy}}}
	transport := &conflictingTransport{taken: map[shared.ID]bool{}}
	service := newTestService(t, spool, transport, state, signer)
	if delivered, err := service.DeliverOnce(context.Background()); err != nil || !delivered {
		t.Fatalf("legacy retry = %t, %v", delivered, err)
	}
	if len(transport.sent) != 1 || transport.sent[0].ReportID != record.EventID || !sameReport(transport.sent[0], legacy) {
		t.Fatalf("an accepted legacy report must be resent exactly once as saved, sent=%+v", transport.sent)
	}
}

func TestConflictOnAgentScopedReportIsStillRefused(t *testing.T) {
	agent := shared.ID("agent-state-1")
	record := coverageRecordWithClasses(t, agent, "health_scopedconflict0000000000", 5, `[]`)
	spool := &queueSpool{records: []ports.SpoolRecord{record}}
	state := &testStateStore{state: ports.SensorStateDeliveryState{Version: ports.SensorStateDeliveryStateVersion}}
	transport := &conflictingTransport{taken: map[shared.ID]bool{AgentReportID(agent, record.EventID): true}}
	service := newTestService(t, spool, transport, state, testSigner(t))
	delivered, err := service.DeliverOnce(context.Background())
	if delivered || !errors.Is(err, ErrProtocol) || !strings.Contains(err.Error(), ErrReportConflict.Error()) {
		t.Fatalf("conflict on an agent-scoped id = %t, %v; want a protocol refusal", delivered, err)
	}
	if len(transport.sent) != 1 || len(spool.records) != 1 || state.state.Pending == nil {
		t.Fatalf("refused report must stay pending with its WAL record: sent=%d queue=%d pending=%+v", len(transport.sent), len(spool.records), state.state.Pending)
	}
}
