package telemetryingest

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/detection"
	"github.com/KKloudTarus/synapse-ce/internal/domain/fleetagent"
	"github.com/KKloudTarus/synapse-ce/internal/domain/privacy"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/persistence/memory"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/fleet/sensorstateship"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

// agentKeys resolves one telemetry signing key per enrolled agent.
type agentKeys map[shared.ID]fleetagent.AgentSigningKey

func (k agentKeys) ResolveSigningKey(_ context.Context, agentID shared.ID, keyID string) (fleetagent.AgentSigningKey, error) {
	if key, ok := k[agentID]; ok && key.KeyID == keyID {
		return key, nil
	}
	return fleetagent.AgentSigningKey{}, shared.ErrNotFound
}

// ingestTransport delivers an agent's report to the real ingest service in-process and answers a stored
// conflict the way the HTTP layer does (409), which the agent adapter turns into ErrReportConflict.
type ingestTransport struct {
	svc   *Service
	ctx   context.Context
	agent shared.ID
	sent  []fleetagent.SensorStateReport
}

func (t *ingestTransport) ShipSensorState(_ context.Context, _ string, report fleetagent.SensorStateReport) (sensorstateship.ACK, error) {
	t.sent = append(t.sent, report)
	result, err := t.svc.IngestSensorState(t.ctx, t.agent, report)
	if errors.Is(err, shared.ErrConflict) {
		return sensorstateship.ACK{}, fmt.Errorf("%w: %w", sensorstateship.ErrReportConflict, err)
	}
	if err != nil {
		return sensorstateship.ACK{}, err
	}
	return sensorstateship.ACK{Acknowledged: true, ReportID: result.ReportID}, nil
}

type walQueue struct{ records []ports.SpoolRecord }

func (q *walQueue) PeekPriority(_ context.Context, _ fleetagent.DeliveryPriority, _ ports.PeekSpoolRequest) ([]ports.SpoolRecord, error) {
	if len(q.records) == 0 {
		return nil, nil
	}
	return q.records[:1], nil
}

func (q *walQueue) Ack(_ context.Context, ack ports.SpoolACK) (ports.SpoolACKResult, error) {
	kept := q.records[:0]
	for _, r := range q.records {
		if r.Position.Epoch != ack.Epoch || r.Position.Sequence > ack.Through {
			kept = append(kept, r)
		}
	}
	q.records = kept
	return ports.SpoolACKResult{RemovedRecords: 1, HighestACKed: ack.Through}, nil
}

type journal struct {
	state ports.SensorStateDeliveryState
}

func (j *journal) Load(context.Context) (ports.SensorStateDeliveryState, error) { return j.state, nil }
func (j *journal) Save(_ context.Context, s ports.SensorStateDeliveryState) error {
	j.state = s
	return nil
}

type scopeAgent struct {
	id      shared.ID
	asset   shared.ID
	priv    ed25519.PrivateKey
	key     fleetagent.AgentSigningKey
	wal     *walQueue
	journal *journal
	ship    *ingestTransport
	service *sensorstateship.Service
}

type scopeFixture struct {
	svc    *Service
	states *memory.SensorStateStore
	ctx    context.Context
	now    time.Time
	agents map[shared.ID]*scopeAgent
}

func newScopeFixture(t *testing.T, ids ...shared.ID) *scopeFixture {
	t.Helper()
	now := time.Unix(1_700_000_000, 0).UTC()
	ctx := shared.WithTenant(context.Background(), tenant)
	transport := memory.NewTelemetryTransportStore()
	policies := memory.NewPrivacyPolicyStore()
	assignment, err := privacy.NewAssignment(tenant, privacy.DefaultPolicy(), "test-operator", now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := policies.PutPrivacyPolicy(ctx, assignment); err != nil {
		t.Fatal(err)
	}
	keys := agentKeys{}
	fx := &scopeFixture{states: memory.NewSensorStateStore(), ctx: ctx, now: now, agents: map[shared.ID]*scopeAgent{}}
	for _, id := range ids {
		pub, priv, err := ed25519.GenerateKey(nil)
		if err != nil {
			t.Fatal(err)
		}
		key, err := fleetagent.NewSigningKey(id, fleetagent.PurposeTelemetryBatch, pub, now.Add(-time.Hour), now.Add(time.Hour))
		if err != nil {
			t.Fatal(err)
		}
		keys[id] = key
		asset := shared.ID("asset-" + id.String())
		if err := transport.BindTelemetryAsset(ctx, ports.TelemetryAssetBinding{TenantID: tenant, AgentID: id, AssetID: asset, UpdatedAt: now}); err != nil {
			t.Fatal(err)
		}
		fx.agents[id] = &scopeAgent{id: id, asset: asset, priv: priv, key: key, wal: &walQueue{},
			journal: &journal{state: ports.SensorStateDeliveryState{Version: ports.SensorStateDeliveryStateVersion}}}
	}
	svc, err := NewService(transport, keys, policies, &fakeAudit{}, &fakeClock{now: now})
	if err != nil {
		t.Fatal(err)
	}
	svc.SetSensorStateStore(fx.states)
	fx.svc = svc
	for _, a := range fx.agents {
		a.ship = &ingestTransport{svc: svc, ctx: ctx, agent: a.id}
		a.service, err = sensorstateship.NewService(a.wal, a.ship, a.journal, sensorstateship.Config{
			AgentID: a.id, AssetID: a.asset, Token: "token",
			Signer: sensorstateship.Signer{PrivateKey: a.priv, KeyID: a.key.KeyID},
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	return fx
}

// emptyObservation builds the WAL record an agent writes for an observation that saw no class: the
// payload names no agent, and its event ID is derived from kind and payload alone, as the agent spool
// derives it, so two agents recording at one instant produce byte-identical records.
func emptyObservation(t *testing.T, agent shared.ID, at time.Time, sequence uint64) ports.SpoolRecord {
	t.Helper()
	payload, err := json.Marshal(struct {
		SchemaVersion int                       `json:"schema_version"`
		ObservedAt    time.Time                 `json:"observed_at"`
		Classes       []detection.ClassCoverage `json:"classes"`
	}{SchemaVersion: 1, ObservedAt: at, Classes: []detection.ClassCoverage{}})
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(append([]byte(string(ports.SpoolRecordCoverage)+"\x00"), payload...))
	return ports.SpoolRecord{
		Kind: ports.SpoolRecordCoverage,
		Position: fleetagent.StreamPosition{Priority: fleetagent.PriorityP0, Epoch: 1, Sequence: sequence,
			Session: fleetagent.CanonicalSessionID(agent), Boot: "boot-1"},
		EventID:     shared.ID("health_" + hex.EncodeToString(digest[:16])),
		ContentType: "application/vnd.synapse.sensor-health+json;version=1", Payload: payload,
		ObservedAt: at, EnqueuedAt: at, MustNotShed: true, SchemaVersion: 1,
	}
}

func populatedObservation(t *testing.T, agent shared.ID, at time.Time, sequence uint64) ports.SpoolRecord {
	t.Helper()
	record := emptyObservation(t, agent, at, sequence)
	payload, err := json.Marshal(struct {
		SchemaVersion int                       `json:"schema_version"`
		ObservedAt    time.Time                 `json:"observed_at"`
		Classes       []detection.ClassCoverage `json:"classes"`
	}{SchemaVersion: 1, ObservedAt: at, Classes: []detection.ClassCoverage{
		{Class: detection.ClassProcess, HostID: agent, State: detection.StateActive, Since: at},
	}})
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(append([]byte(string(ports.SpoolRecordCoverage)+"\x00"), payload...))
	record.Payload, record.EventID = payload, shared.ID("health_"+hex.EncodeToString(digest[:16]))
	return record
}

func (fx *scopeFixture) drain(t *testing.T, a *scopeAgent) {
	t.Helper()
	for range 10 {
		delivered, err := a.service.DeliverOnce(context.Background())
		if err != nil {
			t.Fatalf("%s delivery failed: %v", a.id, err)
		}
		if !delivered {
			return
		}
	}
	t.Fatalf("%s did not drain", a.id)
}

func (fx *scopeFixture) stored(t *testing.T, agent shared.ID) []shared.ID {
	t.Helper()
	rows, err := fx.states.ListSensorStates(fx.ctx, ports.SensorStateQuery{AgentID: agent})
	if err != nil {
		t.Fatal(err)
	}
	ids := make([]shared.ID, 0, len(rows))
	for _, row := range rows {
		if row.AgentID != agent {
			t.Fatalf("query for %s returned a row of %s", agent, row.AgentID)
		}
		ids = append(ids, row.ReportID)
	}
	return ids
}

func TestTwoAgentsWithIdenticalEmptyObservationsBothDeliver(t *testing.T) {
	fx := newScopeFixture(t, "agent-a", "agent-b")
	a, b := fx.agents["agent-a"], fx.agents["agent-b"]
	boot := fx.now.Add(-30 * time.Minute)
	a.wal.records = []ports.SpoolRecord{emptyObservation(t, a.id, boot, 1), populatedObservation(t, a.id, boot.Add(time.Minute), 2)}
	b.wal.records = []ports.SpoolRecord{emptyObservation(t, b.id, boot, 1), populatedObservation(t, b.id, boot.Add(time.Minute), 2)}
	if a.wal.records[0].EventID != b.wal.records[0].EventID {
		t.Fatal("fixture must give both agents the same WAL event id for the empty observation")
	}

	fx.drain(t, a)
	fx.drain(t, b)

	for _, agent := range []*scopeAgent{a, b} {
		if len(agent.wal.records) != 0 || agent.journal.state.Pending != nil {
			t.Fatalf("%s kept %d records and pending=%+v", agent.id, len(agent.wal.records), agent.journal.state.Pending)
		}
		ids := fx.stored(t, agent.id)
		if len(ids) != 2 {
			t.Fatalf("%s stored %d reports, want the empty and the populated observation", agent.id, len(ids))
		}
	}
	if got := fx.stored(t, a.id); got[0] == fx.stored(t, b.id)[0] {
		t.Fatalf("both agents' empty observations share report id %q", got[0])
	}
}

func TestResentReportIsStoredOnceAndConflictingContentIsRefused(t *testing.T) {
	fx := newScopeFixture(t, "agent-a")
	a := fx.agents["agent-a"]
	a.wal.records = []ports.SpoolRecord{emptyObservation(t, a.id, fx.now.Add(-time.Minute), 1)}
	fx.drain(t, a)
	sent := a.ship.sent[0]

	if _, err := fx.svc.IngestSensorState(fx.ctx, a.id, sent); err != nil {
		t.Fatalf("resending the same report: %v", err)
	}
	if ids := fx.stored(t, a.id); len(ids) != 1 || ids[0] != sent.ReportID {
		t.Fatalf("resend stored %v, want exactly %q once", ids, sent.ReportID)
	}

	changed := sent
	changed.ObservedAt = sent.ObservedAt.Add(time.Second)
	changed.States = append([]detection.ClassCoverage(nil), sent.States...)
	for i := range changed.States {
		changed.States[i].Since = changed.ObservedAt
	}
	changed.Signature = fleetagent.SignSensorState(a.priv, changed)
	if _, err := fx.svc.IngestSensorState(fx.ctx, a.id, changed); !errors.Is(err, shared.ErrConflict) {
		t.Fatalf("different content under report %q = %v, want a conflict", sent.ReportID, err)
	}
	if ids := fx.stored(t, a.id); len(ids) != 1 {
		t.Fatalf("refused report changed history: %v", ids)
	}
}

func TestAgentStuckOnLegacyConflictRecoversAfterUpgrade(t *testing.T) {
	fx := newScopeFixture(t, "agent-a", "agent-b")
	a, b := fx.agents["agent-a"], fx.agents["agent-b"]
	boot := fx.now.Add(-30 * time.Minute)
	empty := emptyObservation(t, a.id, boot, 1)

	// Before the upgrade both agents issued reports under the bare WAL event ID. Agent A's was stored.
	legacyA, err := sensorstateship.BuildReport(a.id, a.asset, sensorstateship.Signer{PrivateKey: a.priv, KeyID: a.key.KeyID}, empty)
	if err != nil {
		t.Fatal(err)
	}
	legacyA.ReportID = empty.EventID
	legacyA.Signature = fleetagent.SignSensorState(a.priv, legacyA)
	if _, err := fx.svc.IngestSensorState(fx.ctx, a.id, legacyA); err != nil {
		t.Fatal(err)
	}

	// Agent B saved the same legacy ID as its pending report and was refused on every start, with more
	// records queued behind it. Its journal and WAL survive the upgrade unchanged.
	recordB := emptyObservation(t, b.id, boot, 1)
	legacyB, err := sensorstateship.BuildReport(b.id, b.asset, sensorstateship.Signer{PrivateKey: b.priv, KeyID: b.key.KeyID}, recordB)
	if err != nil {
		t.Fatal(err)
	}
	legacyB.ReportID = recordB.EventID
	legacyB.Signature = fleetagent.SignSensorState(b.priv, legacyB)
	if _, err := fx.svc.IngestSensorState(fx.ctx, b.id, legacyB); !errors.Is(err, shared.ErrConflict) {
		t.Fatalf("fixture must reproduce the legacy conflict, got %v", err)
	}
	b.wal.records = []ports.SpoolRecord{recordB, populatedObservation(t, b.id, boot.Add(time.Minute), 2), populatedObservation(t, b.id, boot.Add(2*time.Minute), 3)}
	b.journal.state.Pending = &ports.PendingSensorStateReport{Epoch: 1, WALThrough: 1, Report: legacyB}

	fx.drain(t, b)

	if len(b.wal.records) != 0 || b.journal.state.Pending != nil {
		t.Fatalf("agent B still holds %d records, pending=%+v", len(b.wal.records), b.journal.state.Pending)
	}
	if ids := fx.stored(t, b.id); len(ids) != 3 {
		t.Fatalf("agent B stored %v, want its empty observation and both later reports", ids)
	}
	if ids := fx.stored(t, a.id); len(ids) != 1 || ids[0] != empty.EventID {
		t.Fatalf("agent A's legacy report changed: %v", ids)
	}
}
