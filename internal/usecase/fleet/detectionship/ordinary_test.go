package detectionship

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/detection"
	"github.com/KKloudTarus/synapse-ce/internal/domain/fleetagent"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

type deliveryReceipts struct {
	sequence uint64
	err      error
}

func TestOrdinaryRunDrainsRetainedRecordsBeforeIdle(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		q := &memorySpool{records: []ports.SpoolRecord{spoolDetection(1, "old-a"), spoolDetection(2, "old-b"), spoolDetection(3, "old-c"), ordinaryRecord(t, 4, "tail")}}
		store := &retainingStore{}
		store.ok, store.state = true, initialState()
		store.state.Pending = &ports.DetectionPendingBatch{EngagementID: "eng-1", Sequence: 1, Epoch: 1, Through: 1, EventIDs: []shared.ID{"old-a"}}
		cfg := testConfig()
		cfg.AssetID, cfg.Receipts, cfg.IdleInterval = "asset-1", &deliveryReceipts{sequence: 9}, time.Hour
		tr := &receiptTransport{}
		s, err := NewService(q, tr, store, cfg)
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
		defer cancel()
		if err := s.Run(ctx); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatal(err)
		}
		if q.acked != 4 || len(store.retained) != 3 || len(tr.sent) != 1 || tr.sent[0][0].ID != "tail" || len(q.peeks) != 5 {
			t.Fatalf("ack=%d retained=%d sent=%d peeks=%d", q.acked, len(store.retained), len(tr.sent), len(q.peeks))
		}
	})
}

func TestUpgradeRetainsPendingLegacyBatchBeforeShippingTail(t *testing.T) {
	ctx := t.Context()
	q := &memorySpool{records: []ports.SpoolRecord{spoolDetection(1, "old-a"), spoolDetection(2, "old-b"), ordinaryRecord(t, 3, "new")}}
	store := &retainingStore{}
	store.ok = true
	store.state = initialState()
	store.state.Pending = &ports.DetectionPendingBatch{EngagementID: "eng-1", Sequence: 1, Epoch: 1, Through: 2, EventIDs: []shared.ID{"old-a", "old-b"}}
	cfg := testConfig()
	cfg.AssetID = "asset-1"
	cfg.Receipts = &deliveryReceipts{sequence: 8}
	tr := &receiptTransport{}
	open := func() *Service {
		t.Helper()
		s, err := NewService(q, tr, store, cfg)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	store.failure = errors.New("storage unavailable")
	if delivered, err := open().DeliverOnce(ctx); delivered || !errors.Is(err, store.failure) || q.acked != 0 || store.state.Pending == nil {
		t.Fatalf("legacy batch not retained on failure: delivered=%v err=%v", delivered, err)
	}
	store.failure = nil
	if delivered, err := open().DeliverOnce(ctx); delivered || err != nil || q.acked != 2 || store.state.Pending != nil || len(store.retained) != 2 || store.retained[0].EventID != "old-a" || store.retained[1].EventID != "old-b" {
		t.Fatalf("legacy batch blocked valid tail: delivered=%v ack=%d retained=%d err=%v", delivered, q.acked, len(store.retained), err)
	}
	if delivered, err := open().DeliverOnce(ctx); !delivered || err != nil || len(tr.sent) != 1 || tr.sent[0][0].ID != "new" || tr.batches[0].Sequence != 2 || q.acked != 3 {
		t.Fatalf("unexpected post-upgrade delivery: delivered=%v err=%v", delivered, err)
	}
}

type rawBacklog struct {
	*memorySpool
	remaining int64
	source    shared.ID
}

func (q *rawBacklog) HasQueuedTelemetry(_ context.Context, ids map[shared.ID]struct{}) (bool, error) {
	_, ok := ids[q.source]
	return q.remaining > 0 && ok, nil
}

func (q *rawBacklog) Stats(ctx context.Context) (ports.SpoolStats, error) {
	stats, err := q.memorySpool.Stats(ctx)
	stats.Priorities = append(stats.Priorities, ports.SpoolPriorityStats{Priority: fleetagent.PriorityP3, Records: q.remaining})
	return stats, err
}

func TestOrdinaryOfflineBacklogWaitsForRawDelivery(t *testing.T) {
	q := &rawBacklog{memorySpool: &memorySpool{records: []ports.SpoolRecord{ordinaryRecord(t, 1, "offline")}}, remaining: 1, source: "raw-event"}
	store := &retainingStore{}
	tr := &receiptTransport{}
	cfg := testConfig()
	cfg.Now = func() time.Time { return shipNow.Add(48 * time.Hour) }
	cfg.AssetID = "asset-1"
	receipts := &deliveryReceipts{err: ports.ErrDetectionPending}
	cfg.Receipts = receipts
	s, err := NewService(q, tr, store, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if sent, err := s.DeliverOnce(t.Context()); sent || !errors.Is(err, ports.ErrDetectionPending) || len(store.retained) != 0 || q.acked != 0 {
		t.Fatalf("offline queue misclassified: sent=%v ack=%d err=%v", sent, q.acked, err)
	}
	q.remaining = 0
	receipts.err = ports.ErrReceiptPublishing
	if sent, err := s.DeliverOnce(t.Context()); sent || !errors.Is(err, ports.ErrDetectionPending) || len(store.retained) != 0 || q.acked != 0 {
		t.Fatalf("receipt commit misclassified: sent=%v ack=%d err=%v", sent, q.acked, err)
	}
	receipts.err, receipts.sequence = nil, 3
	if sent, err := s.DeliverOnce(t.Context()); !sent || err != nil || q.acked != 1 || len(tr.sent) != 1 {
		t.Fatalf("recovered delivery: sent=%v ack=%d err=%v", sent, q.acked, err)
	}
}

func TestOrdinaryExpiredReceiptRetainsSource(t *testing.T) {
	q := &rawBacklog{memorySpool: &memorySpool{records: []ports.SpoolRecord{ordinaryRecord(t, 1, "expired"), ordinaryRecord(t, 2, "tail")}}, remaining: 2, source: "unrelated"}
	q.records[1].Payload = []byte(strings.ReplaceAll(string(q.records[1].Payload), "raw-event", "second-event"))
	store := &retainingStore{}
	cfg := testConfig()
	cfg.AssetID = "asset-1"
	cfg.Now = func() time.Time { return shipNow.Add(5 * time.Minute) }
	cfg.Receipts = &deliveryReceipts{err: ports.ErrDetectionPending}
	tr := &receiptTransport{}
	s, err := NewService(q, tr, store, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if sent, err := s.DeliverOnce(t.Context()); sent || err != nil || len(tr.sent) != 0 || len(store.retained) != 1 || store.reasons[0] != "receipt_unavailable" || store.retained[0].EventID != "expired" || q.acked != 1 {
		t.Fatalf("expired receipt: sent=%v ack=%d err=%v", sent, q.acked, err)
	}
	q.remaining++
	cfg.Receipts = &deliveryReceipts{sequence: 4}
	s, err = NewService(q, tr, store, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if sent, err := s.DeliverOnce(t.Context()); !sent || err != nil || q.acked != 2 || len(tr.sent) != 1 || tr.sent[0][0].ID != "tail" {
		t.Fatalf("unrelated traffic blocked valid tail: sent=%v ack=%d err=%v", sent, q.acked, err)
	}
}

type retainingStore struct {
	memoryState
	failure  error
	retained []ports.SpoolRecord
	reasons  []string
}

func (s *retainingStore) RetainUnresolved(_ context.Context, _ shared.ID, record ports.SpoolRecord, reason string) error {
	if s.failure != nil {
		return s.failure
	}
	s.retained = append(s.retained, record)
	s.reasons = append(s.reasons, reason)
	return nil
}

func TestOrdinaryQueueRetainsLegacyBeforeProgress(t *testing.T) {
	ctx := t.Context()
	q := &memorySpool{records: []ports.SpoolRecord{spoolDetection(1, "legacy"), ordinaryRecord(t, 2, "valid")}}
	store := &retainingStore{failure: errors.New("no space")}
	tr := &receiptTransport{}
	cfg := testConfig()
	cfg.AssetID = "asset-1"
	cfg.Receipts = &deliveryReceipts{sequence: 3}
	s, err := NewService(q, tr, store, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if sent, err := s.DeliverOnce(ctx); sent || !errors.Is(err, store.failure) || q.acked != 0 || len(q.records) != 2 {
		t.Fatalf("unrecorded disposition advanced queue: delivered=%v err=%v", sent, err)
	}
	store.failure = nil
	if sent, err := s.DeliverOnce(ctx); sent || err != nil || q.acked != 1 || len(tr.batches) != 0 || len(store.retained) != 1 || store.retained[0].EventID != "legacy" || store.reasons[0] != "legacy" {
		t.Fatalf("unexpected legacy disposition: delivered=%v ack=%d err=%v", sent, q.acked, err)
	}
	s, err = NewService(q, tr, store, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if sent, err := s.DeliverOnce(ctx); !sent || err != nil || q.acked != 2 || len(tr.sent) != 1 || tr.sent[0][0].ID != "valid" {
		t.Fatalf("tail blocked: delivered=%v ack=%d err=%v", sent, q.acked, err)
	}
}

func TestOrdinaryReplayRejectsChangedSourceAndKeepsPending(t *testing.T) {
	q := &memorySpool{records: []ports.SpoolRecord{ordinaryRecord(t, 1, "first")}}
	store := &memoryState{}
	tr := &receiptTransport{failure: errors.New("response lost")}
	cfg := testConfig()
	cfg.AssetID = "asset-1"
	cfg.Receipts = &deliveryReceipts{sequence: 7}
	s, err := NewService(q, tr, store, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.DeliverOnce(t.Context()); !errors.Is(err, tr.failure) {
		t.Fatal(err)
	}
	tr.failure = nil
	q.records[0].Payload = []byte(strings.ReplaceAll(string(q.records[0].Payload), "raw-event", "unrelated"))
	s, err = NewService(q, tr, store, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if delivered, err := s.DeliverOnce(t.Context()); delivered || !errors.Is(err, ErrDeliveryState) || q.acked != 0 || len(tr.sent) != 1 {
		t.Fatalf("changed WAL accepted: %v %v", delivered, err)
	}
}

func (r *deliveryReceipts) ResolveDetectionSources(_ context.Context, agent, asset shared.ID, sources []detection.EventSource) ([]fleetagent.TelemetryReference, error) {
	if agent != "agent-1" || asset != "asset-1" {
		return nil, errors.New("wrong enrollment")
	}
	if r.err != nil {
		return nil, r.err
	}
	refs := make([]fleetagent.TelemetryReference, len(sources))
	for i, s := range sources {
		refs[i] = fleetagent.TelemetryReference{StreamID: "delivered", Epoch: 2, Sequence: r.sequence, EventID: s.EventID, Digest: s.Digest}
	}
	return refs, nil
}

type receiptTransport struct {
	captureTransport
	batches []fleetagent.AgentBatchV2
	sent    [][]fleetagent.DetectionBatchItemV2
	failure error
}

func (r *receiptTransport) SendDetectionBatchV2(_ context.Context, _ string, b fleetagent.AgentBatchV2, items []fleetagent.DetectionBatchItemV2) error {
	r.batches = append(r.batches, b)
	r.sent = append(r.sent, items)
	return r.failure
}
func ordinaryRecord(t *testing.T, pos uint64, id shared.ID) ports.SpoolRecord {
	t.Helper()
	record := spoolDetection(pos, id)
	d := validDetection()
	d.Evidence[0].Source = detection.EventSource{EventID: "raw-event", Digest: strings.Repeat("a", 64)}
	raw, err := fleetagent.NewDetectionSpoolV1(d)
	if err != nil {
		t.Fatal(err)
	}
	raw.Rulepack = &fleetagent.RulepackReference{ID: "builtin", Version: 1, Digest: strings.Repeat("b", 64)}
	raw.RedactionPolicyDigest = strings.Repeat("c", 64)
	record.Payload, err = json.Marshal(raw)
	if err != nil {
		t.Fatal(err)
	}
	return record
}
func TestOrdinaryDeliveryFreezesReceiptsBeforeLostReply(t *testing.T) {
	ctx := t.Context()
	q := &memorySpool{records: []ports.SpoolRecord{ordinaryRecord(t, 1, "first"), ordinaryRecord(t, 2, "second")}}
	state := &memoryState{}
	tr := &receiptTransport{failure: errors.New("reply lost")}
	receipts := &deliveryReceipts{sequence: 17}
	cfg := testConfig()
	cfg.AssetID = "asset-1"
	cfg.Receipts = receipts
	s, err := NewService(q, tr, state, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if sent, err := s.DeliverOnce(ctx); sent || !errors.Is(err, tr.failure) || q.acked != 0 || len(tr.batches) != 1 {
		t.Fatalf("send=%v ack=%d batches=%d err=%v", sent, q.acked, len(tr.batches), err)
	}
	if len(tr.sent[0]) != 2 || tr.sent[0][0].ID != "first" || tr.sent[0][1].ID != "second" || tr.sent[0][0].TelemetryRefs[0].Sequence != 17 || tr.sent[0][0].TelemetryRefs[0].EventID != "raw-event" {
		t.Fatalf("incorrect delivered identities: %+v", tr.sent)
	}
	receipts.err = ports.ErrDetectionUnresolved
	tr.failure = nil
	s, err = NewService(q, tr, state, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if sent, err := s.DeliverOnce(ctx); !sent || err != nil || q.acked != 2 || len(tr.batches) != 2 {
		t.Fatalf("retry=%v ack=%d batches=%d err=%v", sent, q.acked, len(tr.batches), err)
	}
	if tr.batches[0].Signature != tr.batches[1].Signature || tr.sent[1][0].TelemetryRefs[0] != tr.sent[0][0].TelemetryRefs[0] || state.state.Pending != nil || state.state.NextSequence != 2 {
		t.Fatal("retry changed the original signed delivery")
	}
}
func TestOrdinaryDeliveryDoesNotConfirmMissingSources(t *testing.T) {
	ctx := t.Context()
	q := &memorySpool{records: []ports.SpoolRecord{ordinaryRecord(t, 1, "first")}}
	state := &memoryState{}
	tr := &receiptTransport{}
	receipts := &deliveryReceipts{err: ports.ErrDetectionPending}
	cfg := testConfig()
	cfg.AssetID = "asset-1"
	cfg.Receipts = receipts
	s, err := NewService(q, tr, state, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if sent, err := s.DeliverOnce(ctx); sent || !errors.Is(err, ports.ErrDetectionPending) || q.acked != 0 || len(tr.batches) != 0 || len(tr.items) != 0 {
		t.Fatalf("send=%v ack=%d err=%v", sent, q.acked, err)
	}
	receipts.err = nil
	receipts.sequence = 3
	tr.failure = ports.ErrDetectionPending
	if sent, err := s.DeliverOnce(ctx); sent || !errors.Is(err, ports.ErrDetectionPending) || q.acked != 0 || state.state.Pending == nil {
		t.Fatalf("pending=%v ack=%d err=%v", sent, q.acked, err)
	}
	tr.failure = ports.ErrDetectionUnresolved
	if sent, err := s.DeliverOnce(ctx); sent || !errors.Is(err, ports.ErrDetectionUnresolved) || q.acked != 0 {
		t.Fatalf("rejected=%v ack=%d err=%v", sent, q.acked, err)
	}
}
