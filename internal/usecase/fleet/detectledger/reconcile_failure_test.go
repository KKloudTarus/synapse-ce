package detectledger

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"log/slog"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/detectionprovenance"
	"github.com/KKloudTarus/synapse-ce/internal/domain/fleetagent"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/persistence/file"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/persistence/memory"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/fleet/fleetaudit"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

// eventTelemetryResolver resolves causal telemetry per event: an event named in fail returns that
// error, every other event resolves to status.
type eventTelemetryResolver struct {
	mu     sync.Mutex
	status ports.TelemetryReferenceStatus
	fail   map[string]error
	onFail func()
}

func (r *eventTelemetryResolver) ResolveTelemetryReferences(_ context.Context, _, _ shared.ID, _ string, refs []fleetagent.TelemetryReference) (ports.TelemetryReferenceStatus, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, ref := range refs {
		if err, ok := r.fail[ref.EventID.String()]; ok {
			if r.onFail != nil {
				r.onFail()
			}
			return "", err
		}
	}
	return r.status, nil
}

func (r *eventTelemetryResolver) set(status ports.TelemetryReferenceStatus, fail map[string]error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.status, r.fail = status, fail
}

// signedV2BatchOf signs one v2 batch carrying a detection per id, each citing its own telemetry event
// "event-<id>".
func signedV2BatchOf(t *testing.T, priv ed25519.PrivateKey, key fleetagent.AgentSigningKey, engagementID shared.ID, sequence uint64, ids ...shared.ID) (fleetagent.AgentBatchV2, []fleetagent.DetectionBatchItemV2) {
	t.Helper()
	batch := fleetagent.AgentBatchV2{Context: "synapse-agent-detection-batch:v2", Version: 2, AgentID: "agent:1", EngagementID: engagementID, Sequence: sequence, KeyID: key.KeyID}
	items := make([]fleetagent.DetectionBatchItemV2, 0, len(ids))
	for i, id := range ids {
		item := fleetagent.DetectionBatchItemV2{
			ID: id, Detection: mkDetection(t, "ps"), AssetID: "asset-1",
			TelemetryRefs:         []fleetagent.TelemetryReference{{StreamID: "stream-1", Epoch: 1, Sequence: uint64(10*sequence) + uint64(i), EventID: "event-" + id, Digest: strings.Repeat("a", 64)}},
			Rulepack:              fleetagent.RulepackReference{ID: "builtin", Version: 1, Digest: strings.Repeat("b", 64)},
			RedactionPolicyDigest: strings.Repeat("c", 64),
		}
		ref, err := item.Reference()
		if err != nil {
			t.Fatal(err)
		}
		batch.Detections = append(batch.Detections, ref)
		items = append(items, item)
	}
	batch.Signature = fleetagent.SignBatchV2(priv, batch)
	return batch, items
}

type pendingFixture struct {
	svc        *Service
	provenance *memory.DetectionProvenanceStore
	telemetry  *eventTelemetryResolver
	audit      *fakeAudit
	key        fleetagent.AgentSigningKey
	priv       ed25519.PrivateKey
}

// newPendingFixture ingests one batch per engagement while the telemetry is still missing, so every
// detection is left pending.
func newPendingFixture(t *testing.T, batches map[shared.ID][]shared.ID) pendingFixture {
	t.Helper()
	provenance := memory.NewDetectionProvenanceStore()
	telemetry := &eventTelemetryResolver{status: ports.TelemetryReferencesMissing}
	svc, key, priv, audit := newV2HarnessWithAudit(t, memory.NewDetectionRecordStore(), provenance, telemetry, &fakeChain{}, fixedClock{t: time.Unix(1000, 0)}, &seqIDs{}, 0)
	engagements := make([]shared.ID, 0, len(batches))
	for engagementID := range batches {
		engagements = append(engagements, engagementID)
	}
	slices.Sort(engagements)
	for i, engagementID := range engagements {
		batch, items := signedV2BatchOf(t, priv, key, engagementID, uint64(i+1), batches[engagementID]...)
		if _, err := svc.IngestV2(tctx(), batch.AgentID, batch, items); err != nil {
			t.Fatal(err)
		}
	}
	return pendingFixture{svc: svc, provenance: provenance, telemetry: telemetry, audit: audit, key: key, priv: priv}
}

func (f pendingFixture) status(t *testing.T, engagementID, detectionID shared.ID) detectionprovenance.Status {
	t.Helper()
	state, found, err := f.provenance.Current(tctx(), engagementID, detectionID)
	if err != nil || !found {
		t.Fatalf("provenance of %s: found=%t err=%v", detectionID, found, err)
	}
	return state.Status
}

var errTelemetryStore = errors.New("telemetry store refused the read")

// One detection whose telemetry cannot be read must not hold back the others in its tenant: the pass
// completes every detection it can and still reports the failure.
func TestReconcilePendingDetectionsContinuesPastAFailingDetection(t *testing.T) {
	f := newPendingFixture(t, map[shared.ID][]shared.ID{"eng-1": {"d-a"}, "eng-2": {"d-b"}})
	f.telemetry.set(ports.TelemetryReferencesDurable, map[string]error{"event-d-a": errTelemetryStore})

	completed, err := f.svc.ReconcilePendingDetections(tctx())
	if !errors.Is(err, errTelemetryStore) {
		t.Fatalf("err = %v, want the failing detection's error", err)
	}
	if completed != 1 {
		t.Fatalf("completed = %d, want 1: d-b's telemetry is durable", completed)
	}
	if got := f.status(t, "eng-2", "d-b"); got != detectionprovenance.StatusComplete {
		t.Fatalf("d-b = %s, want complete", got)
	}
	if got := f.status(t, "eng-1", "d-a"); got != detectionprovenance.StatusPending {
		t.Fatalf("d-a = %s, want still pending for the next pass", got)
	}
}

// The engagement-scoped repair pass keeps going in the same way.
func TestReconcilePendingContinuesPastAFailingDetection(t *testing.T) {
	f := newPendingFixture(t, map[shared.ID][]shared.ID{"eng-1": {"d-a", "d-b"}})
	f.telemetry.set(ports.TelemetryReferencesDurable, map[string]error{"event-d-a": errTelemetryStore})

	completed, err := f.svc.ReconcilePending(tctx(), "eng-1")
	if !errors.Is(err, errTelemetryStore) {
		t.Fatalf("err = %v, want the failing detection's error", err)
	}
	if completed != 1 || f.status(t, "eng-1", "d-b") != detectionprovenance.StatusComplete {
		t.Fatalf("completed = %d, d-b = %s; want 1 and complete", completed, f.status(t, "eng-1", "d-b"))
	}
}

// A detection completed by the pass is correlated even when another detection failed. Before, the
// failure returned first, and the next pass no longer saw the completed detection as pending.
func TestReconcilePendingDetectionsCorrelatesWhatItCompletedDespiteAFailure(t *testing.T) {
	f := newPendingFixture(t, map[shared.ID][]shared.ID{"eng-1": {"d-a"}, "eng-2": {"d-b"}})
	var mu sync.Mutex
	correlated := map[shared.ID]string{}
	f.svc.SetCorrelator(func(_ context.Context, actor string, engagementID shared.ID) (CorrelationProgress, error) {
		mu.Lock()
		defer mu.Unlock()
		correlated[engagementID] = actor
		return CorrelationProgress{}, nil
	})
	f.telemetry.set(ports.TelemetryReferencesDurable, map[string]error{"event-d-a": errTelemetryStore})

	if _, err := f.svc.ReconcilePendingDetections(tctx()); err == nil {
		t.Fatal("want d-a's failure reported")
	}
	f.svc.WaitCorrelation()
	mu.Lock()
	defer mu.Unlock()
	if actor, ok := correlated["eng-2"]; !ok || actor != "system:detection-reconcile" {
		t.Fatalf("correlated = %v, want eng-2 by system:detection-reconcile", correlated)
	}
	if _, ok := correlated["eng-1"]; ok {
		t.Fatalf("correlated = %v: eng-1 completed nothing", correlated)
	}
}

// One failure comes back as it was, so callers classify it as before. Several come back as the first,
// with how many more failed, so a large backlog does not produce an unbounded message.
func TestReconcilePendingDetectionsReportsEveryFailureCompactly(t *testing.T) {
	f := newPendingFixture(t, map[shared.ID][]shared.ID{"eng-1": {"d-a", "d-b", "d-c"}})
	f.telemetry.set(ports.TelemetryReferencesDurable, map[string]error{"event-d-a": errTelemetryStore})
	if _, err := f.svc.ReconcilePendingDetections(tctx()); err == nil || strings.Contains(err.Error(), "more") {
		t.Fatalf("one failure = %v, want it unchanged", err)
	}

	g := newPendingFixture(t, map[shared.ID][]shared.ID{"eng-1": {"d-a", "d-b", "d-c"}})
	g.telemetry.set(ports.TelemetryReferencesDurable, map[string]error{"event-d-a": errTelemetryStore, "event-d-c": errTelemetryStore})
	completed, err := g.svc.ReconcilePendingDetections(tctx())
	if !errors.Is(err, errTelemetryStore) || !strings.Contains(err.Error(), "d-a") || !strings.Contains(err.Error(), "and 1 more") {
		t.Fatalf("two failures = %v, want d-a's error and 1 more", err)
	}
	if completed != 1 || g.status(t, "eng-1", "d-b") != detectionprovenance.StatusComplete {
		t.Fatalf("completed = %d, want d-b completed between the two failures", completed)
	}
}

// Cancellation still stops the pass at once: the remaining detections are left for the next one.
func TestReconcilePendingDetectionsStopsWhenCanceled(t *testing.T) {
	f := newPendingFixture(t, map[shared.ID][]shared.ID{"eng-1": {"d-a"}, "eng-2": {"d-b"}})
	ctx, cancel := context.WithCancel(tctx())
	defer cancel()
	f.telemetry.set(ports.TelemetryReferencesDurable, map[string]error{"event-d-a": context.Canceled})
	f.telemetry.onFail = cancel

	completed, err := f.svc.ReconcilePendingDetections(ctx)
	if !errors.Is(err, context.Canceled) || completed != 0 {
		t.Fatalf("completed = %d, err = %v; want 0 and canceled", completed, err)
	}
	if got := f.status(t, "eng-2", "d-b"); got != detectionprovenance.StatusPending {
		t.Fatalf("d-b = %s, want pending: the pass was canceled before it", got)
	}
}

type partialReconciler struct{}

func (partialReconciler) ResumePendingDetections(context.Context, ports.PendingCursor) (int, ports.PendingCursor, error) {
	return 2, ports.PendingCursor{}, errTelemetryStore
}

// A pass that failed on some detections still completed others, and the runner's log says how many.
func TestReconciliationRunnerLogsWhatAPartialPassCompleted(t *testing.T) {
	var buf bytes.Buffer
	runner, err := NewReconciliationRunner(detectionTenantStoreStub{tenants: []shared.ID{"t1"}}, partialReconciler{}, slog.New(slog.NewJSONHandler(&buf, nil)))
	if err != nil {
		t.Fatal(err)
	}
	if err := runner.RunOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := buf.String(); !strings.Contains(got, `"msg":"detection reconciliation failed"`) || !strings.Contains(got, `"completed":2`) {
		t.Fatalf("log = %s, want the failure with completed 2", got)
	}
}

func TestReconcilePendingStopsWhenCanceled(t *testing.T) {
	f := newPendingFixture(t, map[shared.ID][]shared.ID{"eng-1": {"d-a", "d-b"}})
	ctx, cancel := context.WithCancel(tctx())
	defer cancel()
	f.telemetry.set(ports.TelemetryReferencesDurable, map[string]error{"event-d-a": context.Canceled})
	f.telemetry.onFail = cancel

	if completed, err := f.svc.ReconcilePending(ctx, "eng-1"); !errors.Is(err, context.Canceled) || completed != 0 {
		t.Fatalf("completed = %d, err = %v; want 0 and canceled", completed, err)
	}
	if got := f.status(t, "eng-1", "d-b"); got != detectionprovenance.StatusPending {
		t.Fatalf("d-b = %s, want pending: the pass was canceled before it", got)
	}
}

// recordCorrelations captures every correlation the service schedules, by engagement and actor.
func recordCorrelations(svc *Service) (func() map[shared.ID]string, *sync.Mutex) {
	var mu sync.Mutex
	correlated := map[shared.ID]string{}
	svc.SetCorrelator(func(_ context.Context, actor string, engagementID shared.ID) (CorrelationProgress, error) {
		mu.Lock()
		defer mu.Unlock()
		correlated[engagementID] = actor
		return CorrelationProgress{}, nil
	})
	return func() map[shared.ID]string {
		svc.WaitCorrelation()
		mu.Lock()
		defer mu.Unlock()
		out := map[shared.ID]string{}
		for k, v := range correlated {
			out[k] = v
		}
		return out
	}, &mu
}

// A later batch from the same agent can finish while the periodic runner retries the older detection.
func TestIngestV2CorrelatesItsCompletedItemsDespiteAnOlderFailure(t *testing.T) {
	f := newPendingFixture(t, map[shared.ID][]shared.ID{"eng-1": {"d-a"}})
	var log bytes.Buffer
	f.svc.SetLogger(slog.New(slog.NewJSONHandler(&log, nil)))
	snapshot, _ := recordCorrelations(f.svc)
	f.telemetry.set(ports.TelemetryReferencesDurable, map[string]error{"event-d-a": errTelemetryStore})

	batch, items := signedV2BatchOf(t, f.priv, f.key, "eng-1", 2, "d-b")
	result, err := f.svc.IngestV2(tctx(), batch.AgentID, batch, items)
	if err != nil {
		t.Fatalf("d-b's batch failed on an older detection: %v", err)
	}
	if got := f.status(t, "eng-1", "d-b"); got != detectionprovenance.StatusComplete {
		t.Fatalf("d-b = %s, want complete", got)
	}
	if !slices.Contains(result.SealedRecords, "d-b") {
		t.Fatalf("sealed = %v, want d-b", result.SealedRecords)
	}
	if _, ok := snapshot()["eng-1"]; !ok {
		t.Fatal("eng-1 was not correlated although d-b completed")
	}
	if got := f.status(t, "eng-1", "d-a"); got != detectionprovenance.StatusPending {
		t.Fatalf("d-a = %s, want pending for the runner", got)
	}
	replay, err := f.svc.IngestV2(tctx(), batch.AgentID, batch, items)
	if err != nil || !slices.Equal(replay.Skipped, []shared.ID{"d-b"}) || len(replay.SealedRecords) != 0 {
		t.Fatalf("exact retry = %+v, err = %v, want only d-b skipped", replay, err)
	}
	if f.audit.has("detection.reconciliation_deferred") || log.Len() != 0 {
		t.Fatalf("healthy delivery reported an unrelated failure: %s", log.String())
	}
	if completed, err := f.svc.ReconcilePendingDetections(tctx()); completed != 0 || !errors.Is(err, errTelemetryStore) {
		t.Fatalf("periodic pass completed %d, err = %v; want d-a's failure", completed, err)
	}
	f.telemetry.set(ports.TelemetryReferencesDurable, nil)
	if completed, err := f.svc.ReconcilePendingDetections(tctx()); completed != 1 || err != nil {
		t.Fatalf("periodic retry completed %d, err = %v; want d-a completed", completed, err)
	}
	f.svc.WaitCorrelation()
}

func TestIngestV2ExactRetryPreservesHistoricalBatchAudit(t *testing.T) {
	f := newPendingFixture(t, map[shared.ID][]shared.ID{"eng-1": {"d-a"}})
	audit := file.NewAuditLog(filepath.Join(t.TempDir(), "audit.jsonl"))
	clock := &mutableClock{now: time.Unix(1000, 0)}
	batch, items := signedV2BatchOf(t, f.priv, f.key, "eng-1", 2, "d-b")
	// Before upgrade, the batch was successfully admitted with missing telemetry. Its audit recorded
	// that pass's completed count. A lost response brings the exact batch back after upgrade.
	if _, err := f.svc.IngestV2(tctx(), batch.AgentID, batch, items); err != nil {
		t.Fatal(err)
	}
	const legacy = "detection.v2_batch_reconciled"
	f.svc.audit, f.svc.batchAudit, f.svc.clock = audit, audit, clock
	if err := f.svc.recordAuditOnce(tctx(), legacy, batch.AgentID.String(), detectionBatchAuditKey(legacy, batch.AgentID, batch.EngagementID, batch.Sequence),
		map[string]string{"engagement": "eng-1", "sequence": "2", "completed": "0"}); err != nil {
		t.Fatal(err)
	}
	f.telemetry.set(ports.TelemetryReferencesDurable, map[string]error{"event-d-a": errTelemetryStore})
	for range 2 {
		clock.now = clock.now.Add(time.Second)
		if _, err := f.svc.IngestV2(tctx(), batch.AgentID, batch, items); err != nil {
			t.Fatal(err)
		}
	}
	entries, err := audit.List(tctx(), 10)
	if err != nil {
		t.Fatal(err)
	}
	actions := map[string]int{}
	for _, entry := range entries {
		actions[entry.Action]++
		if entry.Action == legacy && (entry.Metadata["completed"] != "0" || !entry.At.Equal(time.Unix(1000, 0))) {
			t.Fatalf("historical success audit changed: %+v", entry)
		}
		if entry.Action == "detection.v2_batch_acknowledged" && (entry.Metadata["detections"] != "1" || !entry.At.Equal(time.Unix(1001, 0))) {
			t.Fatalf("first acknowledgement changed on redelivery: %+v", entry)
		}
	}
	if actions[legacy] != 1 || actions["detection.reconciliation_deferred"] != 0 || actions["detection.v2_batch_acknowledged"] != 1 {
		t.Fatalf("audit actions = %v, want one historical outcome and one acknowledgement", actions)
	}
}

// The unrelated resolver blocks until cancellation if the request accidentally touches it.
type slowEventResolver struct {
	event shared.ID
	calls int
}

func (r *slowEventResolver) ResolveTelemetryReferences(ctx context.Context, _, _ shared.ID, _ string, refs []fleetagent.TelemetryReference) (ports.TelemetryReferenceStatus, error) {
	for _, ref := range refs {
		if ref.EventID == r.event {
			r.calls++
			<-ctx.Done()
			return "", ctx.Err()
		}
	}
	return ports.TelemetryReferencesDurable, nil
}

func TestIngestV2SkipsBlockedResolverOnDeliveryAndReplay(t *testing.T) {
	f := newPendingFixture(t, map[shared.ID][]shared.ID{"eng-1": {"d-a"}})
	slow := &slowEventResolver{event: "event-d-a"}
	f.svc.telemetry = slow
	batch, items := signedV2BatchOf(t, f.priv, f.key, "eng-1", 2, "d-b")
	for delivery := range 2 {
		ctx, cancel := context.WithTimeout(tctx(), 300*time.Millisecond)
		result, err := f.svc.IngestV2(ctx, batch.AgentID, batch, items)
		cancel()
		if err != nil || slow.calls != 0 || len(result.EvidenceIDs) != 1 ||
			(delivery == 0 && !slices.Equal(result.SealedRecords, []shared.ID{"d-b"})) ||
			(delivery == 1 && !slices.Equal(result.Skipped, []shared.ID{"d-b"})) {
			t.Fatalf("delivery %d: result=%+v err=%v unrelated resolver calls=%d", delivery, result, err, slow.calls)
		}
	}
}

func TestRunnerFailureAuditSurvivesRecoveryWithoutAnotherDelivery(t *testing.T) {
	f := newPendingFixture(t, map[shared.ID][]shared.ID{"eng-1": {"d-a", "d-b"}})
	var logs bytes.Buffer
	f.svc.SetLogger(slog.New(slog.NewJSONHandler(&logs, nil)))
	clock := &mutableClock{now: time.Unix(1000, 0)}
	f.svc.clock = clock
	f.telemetry.set(ports.TelemetryReferencesMissing, map[string]error{"event-d-a": errTelemetryStore})
	// The audit sink is unavailable while detection repair observes the failure twice.
	const action = "detection.reconciliation_deferred"
	f.audit.failAction = action
	detectionRunner, err := NewReconciliationRunner(detectionTenantStoreStub{tenants: []shared.ID{"t1"}}, f.svc, f.svc.log)
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := detectionRunner.RunOnce(tctx()); err != nil {
			t.Fatal(err)
		}
		clock.now = clock.now.Add(time.Minute)
	}
	pending, err := f.provenance.ListPendingFleetAudits(tctx())
	if err != nil || len(pending) != 1 || !pending[0].Entry.At.Equal(time.Unix(1000, 0)) {
		t.Fatalf("durable obligations = %+v, err = %v; want exactly the first failed observation", pending, err)
	}
	audits, err := fleetaudit.NewReconciler([]ports.FleetAuditIntentStore{f.provenance}, f.audit)
	if err != nil {
		t.Fatal(err)
	}
	if err := audits.Reconcile(tctx()); err == nil {
		t.Fatal("unavailable audit sink accepted the obligation")
	}
	f.telemetry.set(ports.TelemetryReferencesDurable, nil)
	if err := detectionRunner.RunOnce(tctx()); err != nil {
		t.Fatal(err)
	}
	if got := f.status(t, "eng-1", "d-a"); got != detectionprovenance.StatusComplete {
		t.Fatalf("d-a = %s", got)
	}
	f.audit.failAction = ""
	for range 2 {
		if err := audits.Reconcile(tctx()); err != nil {
			t.Fatal(err)
		}
	}
	entry := f.audit.last[action]
	if f.audit.recordedOnce(pending[0].ID) != 1 || !entry.At.Equal(time.Unix(1000, 0)) || entry.Target != "eng-1" || entry.Actor != "system:detection-reconcile" {
		t.Fatalf("recovered audit = %+v", entry)
	}
	if pending, err = f.provenance.ListPendingFleetAudits(tctx()); err != nil || len(pending) != 0 {
		t.Fatalf("pending after delivery = %+v, err = %v", pending, err)
	}
	if !strings.Contains(logs.String(), "failed_detections") {
		t.Fatal("runner did not log the observed failure")
	}
	for _, diagnostic := range []string{logs.String(), fmt.Sprint(entry)} {
		if strings.Contains(diagnostic, errTelemetryStore.Error()) || strings.Contains(diagnostic, "d-a") {
			t.Fatalf("diagnostic disclosed resolver or detection content: %s", diagnostic)
		}
	}
}

func TestIngestV2AcknowledgesDistinctSignedManifestsAfterSequenceReset(t *testing.T) {
	f := newPendingFixture(t, nil)
	f.telemetry.set(ports.TelemetryReferencesDurable, nil)
	audit := file.NewAuditLog(filepath.Join(t.TempDir(), "audit.jsonl"))
	f.svc.audit, f.svc.batchAudit = audit, audit
	const action = "detection.v2_batch_acknowledged"
	wantManifests := map[string]bool{}
	for _, id := range []shared.ID{"d-a", "d-b"} {
		batch, items := signedV2BatchOf(t, f.priv, f.key, "eng-1", 1, id)
		wantManifests[fmt.Sprintf("%x", fleetagent.DetectionBatchManifestDigest(batch))] = true
		result, err := f.svc.IngestV2(tctx(), batch.AgentID, batch, items)
		if err != nil || !slices.Equal(result.SealedRecords, []shared.ID{id}) || (id == "d-b" && !result.Gap.Replay) {
			t.Fatalf("%s delivery = %+v, err = %v", id, result, err)
		}
		replay, err := f.svc.IngestV2(tctx(), batch.AgentID, batch, items)
		if err != nil || !slices.Equal(replay.Skipped, []shared.ID{id}) || !slices.Equal(replay.EvidenceIDs, result.EvidenceIDs) {
			t.Fatalf("%s redelivery = %+v, err = %v", id, replay, err)
		}
	}
	entries, err := audit.List(tctx(), 20)
	if err != nil {
		t.Fatal(err)
	}
	acks := 0
	for _, e := range entries {
		if e.Action == action {
			acks++
			digest := e.Metadata["manifest_sha256"]
			if !wantManifests[digest] || e.Metadata["idempotency_key"] != action+":"+digest {
				t.Fatalf("unexpected acknowledgement for manifest %q, key %q", digest, e.Metadata["idempotency_key"])
			}
			delete(wantManifests, digest)
		}
	}
	if acks != 2 || len(wantManifests) != 0 {
		t.Fatalf("acknowledgements=%d missing manifests=%v", acks, wantManifests)
	}
	report, err := audit.Verify(tctx())
	if err != nil || !report.Intact {
		t.Fatalf("audit chain=%+v err=%v", report, err)
	}
}

type unreadableDetection struct {
	ports.DetectionProvenanceStore
	id shared.ID
}

func (s unreadableDetection) Current(ctx context.Context, engagementID, detectionID shared.ID) (detectionprovenance.Current, bool, error) {
	if detectionID == s.id {
		return detectionprovenance.Current{}, false, shared.ErrNotFound
	}
	return s.DetectionProvenanceStore.Current(ctx, engagementID, detectionID)
}

func TestIngestV2CorrelatesCompletedMembersWhenAnotherAdmissionCannotBeRead(t *testing.T) {
	f := newPendingFixture(t, nil)
	f.svc.provenance = unreadableDetection{f.provenance, "d-b"}
	correlations, _ := recordCorrelations(f.svc)
	f.telemetry.set(ports.TelemetryReferencesDurable, nil)
	batch, items := signedV2BatchOf(t, f.priv, f.key, "eng-1", 1, "d-a", "d-b")
	result, err := f.svc.IngestV2(tctx(), batch.AgentID, batch, items)
	var internal interface{ InternalOnly() }
	if !errors.Is(err, shared.ErrNotFound) || !errors.As(err, &internal) || !slices.Equal(result.SealedRecords, []shared.ID{"d-a"}) || !result.CorrelationScheduled || f.audit.has("detection.v2_batch_acknowledged") {
		t.Fatalf("partial result = %+v, err = %v", result, err)
	}
	pending, auditErr := f.provenance.ListPendingFleetAudits(tctx())
	if auditErr != nil || len(pending) != 1 || pending[0].Entry.Action != "detection.reconciliation_deferred" {
		t.Fatalf("first failure reading an admitted item = %+v, err = %v", pending, auditErr)
	}
	if got := correlations()["eng-1"]; got != batch.AgentID.String() {
		t.Fatalf("correlation actor = %q", got)
	}
	f.svc.provenance = f.provenance
	result, err = f.svc.IngestV2(tctx(), batch.AgentID, batch, items)
	if err != nil || !slices.Equal(result.Skipped, []shared.ID{"d-a"}) || !slices.Equal(result.SealedRecords, []shared.ID{"d-b"}) || !f.audit.has("detection.v2_batch_acknowledged") {
		t.Fatalf("recovered result = %+v, err = %v", result, err)
	}
	f.svc.WaitCorrelation()
}

// A pass canceled after it completed a detection still correlates that engagement before returning the
// cancellation; the next pass no longer lists the detection as pending.
func TestReconcilePendingDetectionsCorrelatesBeforeReturningCancellation(t *testing.T) {
	f := newPendingFixture(t, map[shared.ID][]shared.ID{"eng-1": {"d-a"}, "eng-2": {"d-b"}, "eng-3": {"d-c"}})
	snapshot, _ := recordCorrelations(f.svc)
	ctx, cancel := context.WithCancel(tctx())
	defer cancel()
	f.telemetry.set(ports.TelemetryReferencesDurable, map[string]error{"event-d-b": context.Canceled})
	f.telemetry.onFail = cancel

	completed, next, err := f.svc.ResumePendingDetections(ctx, ports.PendingCursor{})
	want := ports.PendingCursor{EngagementID: "eng-1", DetectionID: "d-a"}
	if !errors.Is(err, context.Canceled) || completed != 1 || next != want {
		t.Fatalf("completed = %d, next = %+v, err = %v; want 1 and a fresh attempt for interrupted d-b", completed, next, err)
	}
	if got := f.status(t, "eng-3", "d-c"); got != detectionprovenance.StatusPending {
		t.Fatalf("d-c = %s, want pending: the pass stopped at the cancellation", got)
	}
	if actor, ok := snapshot()["eng-1"]; !ok || actor != "system:detection-reconcile" {
		t.Fatalf("eng-1 not correlated after the cancel (actor %q)", actor)
	}
	f.telemetry.set(ports.TelemetryReferencesDurable, nil)
	completed, next, err = f.svc.ResumePendingDetections(tctx(), next)
	correlated := snapshot()
	if completed != 2 || next != (ports.PendingCursor{}) || err != nil || f.status(t, "eng-2", "d-b") != detectionprovenance.StatusComplete ||
		correlated["eng-2"] != "system:detection-reconcile" || correlated["eng-3"] != "system:detection-reconcile" {
		t.Fatalf("visit resumed after parent cancellation = %d completed, next %+v, %v; want d-b and d-c completed and correlated", completed, next, err)
	}
}
