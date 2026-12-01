package detectledger

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/detectionprovenance"
	"github.com/KKloudTarus/synapse-ce/internal/domain/fleetagent"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/persistence/memory"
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
	key        fleetagent.AgentSigningKey
	priv       ed25519.PrivateKey
}

// newPendingFixture ingests one batch per engagement while the telemetry is still missing, so every
// detection is left pending.
func newPendingFixture(t *testing.T, batches map[shared.ID][]shared.ID) pendingFixture {
	t.Helper()
	provenance := memory.NewDetectionProvenanceStore()
	telemetry := &eventTelemetryResolver{status: ports.TelemetryReferencesMissing}
	svc, key, priv := newV2Harness(t, memory.NewDetectionRecordStore(), provenance, telemetry, &fakeChain{}, fixedClock{t: time.Unix(1000, 0)}, &seqIDs{}, 0)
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
	return pendingFixture{svc: svc, provenance: provenance, telemetry: telemetry, key: key, priv: priv}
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

// The engagement-scoped pass, which ingest runs, keeps going in the same way.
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

func (partialReconciler) ReconcilePendingDetections(context.Context) (int, error) {
	return 2, errTelemetryStore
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

// An ingested batch whose own detection completes is correlated and reported as sealed even when an
// older detection of the same engagement keeps failing, and the failure still comes back. Before, the
// pass error returned before the batch's records were collected, so the completed detection was never
// correlated: the next ingest saw it as already complete and the tenant pass no longer listed it.
func TestIngestV2CorrelatesItsCompletedItemsDespiteAnOlderFailure(t *testing.T) {
	f := newPendingFixture(t, map[shared.ID][]shared.ID{"eng-1": {"d-a"}})
	snapshot, _ := recordCorrelations(f.svc)
	f.telemetry.set(ports.TelemetryReferencesDurable, map[string]error{"event-d-a": errTelemetryStore})

	batch, items := signedV2BatchOf(t, f.priv, f.key, "eng-1", 2, "d-b")
	result, err := f.svc.IngestV2(tctx(), batch.AgentID, batch, items)
	if !errors.Is(err, errTelemetryStore) {
		t.Fatalf("err = %v, want d-a's failure reported", err)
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

	completed, err := f.svc.ReconcilePendingDetections(ctx)
	if !errors.Is(err, context.Canceled) || completed != 1 {
		t.Fatalf("completed = %d, err = %v; want 1 and canceled", completed, err)
	}
	if got := f.status(t, "eng-3", "d-c"); got != detectionprovenance.StatusPending {
		t.Fatalf("d-c = %s, want pending: the pass stopped at the cancellation", got)
	}
	if actor, ok := snapshot()["eng-1"]; !ok || actor != "system:detection-reconcile" {
		t.Fatalf("eng-1 not correlated after the cancel (actor %q)", actor)
	}
}
