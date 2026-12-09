package detectledger

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/persistence/memory"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

// engagementOwners answers EngagementInTenant from an engagement to owning-tenant map. An engagement
// mapped to "" exists in no tenant. An unlisted engagement belongs to whichever tenant asks, so the tests
// that are not about tenancy can ingest into any engagement id.
type engagementOwners map[shared.ID]shared.ID

func (o engagementOwners) EngagementInTenant(_ context.Context, tenantID, id shared.ID) (bool, error) {
	owner, listed := o[id]
	if !listed {
		return true, nil
	}
	return !owner.IsZero() && owner == tenantID, nil
}

// engagementLookup records what the gate asked for and answers with err.
type engagementLookup struct {
	mu    sync.Mutex
	err   error
	asked [][2]shared.ID
}

func (l *engagementLookup) EngagementInTenant(_ context.Context, tenantID, id shared.ID) (bool, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.asked = append(l.asked, [2]shared.ID{tenantID, id})
	return l.err == nil, l.err
}

// The engagement of a batch comes from the body. One owned by another tenant, or by none, is refused
// before any provenance, evidence or projection row is written, the refusal is audited, and both cases
// get the same error, so the answer does not tell the agent whether the id exists elsewhere (#1825).
func TestIngestV2RefusesAnEngagementOutsideTheAgentsTenant(t *testing.T) {
	messages := map[string]string{}
	for name, owners := range map[string]engagementOwners{
		"another tenant's": {"eng-1": "t2"},
		"no tenant's":      {"eng-1": ""},
	} {
		t.Run(name, func(t *testing.T) {
			records, provenance, chain := memory.NewDetectionRecordStore(), memory.NewDetectionProvenanceStore(), &fakeChain{}
			svc, key, priv, audit := newV2HarnessWithAudit(t, records, provenance, &mutableTelemetryResolver{status: ports.TelemetryReferencesDurable}, chain, fixedClock{t: time.Unix(1000, 0)}, &seqIDs{}, 0)
			svc.SetEngagementOwnership(owners)
			// Sequence 3 after none would open a gap: the refusal must come before the gap is read or audited.
			batch, items := signedV2BatchOf(t, priv, key, "eng-1", 3, "d-v2")

			_, err := svc.IngestV2(tctx(), batch.AgentID, batch, items)
			if !errors.Is(err, shared.ErrForbidden) {
				t.Fatalf("err = %v, want forbidden", err)
			}
			if audit.has("detection.batch_gap") {
				t.Fatal("a refused batch recorded a sequence gap")
			}
			messages[name] = err.Error()
			if entry := audit.last["detection.v2_batch_rejected"]; entry.Metadata["reason"] != rejectedEngagementReason || entry.Target != "eng-1" {
				t.Fatalf("rejection audit = %+v, want reason %s on eng-1", entry, rejectedEngagementReason)
			}
			if _, found, err := provenance.Current(tctx(), "eng-1", items[0].ID); err != nil || found {
				t.Fatalf("provenance written for a refused engagement: found=%v err=%v", found, err)
			}
			if len(chain.kinds()) != 0 {
				t.Fatalf("sealed %v for a refused engagement", chain.kinds())
			}
			if recs, err := records.ListDetections(tctx(), "eng-1"); err != nil || len(recs) != 0 {
				t.Fatalf("projection rows = %d err = %v, want none", len(recs), err)
			}
		})
	}
	if messages["another tenant's"] != messages["no tenant's"] {
		t.Fatalf("the refusal tells the engagements apart: %q vs %q", messages["another tenant's"], messages["no tenant's"])
	}
}

func TestIngestRefusesAnEngagementOutsideTheAgentsTenant(t *testing.T) {
	messages := map[string]string{}
	for name, owners := range map[string]engagementOwners{
		"another tenant's": {"eng-1": "t2"},
		"no tenant's":      {"eng-1": ""},
	} {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t, 0)
			h.svc.SetEngagementOwnership(owners)
			items := []IngestItem{{ID: "d1", Detection: mkDetection(t, "ps"), AssetID: "asset-1"}}
			_, err := h.svc.Ingest(tctx(), "agent:1", h.signedBatch(t, 3, items), items)
			if !errors.Is(err, shared.ErrForbidden) {
				t.Fatalf("err = %v, want forbidden", err)
			}
			if h.audit.has("detection.batch_gap") {
				t.Fatal("a refused batch recorded a sequence gap")
			}
			messages[name] = err.Error()
			if entry := h.audit.last["detection.batch_rejected"]; entry.Metadata["reason"] != rejectedEngagementReason {
				t.Fatalf("rejection audit = %+v, want reason %s", entry, rejectedEngagementReason)
			}
			if len(h.chain.kinds()) != 0 {
				t.Fatalf("sealed %v for a refused engagement", h.chain.kinds())
			}
			if recs, err := h.store.ListDetections(tctx(), "eng-1"); err != nil || len(recs) != 0 {
				t.Fatalf("projection rows = %d err = %v, want none", len(recs), err)
			}
		})
	}
	if messages["another tenant's"] != messages["no tenant's"] {
		t.Fatalf("the refusal tells the engagements apart: %q vs %q", messages["another tenant's"], messages["no tenant's"])
	}
}

// The gate reads the engagement under the tenant of the authenticated context, never a tenant the batch
// could name, and only after the batch's signature verified.
func TestIngestV2AsksForTheEngagementInTheAgentsTenant(t *testing.T) {
	svc, key, priv, _ := newV2HarnessWithAudit(t, memory.NewDetectionRecordStore(), memory.NewDetectionProvenanceStore(), &mutableTelemetryResolver{status: ports.TelemetryReferencesMissing}, &fakeChain{}, fixedClock{t: time.Unix(1000, 0)}, &seqIDs{}, 0)
	lookup := &engagementLookup{}
	svc.SetEngagementOwnership(lookup)
	batch, items := signedV2Batch(t, priv, key)

	forged := batch
	forged.Signature = "AAAA"
	if _, err := svc.IngestV2(tctx(), batch.AgentID, forged, items); err == nil {
		t.Fatal("a forged batch was admitted")
	}
	if len(lookup.asked) != 0 {
		t.Fatalf("an unverified batch reached the engagement lookup: %v", lookup.asked)
	}
	if _, err := svc.IngestV2(tctx(), batch.AgentID, batch, items); err != nil {
		t.Fatal(err)
	}
	if len(lookup.asked) != 1 || lookup.asked[0] != [2]shared.ID{"t1", "eng-1"} {
		t.Fatalf("asked %v, want [[t1 eng-1]]", lookup.asked)
	}
}

// A check that fails is the server's fault: it is not a 403, not audited as a refusal, and reaches the
// agent as a retryable 500 whatever the cause wraps, so the agent retries the same batch instead of
// dropping it. A validation sentinel inside the cause must not turn it into a final 400.
func TestIngestV2KeepsAnEngagementCheckFailureRetryable(t *testing.T) {
	for name, cause := range map[string]error{
		"store unavailable": errors.New("engagement store unavailable"),
		"wrapped sentinel":  fmt.Errorf("%w: stored engagement row is malformed", shared.ErrValidation),
	} {
		t.Run(name, func(t *testing.T) {
			provenance := memory.NewDetectionProvenanceStore()
			svc, key, priv, audit := newV2HarnessWithAudit(t, memory.NewDetectionRecordStore(), provenance, &mutableTelemetryResolver{}, &fakeChain{}, fixedClock{t: time.Unix(1000, 0)}, &seqIDs{}, 0)
			svc.SetEngagementOwnership(&engagementLookup{err: cause})
			batch, items := signedV2Batch(t, priv, key)

			_, err := svc.IngestV2(tctx(), batch.AgentID, batch, items)
			var internal interface{ InternalOnly() }
			if !errors.Is(err, cause) || !errors.As(err, &internal) || errors.Is(err, shared.ErrForbidden) {
				t.Fatalf("err = %v, want the cause, marked internal, not forbidden", err)
			}
			if audit.has("detection.v2_batch_rejected") {
				t.Fatal("a failed check was audited as a refused batch")
			}
			if _, found, _ := provenance.Current(tctx(), "eng-1", items[0].ID); found {
				t.Fatal("provenance written although the engagement could not be checked")
			}
		})
	}
}

// A ledger composed without the check refuses every batch rather than admitting it unchecked.
func TestIngestRefusesEveryBatchWithoutAnEngagementCheck(t *testing.T) {
	records, provenance, chain := memory.NewDetectionRecordStore(), memory.NewDetectionProvenanceStore(), &fakeChain{}
	svc, key, priv, _ := newV2HarnessWithAudit(t, records, provenance, &mutableTelemetryResolver{status: ports.TelemetryReferencesDurable}, chain, fixedClock{t: time.Unix(1000, 0)}, &seqIDs{}, 0)
	svc.SetEngagementOwnership(nil)
	batch, items := signedV2Batch(t, priv, key)
	if _, err := svc.IngestV2(tctx(), batch.AgentID, batch, items); !errors.Is(err, errEngagementGateMissing) {
		t.Fatalf("v2 err = %v, want the missing check", err)
	}
	if _, found, _ := provenance.Current(tctx(), "eng-1", items[0].ID); found {
		t.Fatal("v2 provenance written without the engagement check")
	}

	h := newHarness(t, 0)
	h.svc.SetEngagementOwnership(nil)
	v1 := []IngestItem{{ID: "d1", Detection: mkDetection(t, "ps"), AssetID: "asset-1"}}
	if _, err := h.svc.Ingest(tctx(), "agent:1", h.signedBatch(t, 1, v1), v1); !errors.Is(err, errEngagementGateMissing) {
		t.Fatalf("v1 err = %v, want the missing check", err)
	}
	if len(h.chain.kinds()) != 0 || len(chain.kinds()) != 0 {
		t.Fatal("sealed without the engagement check")
	}
}

func TestIngestV2ReturnsItsOwnReconcileFailureOnDeliveryAndRetry(t *testing.T) {
	f := newPendingFixture(t, map[shared.ID][]shared.ID{"eng-1": {"d-a"}})
	own := fmt.Errorf("%w: telemetry unavailable for this detection", shared.ErrForbidden)
	f.telemetry.set(ports.TelemetryReferencesDurable, map[string]error{"event-d-a": errTelemetryStore, "event-d-b": own})
	snapshot, _ := recordCorrelations(f.svc)

	batch, items := signedV2BatchOf(t, f.priv, f.key, "eng-1", 2, "d-b", "d-c")
	for attempt := 1; attempt <= 2; attempt++ {
		result, err := f.svc.IngestV2(tctx(), batch.AgentID, batch, items)
		var internal interface{ InternalOnly() }
		if !errors.As(err, &internal) || !errors.Is(err, own) || errors.Is(err, errTelemetryStore) {
			t.Fatalf("attempt %d: err = %v, want only the batch's failure marked internal", attempt, err)
		}
		if attempt == 1 && (!slices.Equal(result.SealedRecords, []shared.ID{"d-c"}) || snapshot()["eng-1"] != batch.AgentID.String()) {
			t.Fatalf("first delivery did not seal and correlate d-c: %+v", result)
		}
		if attempt == 2 && (!slices.Equal(result.Skipped, []shared.ID{"d-c"}) || len(result.SealedRecords) != 0) {
			t.Fatalf("retry did not skip the completed detection: %+v", result)
		}
	}
	f.telemetry.set(ports.TelemetryReferencesDurable, map[string]error{"event-d-a": errTelemetryStore})
	result, err := f.svc.IngestV2(tctx(), batch.AgentID, batch, items)
	if err != nil || !slices.Equal(result.SealedRecords, []shared.ID{"d-b"}) || !slices.Equal(result.Skipped, []shared.ID{"d-c"}) {
		t.Fatalf("retry after recovery = %+v, err = %v", result, err)
	}
	f.svc.WaitCorrelation()
}
