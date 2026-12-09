package httpapi

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	engdom "github.com/KKloudTarus/synapse-ce/internal/domain/engagement"
	"github.com/KKloudTarus/synapse-ce/internal/domain/fleetagent"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/persistence/memory"
	"github.com/KKloudTarus/synapse-ce/internal/platform/worksign"
	detectledger "github.com/KKloudTarus/synapse-ce/internal/usecase/fleet/detectledger"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/fleetagentuc"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/fleetwork"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

// agentTelemetry leaves every detection pending until failing names an agent; that agent's telemetry
// then fails to resolve with an error that names it, and every other agent's resolves as durable.
type agentTelemetry struct {
	mu      sync.Mutex
	failing shared.ID
}

func (r *agentTelemetry) ResolveTelemetryReferences(_ context.Context, agentID, _ shared.ID, _ string, _ []fleetagent.TelemetryReference) (ports.TelemetryReferenceStatus, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	switch {
	case r.failing.IsZero():
		return ports.TelemetryReferencesMissing, nil
	case agentID == r.failing:
		return "", fmt.Errorf("%w: telemetry of agent %s is not readable", shared.ErrForbidden, agentID)
	}
	return ports.TelemetryReferencesDurable, nil
}

func (r *agentTelemetry) failFor(agentID shared.ID) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.failing = agentID
}

// multiKeyResolver resolves the detection key of every agent registered in it.
type multiKeyResolver struct {
	mu   sync.Mutex
	keys map[shared.ID]fleetagent.AgentSigningKey
}

func (r *multiKeyResolver) ResolveSigningKey(_ context.Context, agentID shared.ID, keyID string) (fleetagent.AgentSigningKey, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	key, ok := r.keys[agentID]
	if !ok || key.KeyID != keyID {
		return fleetagent.AgentSigningKey{}, shared.ErrNotFound
	}
	return key, nil
}

func (r *multiKeyResolver) register(t *testing.T, agentID shared.ID) (string, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	key, err := fleetagent.NewSigningKey(agentID, fleetagent.PurposeDetectionBatch, pub, time.Now().Add(-time.Hour), time.Now().Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.keys[agentID] = key
	return key.KeyID, priv
}

func TestIngestDetectionsReportsReconcileFailureOnlyToTheOwningBatch(t *testing.T) {
	agentSvc, err := fleetagentuc.NewService(memory.NewFleetAgentStore(), ftAudit{}, ftClock{}, &ftIDs{})
	if err != nil {
		t.Fatal(err)
	}
	signer, err := worksign.New([]byte("0123456789012345678901234567890123"))
	if err != nil {
		t.Fatal(err)
	}
	workSvc, err := fleetwork.NewService(memory.NewWorkOrderStore(), signer, ftAudit{}, ftClock{}, &ftIDs{})
	if err != nil {
		t.Fatal(err)
	}
	telemetry := &agentTelemetry{}
	keys := &multiKeyResolver{keys: map[shared.ID]fleetagent.AgentSigningKey{}}
	detSvc, err := detectledger.NewServiceWithProvenance(memory.NewDetectionRecordStore(), memory.NewDetectionProvenanceStore(), telemetry, fakeDetChain{}, keys, ftAudit{}, ftClock{}, &ftIDs{}, 0)
	if err != nil {
		t.Fatal(err)
	}
	detSvc.SetEngagementOwnership(detectionEngagements(t, "default", "eng-1"))
	var requestLog bytes.Buffer
	rt := &Router{log: slog.New(slog.NewJSONHandler(&requestLog, nil))}
	rt.SetFleet(agentSvc, workSvc, func() time.Time { return time.Now().UTC() }, "")
	rt.SetFleetDetectionIngest(detSvc)
	h := rt.fleet.handler()

	tokenA, agentA := enrolAgent(t, h, agentSvc)
	tokenB, agentB := enrolAgent(t, h, agentSvc)
	keyA, privA := keys.register(t, agentA)
	keyB, privB := keys.register(t, agentB)

	// Agent B's detection is admitted and stays pending: its telemetry has not arrived.
	bodyB := signedDetectionBodyFor(t, agentB, "eng-1", keyB, privB, 1)
	if w := fleetCall(h, http.MethodPost, "/api/v1/fleet/detections", tokenB, bodyB, true); w.Code != http.StatusOK {
		t.Fatalf("agent B's own batch: %d %s", w.Code, w.Body.String())
	}

	telemetry.failFor(agentB)
	w := fleetCall(h, http.MethodPost, "/api/v1/fleet/detections", tokenA, signedDetectionBodyFor(t, agentA, "eng-1", keyA, privA, 1), true)
	if w.Code != http.StatusOK {
		t.Errorf("agent A's batch: %d %s, want 200", w.Code, w.Body.String())
	}
	if strings.Contains(w.Body.String(), agentB.String()) {
		t.Errorf("agent A's response names agent B: %s", w.Body.String())
	}
	w = fleetCall(h, http.MethodPost, "/api/v1/fleet/detections", tokenB, bodyB, true)
	if w.Code != http.StatusInternalServerError || strings.Contains(w.Body.String(), agentB.String()) {
		t.Errorf("agent B's exact retry: %d %s, want a generic 500", w.Code, w.Body.String())
	}
	for _, want := range []string{"request failed", "reconcile batch detections", "failed_detections"} {
		if !strings.Contains(requestLog.String(), want) {
			t.Fatalf("request log missing %q", want)
		}
	}
	if strings.Contains(requestLog.String(), "telemetry of agent") || strings.Contains(requestLog.String(), agentB.String()) {
		t.Fatal("request log contains the resolver's private details")
	}
}

// detectionEngagements is an engagement repository holding the given visible engagements of one tenant.
func detectionEngagements(t *testing.T, tenant shared.ID, ids ...shared.ID) *memory.EngagementRepository {
	t.Helper()
	repo := memory.NewEngagementRepository()
	for _, id := range ids {
		if err := repo.Create(context.Background(), &engdom.Engagement{ID: id, TenantID: tenant, Name: id.String(), Client: "c", Status: engdom.StatusActive}); err != nil {
			t.Fatal(err)
		}
	}
	return repo
}

// runDetectionIngestEngagementHarness is the in-memory leg of the hostile harness for #1825: an agent of
// tenantA ships a signed detection batch naming tenantB's engagement. It is refused with 403 and writes no
// provenance, and an engagement id that exists nowhere gets the same answer. The PostgreSQL leg, where the
// foreign key made the difference observable, is TestHostileHarnessDetectionIngestPostgres.
func runDetectionIngestEngagementHarness(t *testing.T) {
	agentSvc, err := fleetagentuc.NewService(memory.NewFleetAgentStore(), ftAudit{}, ftClock{}, &ftIDs{})
	if err != nil {
		t.Fatal(err)
	}
	signer, err := worksign.New([]byte("0123456789012345678901234567890123"))
	if err != nil {
		t.Fatal(err)
	}
	workSvc, err := fleetwork.NewService(memory.NewWorkOrderStore(), signer, ftAudit{}, ftClock{}, &ftIDs{})
	if err != nil {
		t.Fatal(err)
	}
	engagements := detectionEngagements(t, "tenantA", "engA")
	if err := engagements.Create(context.Background(), &engdom.Engagement{ID: "engB", TenantID: "tenantB", Name: "B", Client: "B", Status: engdom.StatusActive}); err != nil {
		t.Fatal(err)
	}
	keys := &multiKeyResolver{keys: map[shared.ID]fleetagent.AgentSigningKey{}}
	provenance := memory.NewDetectionProvenanceStore()
	detSvc, err := detectledger.NewServiceWithProvenance(memory.NewDetectionRecordStore(), provenance, durableDetTelemetry{}, fakeDetChain{}, keys, ftAudit{}, ftClock{}, &ftIDs{}, 0)
	if err != nil {
		t.Fatal(err)
	}
	detSvc.SetEngagementOwnership(engagements)
	rt := &Router{log: discardLog()}
	rt.SetFleet(agentSvc, workSvc, func() time.Time { return time.Now().UTC() }, "")
	rt.SetFleetDetectionIngest(detSvc)
	h := rt.fleet.handler()

	enrolToken, err := agentSvc.MintEnrolToken(context.Background(), "op", "tenantA", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	token, agentID := enrolWithToken(t, h, enrolToken)
	keyID, priv := keys.register(t, agentID)
	ingest := func(engagementID shared.ID, sequence uint64) (int, string) {
		w := fleetCall(h, http.MethodPost, "/api/v1/fleet/detections", token, signedDetectionBodyFor(t, agentID, engagementID, keyID, priv, sequence), true)
		return w.Code, strings.TrimSpace(w.Body.String())
	}
	if code, body := ingest("engA", 1); code != http.StatusOK {
		t.Fatalf("own engagement: %d %s", code, body)
	}
	foreignCode, foreignBody := ingest("engB", 2)
	if foreignCode != http.StatusForbidden {
		t.Fatalf("tenantB's engagement: %d %s, want 403", foreignCode, foreignBody)
	}
	missingCode, missingBody := ingest("eng-nowhere", 3)
	if missingCode != foreignCode || strings.ReplaceAll(missingBody, "eng-nowhere", "engB") != foreignBody {
		t.Fatalf("existence oracle: %d %s vs %d %s", foreignCode, foreignBody, missingCode, missingBody)
	}
	if rows, err := provenance.ListCurrent(shared.WithTenant(context.Background(), "tenantA"), "engB"); err != nil || len(rows) != 0 {
		t.Fatalf("tenantA provenance under tenantB's engagement: %d rows, err %v", len(rows), err)
	}
}
