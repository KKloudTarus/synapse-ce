package httpapi

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/KKloudTarus/synapse-ce/internal/composition/detectioncompose"
	"github.com/KKloudTarus/synapse-ce/internal/domain/fleetagent"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/persistence/memory"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/persistence/postgres"
	"github.com/KKloudTarus/synapse-ce/internal/platform/worksign"
	evidenceuc "github.com/KKloudTarus/synapse-ce/internal/usecase/evidence"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/fleetagentuc"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/fleetwork"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

// missingDetTelemetry leaves every admitted detection pending: its causal telemetry has not arrived. A
// pending detection is the state in which the provenance rows already exist and nothing is sealed yet.
type missingDetTelemetry struct{}

func (missingDetTelemetry) ResolveTelemetryReferences(context.Context, shared.ID, shared.ID, string, []fleetagent.TelemetryReference) (ports.TelemetryReferenceStatus, error) {
	return ports.TelemetryReferencesMissing, nil
}

// signedDetectionBodyFor signs a one-detection v2 batch for an engagement and sequence the caller picks.
// The detection id is derived from the agent, so two agents' batches never collide on it.
func signedDetectionBodyFor(t *testing.T, agentID, engagementID shared.ID, keyID string, priv ed25519.PrivateKey, sequence uint64) map[string]any {
	t.Helper()
	item := fleetagent.DetectionBatchItemV2{
		ID:        shared.ID("det-" + agentID.String()),
		Detection: mkTestDetection(t, agentID),
		AssetID:   "asset-1",
		TelemetryRefs: []fleetagent.TelemetryReference{{
			StreamID: "stream-1", Epoch: 1, Sequence: sequence, EventID: shared.ID(fmt.Sprintf("event-%s-%d", agentID, sequence)), Digest: strings.Repeat("a", 64),
		}},
		Rulepack:              fleetagent.RulepackReference{ID: "builtin", Version: 1, Digest: strings.Repeat("b", 64)},
		RedactionPolicyDigest: strings.Repeat("c", 64),
	}
	ref, err := item.Reference()
	if err != nil {
		t.Fatal(err)
	}
	batch := fleetagent.AgentBatchV2{
		Context: "synapse-agent-detection-batch:v2", Version: 2,
		AgentID: agentID, EngagementID: engagementID, Sequence: sequence, KeyID: keyID,
		Detections: []fleetagent.DetectionRefV2{ref},
	}
	batch.Signature = fleetagent.SignBatchV2(priv, batch)
	return map[string]any{"batch_v2": batch, "items_v2": []fleetagent.DetectionBatchItemV2{item}}
}

// TestHostileHarnessDetectionIngestPostgres (#1825) drives an enrolled agent of tenant A through the real
// agent plane, the production ledger composition and PostgreSQL under a runtime role that cannot bypass
// RLS. The batch names an engagement of tenant B. The provenance tables reference engagements(id), and
// PostgreSQL checks that key as the table owner, so RLS on engagements never saw the write: the batch was
// admitted, tenant B could no longer delete its own engagement, and the status told the agent whether an
// engagement id existed in any tenant. The batch must now be refused with 403 before any row is written,
// with an audit entry, and the answer for a foreign engagement and for an id that exists nowhere must be
// the same.
func TestHostileHarnessDetectionIngestPostgres(t *testing.T) {
	pool := ownershipHTTPPool(t)
	ctx := context.Background()
	const tenantA, tenantB = shared.ID("det-tenant-a"), shared.ID("det-tenant-b")
	const engA, engB = shared.ID("det-eng-a"), shared.ID("det-eng-b")
	if _, err := pool.Exec(ctx, `INSERT INTO tenants(id,name) VALUES($1,'A'),($2,'B')`, tenantA.String(), tenantB.String()); err != nil {
		t.Fatal(err)
	}
	for tenant, engagementID := range map[shared.ID]shared.ID{tenantA: engA, tenantB: engB} {
		if err := postgres.WithTenant(ctx, pool, tenant.String(), func(tx pgx.Tx) error {
			_, err := tx.Exec(ctx, `INSERT INTO engagements(id,tenant_id,name) VALUES($1,$2,'detection target')`, engagementID.String(), tenant.String())
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}

	clock, ids, audit := ownershipHTTPClock{}, &ownershipHTTPIDs{}, postgres.NewAuditLog(pool)
	engagements := postgres.NewEngagementRepository(pool)
	agents, err := fleetagentuc.NewService(postgres.NewFleetAgentRepository(pool), audit, clock, ids)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := worksign.New([]byte("0123456789012345678901234567890123"))
	if err != nil {
		t.Fatal(err)
	}
	work, err := fleetwork.NewService(memory.NewWorkOrderStore(), signer, ftAudit{}, ftClock{}, &ftIDs{})
	if err != nil {
		t.Fatal(err)
	}
	evidence, err := evidenceuc.NewService(postgres.NewEvidenceStore(pool), nil, audit, clock, ids)
	if err != nil {
		t.Fatal(err)
	}
	provenance, err := postgres.NewDetectionProvenanceRepository(pool)
	if err != nil {
		t.Fatal(err)
	}
	keys := postgres.NewAgentSigningKeyRepository(pool)
	ledger, err := detectioncompose.NewLedger(detectioncompose.LedgerDeps{
		Records: postgres.NewDetectionRecordRepository(pool), Provenance: provenance, Telemetry: missingDetTelemetry{},
		Evidence: evidence, Keys: keys, LegalHolds: postgres.NewLegalHoldRepository(pool), Tenants: engagements, Engagements: engagements,
		Audit: audit, Clock: clock, IDs: ids, Log: discardLog(),
	})
	if err != nil {
		t.Fatal(err)
	}
	rt := &Router{log: discardLog()}
	rt.SetFleet(agents, work, func() time.Time { return time.Now().UTC() }, "")
	rt.SetFleetDetectionIngest(ledger.Service)
	h := rt.fleet.handler()

	enrolToken, err := agents.MintEnrolToken(shared.WithTenant(ctx, tenantA), "operator", tenantA, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	token, agentID := enrolWithToken(t, h, enrolToken)
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	key, err := fleetagent.NewSigningKey(agentID, fleetagent.PurposeDetectionBatch, pub, time.Now().Add(-time.Hour), time.Now().Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if err := keys.Register(shared.WithTenant(ctx, tenantA), key); err != nil {
		t.Fatal(err)
	}
	ingest := func(engagementID shared.ID, sequence uint64) (int, string) {
		t.Helper()
		w := fleetCall(h, http.MethodPost, "/api/v1/fleet/detections", token, signedDetectionBodyFor(t, agentID, engagementID, key.KeyID, priv, sequence), true)
		return w.Code, strings.TrimSpace(w.Body.String())
	}
	provenanceRows := func(engagementID shared.ID) int {
		t.Helper()
		var n int
		if err := postgres.WithTenant(ctx, pool, tenantA.String(), func(tx pgx.Tx) error {
			return tx.QueryRow(ctx, `SELECT (SELECT count(*) FROM detection_provenance_current WHERE engagement_id=$1)
				+ (SELECT count(*) FROM detection_provenance_transitions WHERE engagement_id=$1)`, engagementID.String()).Scan(&n)
		}); err != nil {
			t.Fatal(err)
		}
		return n
	}

	// Control: the agent's own engagement is admitted, so the refusals below are the tenant check.
	if code, body := ingest(engA, 1); code != http.StatusOK {
		t.Fatalf("own-tenant engagement: %d %s", code, body)
	}
	if provenanceRows(engA) == 0 {
		t.Fatal("own-tenant batch wrote no provenance; the control proves nothing")
	}

	foreignCode, foreignBody := ingest(engB, 2)
	if foreignCode != http.StatusForbidden {
		t.Errorf("tenant B's engagement: got %d %s, want 403", foreignCode, foreignBody)
	}
	if n := provenanceRows(engB); n != 0 {
		t.Errorf("tenant A wrote %d provenance rows that reference tenant B's engagement", n)
	}
	const nowhere = shared.ID("det-eng-nowhere")
	missingCode, missingBody := ingest(nowhere, 3)
	// The body names the engagement the caller sent; with that id swapped, both answers must be identical.
	if missingCode != foreignCode || strings.ReplaceAll(missingBody, nowhere.String(), engB.String()) != foreignBody {
		t.Errorf("existence oracle: foreign engagement answered %d %s, unknown id answered %d %s", foreignCode, foreignBody, missingCode, missingBody)
	}

	var rejected int
	if err := postgres.WithTenant(ctx, pool, tenantA.String(), func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT count(*) FROM audit_log WHERE action='detection.v2_batch_rejected'
			AND metadata->>'reason'='engagement_not_in_tenant' AND metadata->>'engagement' = ANY($1)`,
			[]string{engB.String(), nowhere.String()}).Scan(&rejected)
	}); err != nil {
		t.Fatal(err)
	}
	if rejected != 2 {
		t.Errorf("audited %d engagement rejections, want 2", rejected)
	}

	// Tenant B still owns its engagement outright: nothing of tenant A holds it.
	if err := engagements.Delete(shared.WithTenant(ctx, tenantB), engB); err != nil {
		t.Errorf("tenant B cannot delete its own engagement: %v", err)
	}
}

// enrolWithToken redeems an enrolment token over the agent plane and returns the agent credential and id.
func enrolWithToken(t *testing.T, h http.Handler, enrolToken string) (string, shared.ID) {
	t.Helper()
	w := fleetCall(h, http.MethodPost, "/api/v1/fleet/enrol", enrolToken, map[string]any{"name": "det-agent", "platform": "linux"}, true)
	if w.Code != http.StatusCreated {
		t.Fatalf("enrol: %d %s", w.Code, w.Body.String())
	}
	var resp struct {
		Token   string `json:"token"`
		AgentID string `json:"agent_id"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil || resp.Token == "" || resp.AgentID == "" {
		t.Fatalf("enrol response: %v %s", err, w.Body.String())
	}
	return resp.Token, shared.ID(resp.AgentID)
}
