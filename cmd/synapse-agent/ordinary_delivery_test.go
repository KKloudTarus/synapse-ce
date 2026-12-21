package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"runtime"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/KKloudTarus/synapse-ce/internal/adapter/agentspool"
	"github.com/KKloudTarus/synapse-ce/internal/adapter/httpapi"
	"github.com/KKloudTarus/synapse-ce/internal/composition/detectioncompose"
	"github.com/KKloudTarus/synapse-ce/internal/domain/authz"
	"github.com/KKloudTarus/synapse-ce/internal/domain/detection"
	"github.com/KKloudTarus/synapse-ce/internal/domain/engagement"
	"github.com/KKloudTarus/synapse-ce/internal/domain/fleetagent"
	"github.com/KKloudTarus/synapse-ce/internal/domain/hostinventory"
	"github.com/KKloudTarus/synapse-ce/internal/domain/privacy"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/agentstate"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/fleetclient"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/persistence/postgres"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/spool"
	appconfig "github.com/KKloudTarus/synapse-ce/internal/platform/config"
	"github.com/KKloudTarus/synapse-ce/internal/testutil/pgtestdb"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/assetuc"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/aup"
	enguc "github.com/KKloudTarus/synapse-ce/internal/usecase/engagement"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/evidence"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/fleet/detect"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/fleet/detectionship"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/fleet/detectledger"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/fleet/endpointstate"
	hostinventoryuc "github.com/KKloudTarus/synapse-ce/internal/usecase/fleet/hostinventory"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/fleet/incidentuc"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/fleet/keyregistry"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/fleet/telemetryingest"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/fleetagentuc"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

type observationClock struct{}

func (observationClock) Now() time.Time { return time.Now().UTC().Truncate(time.Microsecond) }

type observationIDs struct{}

func (observationIDs) NewID() shared.ID { return shared.ID(rand.Text()) }

type sampleObservations chan detection.Event

func (sampleObservations) Start(context.Context) error         { return nil }
func (s sampleObservations) Events() <-chan detection.Event    { return s }
func (sampleObservations) Coverage() []detection.ClassCoverage { return nil }
func (sampleObservations) Close() error                        { return nil }
func (sampleObservations) Dropped() map[detection.Class]uint64 { return nil }

func observationDatabase(t *testing.T, tenant shared.ID) func() *pgxpool.Pool {
	t.Helper()
	if runtime.GOOS != "linux" {
		t.Skip("the agent spool needs a Linux boot ID")
	}
	dsn := os.Getenv("SYNAPSE_TEST_DB_DSN")
	if dsn == "" {
		t.Skip("requires a disposable PostgreSQL store")
	}
	ctx := t.Context()
	admin, err := postgres.Connect(ctx, pgtestdb.MaintenanceDSN(t, dsn))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(admin.Close)
	db := "observations_" + strings.ToLower(rand.Text())
	role := db + "_runtime"
	if _, err := admin.Exec(ctx, "CREATE DATABASE "+db); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := admin.Exec(context.Background(), "DROP DATABASE "+db); err != nil {
			t.Error(err)
		}
		if _, err := admin.Exec(context.Background(), "DROP ROLE IF EXISTS "+role); err != nil {
			t.Error(err)
		}
	})
	password := rand.Text()
	if _, err := admin.Exec(ctx, "CREATE ROLE "+role+" LOGIN NOSUPERUSER NOBYPASSRLS PASSWORD '"+password+"'"); err != nil {
		t.Fatal("create isolated runtime role")
	}
	u, err := url.Parse(dsn)
	if err != nil || u.RawQuery != "" && (u.Query().Has("dbname") || u.Query().Has("database") || u.Query().Has("user")) {
		t.Fatal("expected a PostgreSQL test URL without database or role overrides")
	}
	u.Path, u.RawPath = "/"+db, ""
	dsn = u.String()
	if err := postgres.MigrateLocked(ctx, dsn); err != nil {
		t.Fatal(err)
	}
	owner, err := postgres.Connect(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer owner.Close()
	if _, err := owner.Exec(ctx, "INSERT INTO tenants(id,name) VALUES ($1,$1)", tenant.String()); err != nil {
		t.Fatal(err)
	}
	u.User = url.UserPassword(role, password)
	if err := postgres.GrantRuntimePrivileges(ctx, dsn, u.String()); err != nil {
		t.Fatal(err)
	}
	return func() *pgxpool.Pool {
		t.Helper()
		pool, err := postgres.Connect(ctx, u.String())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(pool.Close)
		if err := postgres.CheckRLSRuntimeRole(ctx, pool); err != nil {
			t.Fatal(err)
		}
		return pool
	}
}

type observationAPI struct {
	pool       *pgxpool.Pool
	server     *httptest.Server
	client     *fleetclient.Client
	agents     *fleetagentuc.Service
	transport  *postgres.TelemetryTransportRepository
	provenance *postgres.DetectionProvenanceRepository
	records    *postgres.DetectionRecordRepository
	seals      *postgres.EvidenceStore
	chain      *evidence.Service
	ledger     *detectledger.Service
	viewer     string
	lose       atomic.Bool
	receipt    atomic.Pointer[workerReceipt]
}

func openObservationAPI(t *testing.T, pool *pgxpool.Pool, tenant, eid shared.ID, initialize bool, interrupt context.CancelFunc) *observationAPI {
	t.Helper()
	ctx := shared.WithTenant(t.Context(), tenant)
	clock, ids := observationClock{}, observationIDs{}
	engagements := postgres.NewEngagementRepository(pool)
	audit := postgres.NewAuditLog(pool)
	agents, err := fleetagentuc.NewService(postgres.NewFleetAgentRepository(pool), audit, clock, ids)
	if err != nil {
		t.Fatal(err)
	}
	keys := postgres.NewAgentSigningKeyRepository(pool)
	registration, err := keyregistry.NewService(keys, audit, clock)
	if err != nil {
		t.Fatal(err)
	}
	transport, err := postgres.NewTelemetryTransportRepository(pool)
	if err != nil {
		t.Fatal(err)
	}
	policies, err := postgres.NewPrivacyPolicyRepository(pool)
	if err != nil {
		t.Fatal(err)
	}
	consent := aup.NewService(postgres.NewAUPStore(pool), audit, clock, "observations")
	if initialize {
		eng, err := engagement.New(eid, tenant, "delivery", "", clock.Now())
		if err != nil {
			t.Fatal(err)
		}
		if err := engagements.Create(ctx, eng); err != nil {
			t.Fatal(err)
		}
		policy, err := privacy.NewAssignment(tenant, privacy.DefaultPolicy(), "operator", clock.Now())
		if err != nil {
			t.Fatal(err)
		}
		if _, err := policies.PutPrivacyPolicy(ctx, policy); err != nil {
			t.Fatal(err)
		}
		if _, err := policies.ActivatePrivacyPolicy(ctx, privacy.Activation{TenantID: tenant, OperationID: "activate", PolicyDigest: policy.Digest, PolicyVersion: policy.Policy.Version, ActivatedBy: "operator", ActivatedAt: clock.Now()}); err != nil {
			t.Fatal(err)
		}
		if err := consent.Accept(ctx, "operator", consent.CurrentVersion()); err != nil {
			t.Fatal(err)
		}
	}
	raw, err := telemetryingest.NewService(transport, keys, policies, audit, clock)
	if err != nil {
		t.Fatal(err)
	}
	seals := postgres.NewEvidenceStore(pool)
	chain, err := evidence.NewService(seals, nil, audit, clock, ids)
	if err != nil {
		t.Fatal(err)
	}
	provenance, err := postgres.NewDetectionProvenanceRepository(pool)
	if err != nil {
		t.Fatal(err)
	}
	records := postgres.NewDetectionRecordRepository(pool)
	log := slog.New(slog.DiscardHandler)
	timeline := postgres.NewEndpointTimelineRepository(pool)
	state, err := endpointstate.NewService(timeline)
	if err != nil {
		t.Fatal(err)
	}
	raw.SetEndpointTimeline(state)
	incidents, err := incidentuc.NewService(postgres.NewIncidentEventRepository(pool))
	if err != nil {
		t.Fatal(err)
	}
	corr, err := detectioncompose.NewCorrelator(appconfig.Config{
		FleetCorrelationWindow: 30 * time.Minute, FleetCorrelationAllowedLateness: 5 * time.Minute, FleetCorrelationMaxPerIncident: 100,
	}, detectioncompose.CorrelatorDeps{
		Detections: records, Provenance: provenance, Timeline: timeline, State: postgres.NewCorrelationStateRepository(pool),
		Incidents: incidents, Transactions: postgres.NewTenantTransactionRunner(pool), Audit: audit, Clock: clock,
	})
	if err != nil {
		t.Fatal(err)
	}
	ledger, err := detectioncompose.NewLedger(detectioncompose.LedgerDeps{
		Records: records, Provenance: provenance, Telemetry: transport, Evidence: chain, Keys: keys,
		LegalHolds: postgres.NewLegalHoldRepository(pool), Tenants: engagements, Engagements: engagements,
		Correlator: corr, Audit: audit, Clock: clock, IDs: ids, Log: log,
	})
	if err != nil {
		t.Fatal(err)
	}
	api := &observationAPI{
		pool: pool, agents: agents, transport: transport, provenance: provenance, records: records,
		seals: seals, chain: chain, ledger: ledger.Service, viewer: rand.Text(),
	}
	auth := httpapi.NewAuthenticator(func(_ context.Context, token string) (httpapi.Principal, error) {
		if token != api.viewer {
			return httpapi.Principal{}, authz.ErrCredentialInvalid
		}
		return httpapi.Principal{ID: "viewer", Role: "readonly", TenantID: tenant.String()}, nil
	})
	router := httpapi.NewRouter(log, auth, enguc.NewService(engagements, clock, ids, audit), nil, consent, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil)
	router.SetVulnerabilityAudit(audit)
	reader, err := detectledger.NewReader(records)
	if err != nil {
		t.Fatal(err)
	}
	router.SetDetectionReader(reader)
	router.SetEndpointTimeline(state)
	router.SetIncidents(incidents)
	router.SetFleet(agents, nil, clock.Now, "")
	assets, err := assetuc.NewService(postgres.NewAssetRepository(pool), audit, clock, ids)
	if err != nil {
		t.Fatal(err)
	}
	inventory, err := hostinventoryuc.NewService(assets, audit, clock)
	if err != nil {
		t.Fatal(err)
	}
	inventory.SetTelemetryBinder(transport)
	router.SetFleetHostInventory(inventory)
	router.SetFleetTelemetry(raw)
	router.SetFleetKeyRegistration(registration)
	router.SetFleetDetectionIngest(ledger.Service)
	handler := router.Handler()
	api.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/fleet/detections" {
			handler.ServeHTTP(w, r)
			return
		}
		output := httptest.NewRecorder()
		handler.ServeHTTP(output, r)
		if output.Code == http.StatusOK {
			var ack workerReceipt
			if err := json.Unmarshal(output.Body.Bytes(), &ack); err != nil {
				t.Error(err)
			}
			if api.receipt.Swap(&ack) == nil && interrupt != nil {
				// Stop before the committed reply can reach the first worker or trigger a retry.
				interrupt()
				panic(http.ErrAbortHandler)
			}
		}
		if !api.lose.Swap(false) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(output.Code)
			_, _ = w.Write(output.Body.Bytes())
			return
		}
		if output.Code != http.StatusOK {
			t.Errorf("lost response status=%d", output.Code)
		}
		conn, _, err := http.NewResponseController(w).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		_ = conn.Close()
	}))
	api.client = fleetclient.New(api.server.URL, 30*time.Second)
	t.Cleanup(api.close)
	return api
}

func (a *observationAPI) close() {
	a.server.Close()
	a.ledger.WaitCorrelation()
	a.pool.Close()
}

func (a *observationAPI) enroll(t *testing.T, tenant shared.ID) (*runner, fleetclient.Credential, fleetclient.TelemetrySigner) {
	t.Helper()
	ctx := shared.WithTenant(t.Context(), tenant)
	enrollment, err := a.agents.MintEnrolToken(ctx, "operator", tenant, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	r := &runner{
		api: a.client, store: fleetclient.NewCredentialStore(dir),
		cfg: config{name: "observation", enrolToken: enrollment, stateDir: dir, spoolBytes: 8 << 20},
		collect: func(context.Context, string) (hostinventory.HostInventory, error) {
			return hostinventory.HostInventory{Facts: hostinventory.HostFacts{Hostname: "observation", OS: "linux"}, Complete: true}, nil
		},
	}
	cred, err := r.ensureEnrolled(ctx)
	if err != nil {
		t.Fatal(err)
	}
	r.sweepOnce(ctx, cred)
	cred, ok := r.store.Load()
	if !ok || cred.AssetID == "" {
		t.Fatal("inventory sweep did not persist the canonical asset")
	}
	agent, asset := shared.ID(cred.AgentID), shared.ID(cred.AssetID)
	if bound, err := a.transport.ResolveTelemetryAsset(ctx, agent); err != nil || bound != asset {
		t.Fatalf("enrolled host binding: got %s, want %s, err=%v", bound, asset, err)
	}
	signer, err := r.ensureTelemetrySignerRegistered(ctx, a.client, cred, fleetclient.TelemetrySigner{})
	if err != nil {
		t.Fatal(err)
	}
	return r, cred, signer
}

func produceObservations(t *testing.T, ctx context.Context, wal *spool.Spool, identity agentspool.SensorIdentity, source sampleObservations, opts detect.Options) {
	t.Helper()
	close(source)
	sensor, err := agentspool.NewDurableSensor(source, wal, identity)
	if err != nil {
		t.Fatal(err)
	}
	sink, err := agentspool.NewDetectionSink(wal)
	if err != nil {
		t.Fatal(err)
	}
	engine, err := detect.NewEngine(sensor, sink, identity.AgentID, identity.AgentID, opts)
	if err != nil {
		t.Fatal(err)
	}
	if err := engine.Run(ctx); err != nil {
		t.Fatal(err)
	}
}

// Only the host facts and sensor events are synthetic. The producer, both WAL lanes,
// enrolled client, HTTP handlers, evidence and raw event storage are real.
func TestEnrolledOrdinaryDelivery(t *testing.T) {
	tenant := shared.ID("observations-" + rand.Text())
	ctx := shared.WithTenant(t.Context(), tenant)
	clock, ids := observationClock{}, observationIDs{}
	eid := ids.NewID()
	connect := observationDatabase(t, tenant)
	firstRun, interrupt := context.WithCancel(ctx)
	defer interrupt()
	api := openObservationAPI(t, connect(), tenant, eid, true, interrupt)
	r, cred, signer := api.enroll(t, tenant)
	dir := r.cfg.stateDir
	agent, asset := shared.ID(cred.AgentID), shared.ID(cred.AssetID)
	wal, identity, err := r.openTelemetrySpool(ctx, cred)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if wal != nil {
			_ = wal.Close()
		}
	}()
	produce := func(count int) {
		t.Helper()
		source := make(sampleObservations, count)
		at := clock.Now()
		for range count {
			source <- detection.Event{Class: detection.ClassProcess, At: at, Host: agent, Process: &detection.ProcessEvent{PID: 12, PPID: 1, Comm: "ps", Path: "/usr/bin/ps", UID: 1000}}
		}
		produceObservations(t, ctx, wal, identity, source, detect.Options{Classes: []detection.Class{detection.ClassProcess}})
	}
	produce(2)
	peek := func(priority fleetagent.DeliveryPriority) []ports.SpoolRecord {
		t.Helper()
		items, err := wal.PeekPriority(ctx, priority, ports.PeekSpoolRequest{})
		if err != nil {
			t.Fatal(err)
		}
		return items
	}
	queued := peek(fleetagent.PriorityP1)
	if len(queued) != 2 || queued[0].EventID == queued[1].EventID {
		t.Fatalf("expected two distinct ordinary records, got %d", len(queued))
	}
	priority, err := fleetagent.TelemetryPriority(detection.ClassProcess)
	if err != nil {
		t.Fatal(err)
	}
	original := peek(priority)
	if len(original) != 2 || original[0].EventID == original[1].EventID {
		t.Fatalf("expected two raw observations, got %d", len(original))
	}
	journal := newTelemetryBatchJournalStore(dir)
	open := func(target shared.ID) *detectionship.Service {
		t.Helper()
		s, err := detectionship.NewService(wal, api.client, agentstate.NewDetectionStore(dir), detectionship.Config{
			AgentID: agent, AssetID: asset, EngagementID: target, Token: cred.Token, Receipts: newTelemetryBatchJournalStore(dir), Retry: detectionRetry(spool.DefaultRetryPolicy()),
		})
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	if sent, err := open(eid).DeliverOnce(ctx); sent || !errors.Is(err, ports.ErrDetectionPending) {
		t.Fatalf("before raw ACK: sent=%v err=%v", sent, err)
	}
	if sent, _, err := r.shipTelemetryPriority(ctx, wal, api.client, cred, signer, journal, priority); err != nil || !sent {
		t.Fatalf("raw delivery: %v %v", sent, err)
	}
	if len(peek(priority)) != 0 {
		t.Fatal("raw WAL did not advance")
	}
	want := []shared.ID{queued[0].EventID, queued[1].EventID}
	runOrdinaryWorker(t, firstRun, r, wal, eid, true)
	state, ok, err := agentstate.NewDetectionStore(dir).Load()
	if err != nil || !ok || state.Pending == nil || state.Pending.Manifest == nil ||
		!slices.Equal(state.Pending.EventIDs, want) || len(peek(fleetagent.PriorityP1)) != len(want) {
		t.Fatalf("lost reply did not preserve the signed queue: %v", err)
	}
	manifest := hex.EncodeToString(fleetagent.DetectionBatchManifestDigest(*state.Pending.Manifest))
	api.receipt.Load().check(t, eid, manifest, want, false)
	verify := func() {
		t.Helper()
		found, err := api.records.ListDetections(ctx, eid)
		if err != nil || len(found) != 2 {
			t.Fatalf("records=%d err=%v", len(found), err)
		}
		links, err := api.seals.ListByEngagement(ctx, eid)
		if err != nil || len(links) != 2 {
			t.Fatalf("sealed=%d err=%v", len(links), err)
		}
		if err := api.chain.VerifyChainError(ctx, eid); err != nil {
			t.Fatal(err)
		}
		byID := make(map[shared.ID]detection.Record, len(found))
		for _, record := range found {
			byID[record.ID] = record
		}
		for i, link := range links {
			doc, err := fleetagent.DecodeDetectionEvidenceEnvelopeV2(link.Content)
			if err != nil || doc.DetectionID != queued[i].EventID || doc.AgentID != agent || doc.AssetID != asset || doc.EngagementID != eid || len(doc.TelemetryRefs) != i+1 {
				t.Fatalf("evidence identity %d: %v", i, err)
			}
			rec := byID[doc.DetectionID]
			if rec.EvidenceID != link.ID || rec.AgentID != agent || rec.AssetID != asset || rec.EngagementID != eid || rec.BatchSeq != 1 {
				t.Fatalf("wrong stored record for detection %s", doc.DetectionID)
			}
			for k, ref := range doc.TelemetryRefs {
				if ref.EventID != original[k].EventID || ref.Sequence != 1 || ref.Epoch != original[k].Position.Epoch || ref.Digest != fleetagent.TelemetryEventDigest(original[k].Payload, asset) {
					t.Fatalf("incorrect reference %d for %s", k, doc.DetectionID)
				}
			}
			if status, err := api.transport.ResolveTelemetryReferences(ctx, agent, asset, privacy.RedactionPolicyDigest(privacy.DefaultPolicy()), doc.TelemetryRefs); err != nil || status != ports.TelemetryReferencesDurable {
				t.Fatalf("stored raw reference: %v %v", status, err)
			}
			t.Logf("detection=%s event=%s batch=%d evidence=%s", doc.DetectionID, original[i].EventID, doc.TelemetryRefs[i].Sequence, link.ID)
		}
	}
	verify()
	if err := wal.Close(); err != nil {
		t.Fatal(err)
	}
	wal, _, err = r.openTelemetrySpool(ctx, cred)
	if err != nil {
		t.Fatal(err)
	}
	runOrdinaryWorker(t, ctx, r, wal, eid, false)
	api.receipt.Load().check(t, eid, manifest, want, true)
	if len(peek(fleetagent.PriorityP1)) != 0 {
		t.Fatal("confirmed replay did not drain the ordinary queue")
	}
	verify()
	t.Log("raw=2 confirmed=2 pending=0 duplicates=0 lost_reply=1")
	// The real receiver refuses an unknown engagement before admission.
	unknown := ids.NewID()
	produce(1)
	rejected := peek(fleetagent.PriorityP1)
	if len(rejected) != 1 {
		t.Fatalf("queued=%d", len(rejected))
	}
	sendRaw := func() {
		t.Helper()
		if sent, _, err := r.shipTelemetryPriority(ctx, wal, api.client, cred, signer, journal, priority); err != nil || !sent || len(peek(priority)) != 0 {
			t.Fatalf("raw delivery after restart: sent=%v err=%v", sent, err)
		}
	}
	sendRaw()
	for attempt := 0; attempt < 2; attempt++ {
		if sent, err := open(unknown).DeliverOnce(ctx); sent || !errors.Is(err, detectionship.ErrSigningKeyRejected) {
			t.Fatalf("unowned engagement: sent=%v err=%v", sent, err)
		}
		state, ok, err := agentstate.NewDetectionStore(dir).Load()
		if err != nil || !ok || state.Pending == nil || state.Pending.Manifest == nil || len(state.Pending.EventIDs) != 1 || state.Pending.EventIDs[0] != rejected[0].EventID {
			t.Fatalf("rejected identity not retained: %v", err)
		}
		if attempt == 0 {
			if err := wal.Close(); err != nil {
				t.Fatal(err)
			}
			wal, identity, err = r.openTelemetrySpool(ctx, cred)
			if err != nil {
				t.Fatal(err)
			}
			produce(1)
			sendRaw()
		}
	}
	if tail := peek(fleetagent.PriorityP1); len(tail) != 2 || tail[0].EventID != rejected[0].EventID {
		t.Fatalf("rejected queue changed: %d", len(tail))
	}
	if _, ok, err := api.provenance.Current(ctx, unknown, rejected[0].EventID); err != nil || ok {
		t.Fatalf("rejected detection was admitted: %v", err)
	}
	verify()
	t.Logf("restricted runtime rejected=%s retries=1 retained=2 independent_raw=2", rejected[0].EventID)
}
