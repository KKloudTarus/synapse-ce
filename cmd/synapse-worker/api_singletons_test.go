package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/blob"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/notificationsender"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/persistence/postgres"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/signing"
	"github.com/KKloudTarus/synapse-ce/internal/platform/config"
	"github.com/KKloudTarus/synapse-ce/internal/platform/idgen"
	evidenceuc "github.com/KKloudTarus/synapse-ce/internal/usecase/evidence"
)

func testPool(t *testing.T) *pgxpool.Pool {
	t.Helper()
	dsn := os.Getenv("SYNAPSE_TEST_DB_DSN")
	if dsn == "" {
		t.Skip("set SYNAPSE_TEST_DB_DSN to run the postgres integration test")
	}
	ctx := context.Background()
	if err := postgres.MigrateLocked(ctx, dsn); err != nil {
		t.Fatal(err)
	}
	pool, err := postgres.Connect(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	return pool
}

func testEvidence(t *testing.T, pool *pgxpool.Pool, auditLog *postgres.AuditLog) *evidenceuc.Service {
	t.Helper()
	evidence, err := evidenceuc.NewService(postgres.NewEvidenceStore(pool), blob.NewMemory(), auditLog, idgen.SystemClock{}, idgen.RandomID{})
	if err != nil {
		t.Fatal(err)
	}
	return evidence
}

// testEvidenceKey is the public half of an evidence attestation key, as the worker derives it from
// SYNAPSE_EVIDENCE_SIGNING_SEED.
func testEvidenceKey(t *testing.T) string {
	t.Helper()
	signer, err := signing.NewEd25519Signer(nil)
	if err != nil {
		t.Fatal(err)
	}
	return signer.PublicKey()
}

// writeResponseSigningKey writes an owner-only response command signing key and returns its path.
func writeResponseSigningKey(t *testing.T) string {
	t.Helper()
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	document, err := json.Marshal(map[string]any{
		"version": 1, "private_key": base64.StdEncoding.EncodeToString(private.Seed()),
		"not_before": now.Add(-time.Hour), "not_after": now.Add(time.Hour),
	})
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "response-signing-key.json")
	if err := os.WriteFile(path, document, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// TestControlComposesResponseReconciliation: the control worker composes the response loop with the
// simulation executor, and with live execution on, with the signed fleet executor. Each loop runs its first
// pass over PostgreSQL and stops when its leader term ends.
func TestControlComposesResponseReconciliation(t *testing.T) {
	pool := testPool(t)
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	auditLog := postgres.NewAuditLog(pool)
	for _, tc := range []struct {
		name string
		live bool
	}{{name: "simulation"}, {name: "live", live: true}} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := config.Load()
			cfg.SingletonOwner = config.SingletonOwnerControl
			cfg.NotificationEnabled = true
			if tc.live {
				cfg.ResponseExecutionEnabled = true
				cfg.ResponseCommandSigningKeyFile = writeResponseSigningKey(t)
				cfg.FleetSignerKey = "0123456789abcdef0123456789abcdef"
			}
			deps, err := controlResponseDeps(cfg, pool, postgres.NewEngagementRepository(pool), testEvidence(t, pool, auditLog), testEvidenceKey(t), auditLog, idgen.SystemClock{}, idgen.RandomID{}, log)
			if err != nil {
				t.Fatal(err)
			}
			// A simulation worker reconciles only its own executor's attempts; a live worker reconciles every
			// attempt. Neither holds a halt-writer credential, and both attach the API's notification producers.
			if (deps.OwnAttemptsLog != nil) == tc.live || (deps.Live != nil) != tc.live || deps.HaltWriter != nil || deps.Notifications == nil {
				t.Fatalf("ownOnly=%v live=%v haltWriter=%v notifications=%v", deps.OwnAttemptsLog != nil, deps.Live != nil, deps.HaltWriter != nil, deps.Notifications != nil)
			}
			// The pass covers a tenant of this test only: the shared test database carries other tests'
			// tenants, whose fixtures need not be valid response or incident state.
			own := singleTenant{shared.ID("resp-" + idgen.RandomID{}.NewID().String())}
			runner, err := buildControlResponseRunner(cfg, pool, postgres.NewEngagementRepository(pool), own, testEvidence(t, pool, auditLog), testEvidenceKey(t), auditLog, idgen.SystemClock{}, idgen.RandomID{}, log)
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			if err := runner.RunOnce(ctx); err != nil {
				t.Fatalf("first pass: %v", err)
			}
			task, err := responseReconcileTask(cfg, pool, postgres.NewEngagementRepository(pool), testEvidence(t, pool, auditLog), testEvidenceKey(t), auditLog, idgen.SystemClock{}, idgen.RandomID{}, log)
			if err != nil || task == nil {
				t.Fatalf("task=%v err=%v", task != nil, err)
			}
			stopped, stop := context.WithCancel(context.Background())
			stop()
			task(stopped)
		})
	}
}

// TestControlComposesTheAPISingletons: under SYNAPSE_SINGLETON_OWNER=control the control worker builds
// the identity cleanup, the fleet audit reconciliation, the response reconciliation and, unless the agent
// block already did, the approval sweeper.
func TestControlComposesTheAPISingletons(t *testing.T) {
	pool := testPool(t)
	cfg := config.Load()
	cfg.SingletonOwner = config.SingletonOwnerControl
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	sender := notificationsender.New(notificationsender.SMTPConfig{}, time.Second)
	auditLog := postgres.NewAuditLog(pool)
	for _, approvalComposed := range []bool{false, true} {
		moved, err := newAPISingletons(cfg, pool, postgres.NewEngagementRepository(pool), postgres.NewJobQueue(pool, idgen.RandomID{}), sender, testEvidence(t, pool, auditLog), testEvidenceKey(t), auditLog, idgen.SystemClock{}, idgen.RandomID{}, approvalComposed, log)
		if err != nil {
			t.Fatal(err)
		}
		if moved.identityCleanup == nil || moved.fleetAudit == nil || moved.responseReconcile == nil || (moved.approvalSweep == nil) != approvalComposed {
			t.Fatalf("approvalComposed=%v: %+v", approvalComposed, moved)
		}
	}
}

// TestControlComposesTheReconcilersItsFeaturesEnable: the control worker composes the promotion loop when
// judgments are on, and the detection loop when fleet detection ingest is on, with every optional part
// of the correlation the API attaches. A switched-off feature composes nothing, as in the API.
func TestControlComposesTheReconcilersItsFeaturesEnable(t *testing.T) {
	pool := testPool(t)
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	sender := notificationsender.New(notificationsender.SMTPConfig{}, time.Second)
	auditLog := postgres.NewAuditLog(pool)
	cases := []struct {
		name                                               string
		judgments, fleet, detection, correlation, triScore bool
		alertURL                                           string
		wantPromotion, wantDetection                       bool
	}{
		{name: "everything off"},
		{name: "judgments only", judgments: true, wantPromotion: true},
		{name: "detection ingest without fleet", detection: true},
		{name: "fleet without detection ingest", fleet: true},
		{name: "detection without correlation", fleet: true, detection: true, wantDetection: true},
		{name: "detection with correlation", fleet: true, detection: true, correlation: true, wantDetection: true},
		{name: "detection with correlation, tri-score and alerts", judgments: true, fleet: true, detection: true, correlation: true, triScore: true, alertURL: "https://alerts.example.com/hook", wantPromotion: true, wantDetection: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := config.Load()
			cfg.SingletonOwner = config.SingletonOwnerControl
			cfg.JudgmentsEnabled = tc.judgments
			cfg.FleetEnabled = tc.fleet
			cfg.FleetDetectionIngestEnabled = tc.detection
			cfg.FleetCorrelationEnabled = tc.correlation
			cfg.TriScoreReassessEnabled = tc.triScore
			cfg.AlertWebhookURL = tc.alertURL
			cfg.AlertWebhookSecret = "0123456789abcdef0123456789abcdef"
			moved, err := newAPISingletons(cfg, pool, postgres.NewEngagementRepository(pool), postgres.NewJobQueue(pool, idgen.RandomID{}), sender, testEvidence(t, pool, auditLog), testEvidenceKey(t), auditLog, idgen.SystemClock{}, idgen.RandomID{}, true, log)
			if err != nil {
				t.Fatal(err)
			}
			if (moved.promotionReconcile != nil) != tc.wantPromotion || (moved.detectionReconcile != nil) != tc.wantDetection {
				t.Fatalf("promotion=%v detection=%v, want %v %v", moved.promotionReconcile != nil, moved.detectionReconcile != nil, tc.wantPromotion, tc.wantDetection)
			}
			// Each composed loop stops when its leader term ends.
			ctx, cancel := context.WithCancel(context.Background())
			cancel()
			for _, task := range []func(context.Context){moved.promotionReconcile, moved.detectionReconcile} {
				if task != nil {
					task(ctx)
				}
			}
		})
	}
}

// TestReconcilerTasksFollowTheFeatureSwitches: without the switches the API reads, the control worker
// composes no reconciler and touches no store.
func TestReconcilerTasksFollowTheFeatureSwitches(t *testing.T) {
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	cases := []struct {
		name string
		cfg  config.Config
	}{
		{name: "all off", cfg: config.Config{}},
		{name: "fleet only", cfg: config.Config{FleetEnabled: true}},
		{name: "detection ingest only", cfg: config.Config{FleetDetectionIngestEnabled: true}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			promotion, err := promotionReconcileTask(tc.cfg, nil, nil, nil, nil, idgen.SystemClock{}, idgen.RandomID{}, log)
			if err != nil || promotion != nil {
				t.Fatalf("promotion task = %v, %v; want none", promotion != nil, err)
			}
			detection, err := detectionReconcileTask(tc.cfg, nil, nil, nil, nil, idgen.SystemClock{}, idgen.RandomID{}, log)
			if err != nil || detection != nil {
				t.Fatalf("detection task = %v, %v; want none", detection != nil, err)
			}
		})
	}
}

// TestControlRegistersEveryMovedSingleton: main.go hands every task newAPISingletons composes to the
// control worker's supervisor, so a composed loop cannot be left unstarted.
func TestControlRegistersEveryMovedSingleton(t *testing.T) {
	source, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatal(err)
	}
	fields := reflect.TypeFor[apiSingletons]()
	for i := range fields.NumField() {
		name := fields.Field(i).Name
		if !strings.Contains(string(source), "maintenance = append(maintenance, moved."+name+")") {
			t.Fatalf("main.go never registers moved.%s with the supervisor", name)
		}
	}
}

// singleTenant lists exactly one tenant.
type singleTenant []shared.ID

func (s singleTenant) ListTenantIDs(context.Context) ([]shared.ID, error) { return s, nil }
