package main

import (
	"context"
	"io"
	"log/slog"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/blob"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/notificationsender"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/persistence/postgres"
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

// TestControlComposesTheAPISingletons: under SYNAPSE_SINGLETON_OWNER=control the control worker builds
// the identity cleanup, the fleet audit reconciliation and, unless the agent block already did, the
// approval sweeper.
func TestControlComposesTheAPISingletons(t *testing.T) {
	pool := testPool(t)
	cfg := config.Load()
	cfg.SingletonOwner = config.SingletonOwnerControl
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	sender := notificationsender.New(notificationsender.SMTPConfig{}, time.Second)
	auditLog := postgres.NewAuditLog(pool)
	for _, approvalComposed := range []bool{false, true} {
		moved, err := newAPISingletons(cfg, pool, postgres.NewEngagementRepository(pool), postgres.NewJobQueue(pool, idgen.RandomID{}), sender, testEvidence(t, pool, auditLog), auditLog, idgen.SystemClock{}, idgen.RandomID{}, approvalComposed, log)
		if err != nil {
			t.Fatal(err)
		}
		if moved.identityCleanup == nil || moved.fleetAudit == nil || (moved.approvalSweep == nil) != approvalComposed {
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
			moved, err := newAPISingletons(cfg, pool, postgres.NewEngagementRepository(pool), postgres.NewJobQueue(pool, idgen.RandomID{}), sender, testEvidence(t, pool, auditLog), auditLog, idgen.SystemClock{}, idgen.RandomID{}, true, log)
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
