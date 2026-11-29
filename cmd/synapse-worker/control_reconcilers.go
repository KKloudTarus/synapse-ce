package main

import (
	"context"
	"fmt"
	"log/slog"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/KKloudTarus/synapse-ce/internal/composition/detectioncompose"
	"github.com/KKloudTarus/synapse-ce/internal/composition/promotioncompose"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/persistence/postgres"
	responseobserverinfra "github.com/KKloudTarus/synapse-ce/internal/infrastructure/responseobserver"
	"github.com/KKloudTarus/synapse-ce/internal/platform/config"
	attackpathuc "github.com/KKloudTarus/synapse-ce/internal/usecase/attackpath"
	evidenceuc "github.com/KKloudTarus/synapse-ce/internal/usecase/evidence"
	findingsuc "github.com/KKloudTarus/synapse-ce/internal/usecase/findings"
	correlationuc "github.com/KKloudTarus/synapse-ce/internal/usecase/fleet/correlationuc"
	incidentuc "github.com/KKloudTarus/synapse-ce/internal/usecase/fleet/incidentuc"
	riskscoreuc "github.com/KKloudTarus/synapse-ce/internal/usecase/fleet/riskscoreuc"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

// The promotion and detection reconciliation loops the control worker's leader runs instead of every API
// replica under SYNAPSE_SINGLETON_OWNER=control (#1559 section 4). Each runner comes from the builder the
// API uses, over the PostgreSQL stores, and reads the same SYNAPSE_* switches the API reads, so the API
// and the control worker must carry the same values for them.

// promotionReconcileTask returns the promotion reconciliation loop, or nil when SYNAPSE_JUDGMENTS_ENABLED
// is off, as the API composes no promotion runner then.
func promotionReconcileTask(cfg config.Config, pool *pgxpool.Pool, repo *postgres.EngagementRepository, evidence *evidenceuc.Service, auditLog ports.IdempotentAuditLogger, clock ports.Clock, ids ports.IDGenerator, log *slog.Logger) (func(context.Context), error) {
	if !cfg.JudgmentsEnabled {
		return nil, nil
	}
	promotions, err := postgres.NewPromotionStore(pool)
	if err != nil {
		return nil, fmt.Errorf("promotion store: %w", err)
	}
	findingRepo := postgres.NewFindingRepository(pool)
	assets := postgres.NewAssetRepository(pool)
	attackPaths := postgres.NewAttackPathStore(pool)
	findings, err := newRecorderFindings(cfg, pool, findingRepo, repo, assets, attackPaths, auditLog, clock, ids)
	if err != nil {
		return nil, err
	}
	graph, err := promotioncompose.New(promotioncompose.Deps{
		Judgments: postgres.NewJudgmentRepository(pool), Evidence: evidence, Findings: findings, Promotions: promotions,
		FindingRepo: findingRepo, Engagements: repo, Scopes: repo, AttackPaths: attackPaths, Assets: assets,
		Detections: postgres.NewDetectionRecordRepository(pool), Audit: auditLog, Clock: clock, IDs: ids, Log: log,
	})
	if err != nil {
		return nil, err
	}
	interval := cfg.PromotionReconcileInterval
	log.Info("control owns promotion reconciliation", "interval", interval)
	return leaderRepairLoop("promotion reconciliation", graph.Runner, interval, log), nil
}

// newRecorderFindings builds the findings service the judgment service's confirmed recorders write
// through, with the producers the API attaches to it for those writes: the engagement tenant resolver,
// the notification outbox and, with fleet assets on, attack-path attribution. The reconciliation path
// only proposes judgments and never confirms one, so these recorders do not run from the loop; they are
// attached so the judgment service is the one the API builds.
func newRecorderFindings(cfg config.Config, pool *pgxpool.Pool, findingRepo *postgres.FindingRepository, repo *postgres.EngagementRepository, assets *postgres.AssetRepository, attackPaths *postgres.AttackPathStore, auditLog ports.IdempotentAuditLogger, clock ports.Clock, ids ports.IDGenerator) (*findingsuc.Service, error) {
	findings := findingsuc.NewService(findingRepo, postgres.NewCommentRepository(pool), postgres.NewRetestRepository(pool), auditLog, clock, ids)
	findings.SetEngagementTenantResolver(repo)
	if cfg.NotificationEnabled {
		if err := findings.SetNotifications(postgres.NewTenantTransactionRunner(pool), postgres.NewNotificationOutbox(pool), postgres.NewNotificationFindingFactsReader(pool)); err != nil {
			return nil, fmt.Errorf("finding notifications: %w", err)
		}
	}
	if cfg.FleetAssetsEnabled {
		attributor, err := attackpathuc.NewRecorder(assets, attackPaths, repo)
		if err != nil {
			return nil, fmt.Errorf("attack path recorder: %w", err)
		}
		findings.SetAttributor(attributor)
	}
	return findings, nil
}

// detectionReconcileTask returns the detection reconciliation loop, or nil unless SYNAPSE_FLEET_ENABLED
// and SYNAPSE_FLEET_DETECTION_INGEST_ENABLED are both on, as the API composes no detection runner then.
// A repaired detection is correlated into incidents when SYNAPSE_FLEET_CORRELATION_ENABLED is on, with
// the tri-score reassessor and the legacy alert webhook the API attaches.
func detectionReconcileTask(cfg config.Config, pool *pgxpool.Pool, repo *postgres.EngagementRepository, evidence *evidenceuc.Service, auditLog ports.IdempotentAuditLogger, clock ports.Clock, ids ports.IDGenerator, log *slog.Logger) (func(context.Context), error) {
	if !cfg.FleetEnabled || !cfg.FleetDetectionIngestEnabled {
		return nil, nil
	}
	records := postgres.NewDetectionRecordRepository(pool)
	provenance, err := postgres.NewDetectionProvenanceRepository(pool)
	if err != nil {
		return nil, fmt.Errorf("detection provenance store: %w", err)
	}
	transport, err := postgres.NewTelemetryTransportRepository(pool)
	if err != nil {
		return nil, fmt.Errorf("telemetry transport store: %w", err)
	}
	observers, err := postgres.NewResponseObserverBindingRepository(pool)
	if err != nil {
		return nil, fmt.Errorf("response-observer binding store: %w", err)
	}
	bindings, err := responseobserverinfra.NewBindingResolver(transport, observers, clock)
	if err != nil {
		return nil, fmt.Errorf("response-observer telemetry binding resolver: %w", err)
	}
	var correlator detectioncompose.Correlator
	if cfg.FleetCorrelationEnabled {
		corr, err := newControlCorrelator(cfg, pool, repo, records, provenance, auditLog, clock, ids, log)
		if err != nil {
			return nil, err
		}
		correlator = corr
	}
	ledger, err := detectioncompose.NewLedger(detectioncompose.LedgerDeps{
		Records: records, Provenance: provenance, Telemetry: bindings, Evidence: evidence,
		Keys: postgres.NewAgentSigningKeyRepository(pool), LegalHolds: postgres.NewLegalHoldRepository(pool), Tenants: repo,
		Correlator: correlator, Audit: auditLog, Clock: clock, IDs: ids, Log: log,
	})
	if err != nil {
		return nil, err
	}
	interval := cfg.FleetDetectionReconcileInterval
	log.Info("control owns detection reconciliation", "interval", interval, "correlation", correlator != nil)
	return leaderRepairLoop("detection reconciliation", ledger.Runner, interval, log), nil
}

// newControlCorrelator builds the incident correlator the API attaches to the detection ledger.
func newControlCorrelator(cfg config.Config, pool *pgxpool.Pool, repo *postgres.EngagementRepository, records *postgres.DetectionRecordRepository, provenance *postgres.DetectionProvenanceRepository, auditLog ports.IdempotentAuditLogger, clock ports.Clock, ids ports.IDGenerator, log *slog.Logger) (*correlationuc.Service, error) {
	incidents, err := incidentuc.NewService(postgres.NewIncidentEventRepository(pool))
	if err != nil {
		return nil, fmt.Errorf("incident service: %w", err)
	}
	var triScore *riskscoreuc.Service
	if cfg.TriScoreReassessEnabled {
		processes := postgres.NewEndpointProcessRepository(pool)
		behavior, err := detectioncompose.Behavior(postgres.NewBaselineRepository(pool), processes, records, auditLog, clock)
		if err != nil {
			return nil, err
		}
		coverage, err := postgres.NewCoverageWindowRepository(pool)
		if err != nil {
			return nil, fmt.Errorf("coverage window store: %w", err)
		}
		triScore, err = detectioncompose.TriScore(detectioncompose.TriScoreDeps{
			Incidents: incidents, Behavior: behavior, Coverage: coverage,
			Memberships: postgres.NewAssetRepository(pool), Contexts: repo, Occurrences: postgres.NewVulnerabilityOccurrenceStore(pool),
			Risk: postgres.NewVulnerabilityRiskAssessmentStore(pool), Processes: processes, Components: postgres.NewComponentInventoryStore(pool),
			Audit: auditLog, IDs: ids, Clock: clock, Log: log,
		})
		if err != nil {
			return nil, err
		}
	}
	alerts, err := detectioncompose.Alerts(cfg, auditLog, clock, ids, log)
	if err != nil {
		return nil, err
	}
	return detectioncompose.NewCorrelator(cfg, detectioncompose.CorrelatorDeps{
		Detections: records, Provenance: provenance, Timeline: postgres.NewEndpointTimelineRepository(pool),
		State: postgres.NewCorrelationStateRepository(pool), Incidents: incidents, Reassessor: triScore, Notifier: alerts,
		Transactions: postgres.NewTenantTransactionRunner(pool), Audit: auditLog, Clock: clock,
	})
}

// repairRunner is the shape both reconciliation runners share.
type repairRunner interface {
	RunOnce(context.Context) error
	RunPeriodic(context.Context, time.Duration)
}

// leaderRepairLoop runs one repair pass as soon as this worker becomes leader, then the periodic loop.
// The API runs its pass as a startup barrier; without this first pass a takeover would leave pending
// work untouched for a whole interval after the previous leader stopped.
func leaderRepairLoop(name string, runner repairRunner, interval time.Duration, log *slog.Logger) func(context.Context) {
	return func(ctx context.Context) {
		// topology: exempt=first pass of the leader-held loop marked where the task is built; not a barrier
		if err := runner.RunOnce(ctx); err != nil && ctx.Err() == nil {
			log.Warn(name+" first pass failed", "err", err)
		}
		runner.RunPeriodic(ctx, interval)
	}
}

// reconcilerGaps names each reconciliation loop this control worker did not compose. Under control the
// API no longer runs these loops, and it cannot see this worker's switches, so a switch the API has on
// and this worker has off leaves the loop with no owner. A warning per gap makes that visible.
func reconcilerGaps(moved apiSingletons) []string {
	var gaps []string
	if moved.promotionReconcile == nil {
		gaps = append(gaps, "control worker runs no promotion reconciliation: SYNAPSE_JUDGMENTS_ENABLED is off here; if the API has it on, no process repairs promotions periodically")
	}
	if moved.detectionReconcile == nil {
		gaps = append(gaps, "control worker runs no detection reconciliation: SYNAPSE_FLEET_ENABLED or SYNAPSE_FLEET_DETECTION_INGEST_ENABLED is off here; if the API has both on, no process repairs pending detections periodically")
	}
	return gaps
}
