package main

import (
	"context"
	"fmt"
	"log/slog"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/KKloudTarus/synapse-ce/internal/composition/detectioncompose"
	"github.com/KKloudTarus/synapse-ce/internal/composition/promotioncompose"
	"github.com/KKloudTarus/synapse-ce/internal/composition/responsecompose"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/persistence/postgres"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/responsekey"
	responseobserverinfra "github.com/KKloudTarus/synapse-ce/internal/infrastructure/responseobserver"
	"github.com/KKloudTarus/synapse-ce/internal/platform/config"
	"github.com/KKloudTarus/synapse-ce/internal/platform/worksign"
	attackpathuc "github.com/KKloudTarus/synapse-ce/internal/usecase/attackpath"
	evidenceuc "github.com/KKloudTarus/synapse-ce/internal/usecase/evidence"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/execution"
	findingsuc "github.com/KKloudTarus/synapse-ce/internal/usecase/findings"
	correlationuc "github.com/KKloudTarus/synapse-ce/internal/usecase/fleet/correlationuc"
	incidentuc "github.com/KKloudTarus/synapse-ce/internal/usecase/fleet/incidentuc"
	riskscoreuc "github.com/KKloudTarus/synapse-ce/internal/usecase/fleet/riskscoreuc"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/fleetwork"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
	responseuc "github.com/KKloudTarus/synapse-ce/internal/usecase/response"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/safety"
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
	graph, err := newPromotionGraph(cfg, pool, repo, evidence, auditLog, clock, ids, log)
	if err != nil {
		return nil, err
	}
	interval := cfg.PromotionReconcileInterval
	log.Info("control owns promotion reconciliation", "interval", interval)
	return leaderRepairLoop("promotion reconciliation", graph.Runner, interval, log), nil
}

// newPromotionGraph composes the judgment lifecycle and its recovery over the PostgreSQL stores.
func newPromotionGraph(cfg config.Config, pool *pgxpool.Pool, repo *postgres.EngagementRepository, evidence *evidenceuc.Service, auditLog ports.IdempotentAuditLogger, clock ports.Clock, ids ports.IDGenerator, log *slog.Logger) (promotioncompose.Graph, error) {
	promotions, err := postgres.NewPromotionStore(pool)
	if err != nil {
		return promotioncompose.Graph{}, fmt.Errorf("promotion store: %w", err)
	}
	findingRepo := postgres.NewFindingRepository(pool)
	assets := postgres.NewAssetRepository(pool)
	attackPaths := postgres.NewAttackPathStore(pool)
	findings, err := newRecorderFindings(cfg, pool, findingRepo, repo, assets, attackPaths, auditLog, clock, ids)
	if err != nil {
		return promotioncompose.Graph{}, err
	}
	proofs, err := newDASTProofReviewer(evidence)
	if err != nil {
		return promotioncompose.Graph{}, err
	}
	return promotioncompose.New(promotioncompose.Deps{
		Judgments: postgres.NewJudgmentRepository(pool), Evidence: evidence, DASTProofs: proofs, ProbeApprovals: postgres.NewApprovalStore(pool), Findings: findings, Promotions: promotions,
		FindingRepo: findingRepo, Engagements: repo, Scopes: repo, AttackPaths: attackPaths, Assets: assets,
		Detections: postgres.NewDetectionRecordRepository(pool), Audit: auditLog, Clock: clock, IDs: ids, Log: log,
	})
}

// newRecorderFindings builds the findings service the judgment service's confirmed recorders write
// through, with the producers the API attaches to it for those writes: the engagement tenant resolver,
// the notification outbox and, with fleet assets on, attack-path attribution. A DAST verification run
// records through it when it confirms a judgment, and the promotion reconciliation loop when it finds a
// confirmed judgment without its DAST finding.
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
// the tri-score reassessor the API attaches.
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
		Keys: postgres.NewAgentSigningKeyRepository(pool), LegalHolds: postgres.NewLegalHoldRepository(pool), Tenants: repo, Engagements: repo,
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
	return detectioncompose.NewCorrelator(cfg, detectioncompose.CorrelatorDeps{
		Detections: records, Provenance: provenance, Timeline: postgres.NewEndpointTimelineRepository(pool),
		State: postgres.NewCorrelationStateRepository(pool), Incidents: incidents, Reassessor: triScore,
		Transactions: postgres.NewTenantTransactionRunner(pool), Audit: auditLog, Clock: clock, Log: log,
	})
}

// responseReconcileTask returns the response reconciliation loop. The API composes its runner under every
// switch, so the control worker always composes it too. Each pass replays pending halt dispatches through
// the executor, re-dispatches issued attempts, reconciles verifications and audits, and repairs incident
// links, for every tenant.
//
// With SYNAPSE_RESPONSE_EXECUTION_ENABLED on, the executor signs fleet commands, so this worker loads the
// response command signing key and the fleet work-order signer key and fails startup without either, as
// the API does. The worker reconciles only the attempts its own executor journaled: it cannot see the
// API's executor, so a simulation worker must not redispatch, verify or terminalize a live attempt. An
// API with live execution on keeps its own periodic loop for those. The worker takes no halt-writer
// credential: only an operator halt advances the halt generation, and that runs in the API.
func responseReconcileTask(cfg config.Config, pool *pgxpool.Pool, repo *postgres.EngagementRepository, evidence *evidenceuc.Service, evidencePublicKey string, auditLog ports.IdempotentAuditLogger, clock ports.Clock, ids ports.IDGenerator, log *slog.Logger) (func(context.Context), error) {
	runner, err := newControlResponseRunner(cfg, pool, repo, evidence, evidencePublicKey, auditLog, clock, ids, log)
	if err != nil {
		return nil, err
	}
	return leaderRepairLoop("response reconciliation", runner, responseuc.DefaultReconciliationInterval, log), nil
}

// newControlResponseRunner composes the response reconciliation runner over the PostgreSQL stores.
func newControlResponseRunner(cfg config.Config, pool *pgxpool.Pool, repo *postgres.EngagementRepository, evidence *evidenceuc.Service, evidencePublicKey string, auditLog ports.IdempotentAuditLogger, clock ports.Clock, ids ports.IDGenerator, log *slog.Logger) (*responseuc.ReconciliationRunner, error) {
	return buildControlResponseRunner(cfg, pool, repo, repo, evidence, evidencePublicKey, auditLog, clock, ids, log)
}

// buildControlResponseRunner is newControlResponseRunner with the tenant enumeration passed in, so a test
// can reconcile only the tenants it owns.
func buildControlResponseRunner(cfg config.Config, pool *pgxpool.Pool, repo *postgres.EngagementRepository, tenants responseuc.TenantLister, evidence *evidenceuc.Service, evidencePublicKey string, auditLog ports.IdempotentAuditLogger, clock ports.Clock, ids ports.IDGenerator, log *slog.Logger) (*responseuc.ReconciliationRunner, error) {
	deps, err := controlResponseDeps(cfg, pool, repo, evidence, evidencePublicKey, auditLog, clock, ids, log)
	if err != nil {
		return nil, err
	}
	service, err := responsecompose.New(deps)
	if err != nil {
		return nil, err
	}
	incidents, err := incidentuc.NewService(postgres.NewIncidentEventRepository(pool))
	if err != nil {
		return nil, fmt.Errorf("incident service: %w", err)
	}
	_, runner, err := responsecompose.NewRunner(service, incidents, tenants, clock, log)
	if err != nil {
		return nil, err
	}
	return runner, nil
}

// controlResponseDeps gathers the dependencies the API passes to responsecompose, read from PostgreSQL.
// The only differences from the API are own-attempt reconciliation and the absent halt writer.
func controlResponseDeps(cfg config.Config, pool *pgxpool.Pool, repo *postgres.EngagementRepository, evidence *evidenceuc.Service, evidencePublicKey string, auditLog ports.IdempotentAuditLogger, clock ports.Clock, ids ports.IDGenerator, log *slog.Logger) (responsecompose.Deps, error) {
	// The signing keys load before this builder opens a response store. main validates the response
	// execution settings at startup, before any store.
	var commandSigner *responsekey.Signer
	var workSigner ports.WorkOrderSigner
	if cfg.ResponseExecutionEnabled {
		var err error
		if commandSigner, err = responsekey.LoadSignerFile(cfg.ResponseCommandSigningKeyFile); err != nil {
			return responsecompose.Deps{}, fmt.Errorf("response command signer (SYNAPSE_RESPONSE_COMMAND_SIGNING_KEY_FILE): %w", err)
		}
		if workSigner, err = worksign.New([]byte(cfg.FleetSignerKey)); err != nil {
			return responsecompose.Deps{}, fmt.Errorf("fleet work-order signer (SYNAPSE_FLEET_SIGNER_KEY): %w", err)
		}
	}
	guard, err := execution.NewGuard(repo, clock, auditLog)
	if err != nil {
		return responsecompose.Deps{}, fmt.Errorf("execution guard: %w", err)
	}
	approvals, err := newApprovalService(cfg, pool, auditLog, clock)
	if err != nil {
		return responsecompose.Deps{}, fmt.Errorf("approval service: %w", err)
	}
	gate, err := safety.NewGate(guard, approvals, evidence)
	if err != nil {
		return responsecompose.Deps{}, fmt.Errorf("safety gate: %w", err)
	}
	verifications, err := postgres.NewResponseVerificationRepository(pool)
	if err != nil {
		return responsecompose.Deps{}, fmt.Errorf("response verification store: %w", err)
	}
	observers, err := postgres.NewResponseObserverBindingRepository(pool)
	if err != nil {
		return responsecompose.Deps{}, fmt.Errorf("response-observer binding store: %w", err)
	}
	transport, err := postgres.NewTelemetryTransportRepository(pool)
	if err != nil {
		return responsecompose.Deps{}, fmt.Errorf("telemetry transport store: %w", err)
	}
	coverage, err := postgres.NewCoverageWindowRepository(pool)
	if err != nil {
		return responsecompose.Deps{}, fmt.Errorf("coverage window store: %w", err)
	}
	deps := responsecompose.Deps{
		Gate: gate, Store: postgres.NewResponseRepository(pool), Verifications: verifications, Timeline: postgres.NewEndpointTimelineRepository(pool),
		Coverage: coverage, Evidence: evidence, EvidencePublicKey: evidencePublicKey, SigningKeys: postgres.NewAgentSigningKeyRepository(pool),
		Approvals: approvals, Audit: auditLog, Clock: clock, VerificationTimeout: cfg.ResponseCommandTTL,
		Fleet: responsecompose.Fleet{
			Agents: postgres.NewFleetAgentRepository(pool), Bindings: transport, Observers: observers, AgentStaleAfter: cfg.FleetAgentStaleAfter,
		},
	}
	if commandSigner == nil {
		// A simulation executor cannot verify, re-apply or revert an attempt a live executor journaled, so a
		// simulation worker leaves those to the live API until their deadline and then only terminalizes them.
		// A live worker acts on every attempt, as a live API under legacy does.
		deps.OwnAttemptsLog = log
	}
	if commandSigner != nil {
		// Work orders are rows in fleet_work_orders. The API serves them to agents and reads their results
		// from the same table, so an order this worker issues reaches the agent through any API replica.
		work, err := fleetwork.NewService(postgres.NewWorkOrderRepository(pool), workSigner, auditLog, clock, ids)
		if err != nil {
			return responsecompose.Deps{}, fmt.Errorf("fleet work service: %w", err)
		}
		work.SetExecutionAuthorizer(guard)
		deps.Live = &responsecompose.Live{Work: work, Signer: commandSigner, CommandTTL: cfg.ResponseCommandTTL, PollInterval: cfg.ResponseExecutionPollInterval}
		log.Warn("control owns response reconciliation with live fleet execution", "interval", responseuc.DefaultReconciliationInterval,
			"signing_key_id", commandSigner.PublicKey().KeyID, "evidence_key_id", responsecompose.EvidenceKeyID(evidencePublicKey))
	} else {
		log.Info("control owns response reconciliation with the simulation executor", "interval", responseuc.DefaultReconciliationInterval,
			"evidence_key_id", responsecompose.EvidenceKeyID(evidencePublicKey))
	}
	if cfg.NotificationEnabled {
		deps.Notifications = &responsecompose.Notifications{
			Transactions: postgres.NewTenantTransactionRunner(pool), Outbox: postgres.NewNotificationOutbox(pool), Facts: postgres.NewNotificationLifecycleFactsReader(pool),
		}
	}
	return deps, nil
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
//
// Response reconciliation is always composed. Without live execution here it reconciles only simulated
// attempts, so a warning names the switch and the API loop that covers live attempts.
func reconcilerGaps(moved apiSingletons, responseLive bool) []string {
	var gaps []string
	if moved.promotionReconcile == nil {
		gaps = append(gaps, "control worker runs no promotion reconciliation: SYNAPSE_JUDGMENTS_ENABLED is off here; if the API has it on, no process repairs promotions periodically")
	}
	if moved.detectionReconcile == nil {
		gaps = append(gaps, "control worker runs no detection reconciliation: SYNAPSE_FLEET_ENABLED or SYNAPSE_FLEET_DETECTION_INGEST_ENABLED is off here; if the API has both on, no process repairs pending detections periodically")
	}
	if !responseLive {
		gaps = append(gaps, "control worker reconciles responses without live execution: SYNAPSE_RESPONSE_EXECUTION_ENABLED is off here, so it skips attempts a live executor journaled and replays halts without fencing agents; an API with it on keeps its own periodic response loop for those")
	}
	return gaps
}
