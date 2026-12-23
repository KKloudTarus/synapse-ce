// Command synapse-worker is the privileged execution worker: it
// claims recon jobs the API enqueued to the durable queue and runs them under the SAME
// gate/audit/evidence invariants as the in-process path, but with the sandbox + kernel
// egress allowlist (through a narrow root-owned broker on hardened execution hosts). It is a
// composition root only – no business logic. It coexists with the API via a role-scoped
// concurrent queue claim loops, and the evidence chain is multi-writer-safe.
package main

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/usecase/sourcestore"

	// Messages and digests render in the tenant's IANA time zone (#1359, #1365). Embedding the
	// database keeps that independent of whether the runtime image ships /usr/share/zoneinfo.
	_ "time/tzdata"

	"github.com/KKloudTarus/synapse-ce/internal/composition"
	"github.com/KKloudTarus/synapse-ce/internal/composition/projectcompose"
	"github.com/KKloudTarus/synapse-ce/internal/composition/scacompose"
	"github.com/KKloudTarus/synapse-ce/internal/domain/agent"
	"github.com/KKloudTarus/synapse-ce/internal/domain/cloudposture"
	"github.com/KKloudTarus/synapse-ce/internal/domain/evidence"
	integrationdom "github.com/KKloudTarus/synapse-ce/internal/domain/integration"
	"github.com/KKloudTarus/synapse-ce/internal/domain/judgment"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/domain/vulnerabilityreconcile"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/acquire"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/blob"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/cloudsandbox"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/ebpf"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/egressbroker"
	azurepipelinesintegration "github.com/KKloudTarus/synapse-ce/internal/infrastructure/integration/azurepipelines"
	confluenceintegration "github.com/KKloudTarus/synapse-ce/internal/infrastructure/integration/confluence"
	documentproviders "github.com/KKloudTarus/synapse-ce/internal/infrastructure/integration/documentproviders"
	jenkinsintegration "github.com/KKloudTarus/synapse-ce/internal/infrastructure/integration/jenkins"
	jiraintegration "github.com/KKloudTarus/synapse-ce/internal/infrastructure/integration/jira"
	ticketproviders "github.com/KKloudTarus/synapse-ce/internal/infrastructure/integration/ticketproviders"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/llm/openai"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/logstream"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/notificationsender"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/ownershipcapture"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/persistence/postgres"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/projectarchive"
	recontools "github.com/KKloudTarus/synapse-ce/internal/infrastructure/recon"
	reportinfra "github.com/KKloudTarus/synapse-ce/internal/infrastructure/report"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/rulecatalog"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/sandbox"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/scmdecoration"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/signing"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/sourceupload"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/timestamp"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/toolrunner"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/tools/enry"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/tools/gitdiff"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/tools/gobinreach"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/tools/license"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/tools/licensemeta"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/tools/risk"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/tools/vulnerabilityprovider"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/vault"
	"github.com/KKloudTarus/synapse-ce/internal/platform/binregistry"
	"github.com/KKloudTarus/synapse-ce/internal/platform/buildinfo"
	"github.com/KKloudTarus/synapse-ce/internal/platform/config"

	"github.com/KKloudTarus/synapse-ce/internal/composition/ticketruntime"
	"github.com/KKloudTarus/synapse-ce/internal/platform/idgen"
	"github.com/KKloudTarus/synapse-ce/internal/platform/jobs"
	"github.com/KKloudTarus/synapse-ce/internal/platform/logging"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/agenttools"
	analysisuc "github.com/KKloudTarus/synapse-ce/internal/usecase/analysis"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/approval"
	comparisonuc "github.com/KKloudTarus/synapse-ce/internal/usecase/assessmentcomparison"
	cycleuc "github.com/KKloudTarus/synapse-ce/internal/usecase/assessmentcycle"
	lifecycleuc "github.com/KKloudTarus/synapse-ce/internal/usecase/assessmentlifecycle"
	snapshotuc "github.com/KKloudTarus/synapse-ce/internal/usecase/assessmentsnapshot"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/assetuc"
	attackpathuc "github.com/KKloudTarus/synapse-ce/internal/usecase/attackpath"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/cspm"
	dastrunuc "github.com/KKloudTarus/synapse-ce/internal/usecase/dastrun"
	dastrunneruc "github.com/KKloudTarus/synapse-ce/internal/usecase/dastrunner"
	dastverifieruc "github.com/KKloudTarus/synapse-ce/internal/usecase/dastverifier"
	dastworkflowuc "github.com/KKloudTarus/synapse-ce/internal/usecase/dastworkflow"
	docpublishuc "github.com/KKloudTarus/synapse-ce/internal/usecase/docpublish"
	egresspolicy "github.com/KKloudTarus/synapse-ce/internal/usecase/egress"
	evidenceuc "github.com/KKloudTarus/synapse-ce/internal/usecase/evidence"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/execution"
	exploitationuc "github.com/KKloudTarus/synapse-ce/internal/usecase/exploitation"
	lineageuc "github.com/KKloudTarus/synapse-ce/internal/usecase/findinglineage"
	incidentuc "github.com/KKloudTarus/synapse-ce/internal/usecase/fleet/incidentuc"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/inbox"
	integrationuc "github.com/KKloudTarus/synapse-ce/internal/usecase/integrations"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/leaderuc"
	notificationuc "github.com/KKloudTarus/synapse-ce/internal/usecase/notification"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/orchestrator"
	ownershipuc "github.com/KKloudTarus/synapse-ce/internal/usecase/ownership"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
	projectuc "github.com/KKloudTarus/synapse-ce/internal/usecase/projectuc"
	qualitygatesuc "github.com/KKloudTarus/synapse-ce/internal/usecase/qualitygates"
	qualityprofilesuc "github.com/KKloudTarus/synapse-ce/internal/usecase/qualityprofiles"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/reachproof"
	reconuc "github.com/KKloudTarus/synapse-ce/internal/usecase/recon"
	reportuc "github.com/KKloudTarus/synapse-ce/internal/usecase/report"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/safety"
	scauc "github.com/KKloudTarus/synapse-ce/internal/usecase/sca"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/slauc"
	ticketuc "github.com/KKloudTarus/synapse-ce/internal/usecase/ticketing"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/usercontacts"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/vulnerabilitycorrelation"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/vulnerabilityevaluation"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/vulnerabilitymaintenance"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/vulnerabilitymonitor"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/vulnerabilityprojection"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/vulnerabilityreconciliation"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/vulnerabilityrollout"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/vulnerabilityruntime"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/vulnerabilityscheduler"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/worker"
	writeupdraftuc "github.com/KKloudTarus/synapse-ce/internal/usecase/writeupdraftuc"
	"github.com/jackc/pgx/v5/pgxpool"
)

// workerCapabilityRemediation ends a capability refusal of any recon service in this process.
const workerCapabilityRemediation = "give synapse-worker scoped egress: set SYNAPSE_EGRESS_BROKER_SOCKET to the root-owned egress broker and SYNAPSE_EGRESS_GRANT_AUTHORITY_URL with SYNAPSE_EGRESS_GRANT_AUTHORITY_TOKEN"

func main() {
	cfg := config.Load()
	log := logging.New(cfg.LogLevel)
	if err := cfg.ValidateSettingSyntax(); err != nil {
		log.Error("invalid setting", "err", err)
		os.Exit(1)
	}
	if err := cfg.ValidateRemovedSettings(); err != nil {
		log.Error("removed setting is still configured", "err", err)
		os.Exit(1)
	}
	if err := cfg.ValidatePublicBaseURL(); err != nil {
		log.Error("console link configuration invalid", "err", err)
		os.Exit(1)
	}
	if cfg.OwnershipMode != "off" && cfg.OwnershipMode != "observe" && cfg.OwnershipMode != "enforce" {
		log.Error("SYNAPSE_OWNERSHIP_MODE must be off, observe or enforce")
		os.Exit(1)
	}
	if err := cfg.ValidateSingletonOwner(config.ProcessRoleWorker); err != nil {
		log.Error("singleton owner invalid", "err", err)
		os.Exit(1)
	}
	if err := cfg.ValidateWorkerProfile(); err != nil {
		log.Error("worker profile invalid", "err", err)
		os.Exit(1)
	}
	toolExecution, err := cfg.ResolveToolExecution(config.ProcessRoleWorker)
	if err != nil {
		log.Error("tool execution posture invalid", "err", err)
		os.Exit(1)
	}
	log.Info("starting synapse-worker", "env", cfg.Environment, "tool_execution", toolExecution, "profile", cfg.WorkerProfile)
	if err := cfg.ValidateWorkerSandboxPosture(); err != nil {
		log.Error("sandbox posture invalid", "err", err)
		os.Exit(1)
	}
	if err := cfg.ValidateMigrationPosture(); err != nil {
		log.Error("database migration posture invalid", "err", err)
		os.Exit(1)
	}
	if err := cfg.ValidateVulnerabilitySchedulerOwnership(); err != nil {
		log.Error("vulnerability scheduler ownership invalid", "err", err)
		os.Exit(1)
	}
	if err := cfg.ValidateVulnerabilityMaintenance(); err != nil {
		log.Error("vulnerability maintenance configuration invalid", "err", err)
		os.Exit(1)
	}
	if err := cfg.ValidateTelemetryBatchRetention(); err != nil {
		log.Error("telemetry batch retention configuration invalid", "err", err)
		os.Exit(1)
	}
	if err := cfg.ValidateNotificationProvidersDisabled(); err != nil {
		log.Error("notification kill switch invalid", "err", err)
		os.Exit(1)
	}
	if err := cfg.ValidateNotificationUnsubscribeURL(); err != nil {
		log.Error("notification unsubscribe URL invalid", "err", err)
		os.Exit(1)
	}
	// The worker reads the same kill switch as the API and checks it against the same driver
	// registry, so both refuse a typo and agree on which channel types are off.
	if err := cfg.ValidateNotificationHosts(); err != nil {
		log.Error("notification host policy invalid", "err", err)
		os.Exit(1)
	}
	notificationSender := notificationsender.New(notificationsender.SMTPConfig{
		Host: cfg.NotificationSMTPHost, Port: cfg.NotificationSMTPPort, From: cfg.NotificationSMTPFrom,
		Username: cfg.NotificationSMTPUsername, Password: cfg.NotificationSMTPPassword, RequireTLS: cfg.NotificationSMTPRequireTLS, UnsubscribeURL: cfg.NotificationUnsubscribeURL, AllowedHosts: cfg.NotificationSMTPAllowedHosts,
	}, 10*time.Second)
	notificationSender.SetSelfHostedChannelHosts(cfg.NotificationChatAllowedHosts)
	notificationSender.SetPagerKey(cfg.VaultMasterKey)
	disabledNotificationTypes, err := notificationSender.ResolveDisabled(cfg.NotificationProvidersDisabled)
	if err != nil {
		log.Error("notification kill switch invalid", "err", err)
		os.Exit(1)
	}
	if err := cfg.ValidateWorkerConcurrency(); err != nil {
		log.Error("worker concurrency invalid", "err", err)
		os.Exit(1)
	}
	if err := cfg.ValidateWorkerDrain(); err != nil {
		log.Error("worker drain bounds invalid", "err", err)
		os.Exit(1)
	}
	if err := cfg.ValidateWorkerLaunchGate(); err != nil {
		log.Error("worker launch gate configuration invalid", "err", err)
		os.Exit(1)
	}
	if err := cfg.ValidateWorkerDBWait(); err != nil {
		log.Error("worker database wait invalid", "err", err)
		os.Exit(1)
	}
	if err := cfg.ValidateNotificationChannelHealth(); err != nil {
		log.Error("notification channel health configuration invalid", "err", err)
		os.Exit(1)
	}
	if err := cfg.ValidateNotificationEvents(); err != nil {
		log.Error("notification event configuration invalid", "err", err)
		os.Exit(1)
	}
	if err := cfg.ValidateSecretVerification(); err != nil {
		log.Error("active secret verification configuration invalid", "err", err)
		os.Exit(1)
	}
	if err := cfg.ValidateEgressGrantPosture(config.ProcessRoleWorker); err != nil {
		log.Error("egress grant posture invalid", "err", err)
		os.Exit(1)
	}
	if err := cfg.ValidateNetworkExecutionPosture(config.ProcessRoleWorker); err != nil {
		log.Error("network execution posture invalid", "err", err)
		os.Exit(1)
	}
	if err := cfg.ValidateAssessmentLifecycleRollout(); err != nil {
		log.Error("assessment lifecycle rollout invalid", "err", err)
		os.Exit(1)
	}

	// The worker shares the API's Postgres (the queue + the recon/evidence repos), so a DSN
	// is required – an in-memory queue is not shared across processes.
	if cfg.DBDSN == "" {
		log.Error("synapse-worker requires SYNAPSE_DB_DSN (the durable queue + repos shared with the API)")
		os.Exit(1)
	}
	if cfg.IntegrationSchedulerEnabled && !cfg.LeaderElectionEnabled {
		log.Error("integration scheduler requires SYNAPSE_LEADER_ENABLED=true")
		os.Exit(1)
	}
	// A ready marker from an earlier start in the same pod must not pass the startupProbe before this
	// worker's own launch gate ran.
	launchReady := launchReadyMarker{path: cfg.WorkerLaunchReadyFile}
	if err := launchReady.clear(); err != nil {
		log.Error("launch ready marker could not be reset", "err", err)
		os.Exit(exitLocalFailure)
	}
	// A data-only role runs no launch gate. It writes the marker once composed, right before its claim
	// loops start, so the control worker's startupProbe has a readiness signal of its own.
	markDataOnlyRoleReady := func() {
		if err := markDataOnlyReady(cfg.WorkerProfile, launchReady); err != nil {
			log.Error("launch ready marker could not be written", "err", err)
			os.Exit(exitLocalFailure)
		}
	}
	signalCtx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	// shutdown is the process-wide stop: SIGTERM, or a claim loop whose cancelled run outlived the
	// cleanup timeout. Its absolute deadline bounds every shutdown step (#1559 section 5).
	shutdown := newProcessStop(signalCtx, config.WorkerStopTimeout-config.WorkerStopMargin, log, os.Exit)
	ctx := shutdown.Context()
	// Registered first, so it runs after every other deferred shutdown step: a stop caused by a stuck
	// run still exits non-zero, after the egress and pool teardown ran.
	defer func() {
		if shutdown.Failed() {
			os.Exit(1)
		}
	}()

	clock := idgen.SystemClock{}
	ids := idgen.RandomID{}

	// One /metrics listener per process, for every role, opened before the database wait.
	telemetry, err := startWorkerTelemetry(ctx, stop, cfg, log)
	if err != nil {
		log.Error("worker metrics listener failed", "err", err)
		os.Exit(1)
	}
	defer telemetry.close()

	if !cfg.DBAutoMigrate {
		log.Info("db auto-migration disabled; readiness requires current migrations")
	}
	// Every worker shares the database, so an outage retries here instead of exiting: a fast exit loop
	// on every host at once would exhaust each unit's start limit and replace the fleet (#1559 section 5,
	// AC14). Only a wait that outlasts SYNAPSE_WORKER_DB_WAIT_TIMEOUT exits, with its own status.
	pool, err := waitForShared(ctx, newDBWait(cfg.WorkerDBWaitTimeout), "database", func(attempt context.Context) (*pgxpool.Pool, error) {
		return setupDatabase(attempt, cfg, log)
	}, log)
	if err != nil {
		if ctx.Err() != nil {
			log.Info("worker stopped while waiting for its database; claimed nothing")
			return
		}
		log.Error("database unreachable for the whole startup wait; exiting with the shared-dependency status", "err", err, "status", exitSharedDependency)
		os.Exit(exitSharedDependency)
	}
	defer pool.Close()
	// Concurrent workers are safe: queue claim fences reject stale deliveries, each run has a
	// per-run execution lease, and only deployment-global sweepers run under a leader lease.

	// Repos shared with the API.
	repo := postgres.NewEngagementRepository(pool)
	reconRunStore := postgres.NewReconRunStore(pool)
	evidenceStore := postgres.NewEvidenceStore(pool)
	auditLog := postgres.NewAuditLog(pool)
	queue := postgres.NewJobQueue(pool, ids)
	dastFindings, err := newDASTFindingPresenter(postgres.NewJudgmentRepository(pool), evidenceStore, auditLog, clock, ids)
	if err != nil {
		log.Error("DAST finding presenter init failed", "err", err)
		os.Exit(1)
	}
	shownFindings := dastFindings.Reviewed(postgres.NewFindingRepository(pool))
	if cfg.WorkerProfile == config.WorkerProfileNotifications {
		// ValidateWorkerProfile already requires an enabled notification plane and a
		// configured shared vault key. Decode it before starting any claim loop so a
		// malformed key cannot leave a data-only worker consuming durable jobs.
		vaultCipher, vaultErr := notificationWorkerVaultCipher(cfg)
		if vaultErr != nil {
			log.Error("notification worker vault configuration invalid", "err", vaultErr)
			os.Exit(1)
		}
		notificationRuntime, notificationErr := configureNotificationWorkerRuntime(
			telemetry.registry, cfg, pool, vaultCipher, notificationSender, disabledNotificationTypes, auditLog, clock, ids, log,
		)
		if notificationErr != nil {
			log.Error("notification worker init failed", "err", notificationErr)
			os.Exit(1)
		}
		defer notificationRuntime.close()
		log.Info("durable notification delivery ENABLED", "profile", cfg.WorkerProfile)
		markDataOnlyRoleReady()
		runWorkerRuntime(shutdown, cfg, queue, notificationRuntime.handlers, notificationRuntime.maintenance, ownsSingletons(cfg), postgres.NewLeaderStore(pool), auditLog, clock, ids, 6*time.Minute, telemetry, log)
		return
	}
	var ownershipRepo *postgres.OwnershipRepository
	var ownershipWorker *ownershipuc.Worker
	if cfg.OwnershipMode != "off" {
		ownershipRepo, err = postgres.NewOwnershipRepository(pool)
		if err != nil {
			log.Error("ownership repository init failed", "err", err)
			os.Exit(1)
		}
		ownershipExecution, ownershipErr := postgres.NewOwnershipExecution(ownershipRepo, ids, clock)
		if ownershipErr != nil {
			log.Error("ownership execution init failed", "err", ownershipErr)
			os.Exit(1)
		}
		ownershipWorker, ownershipErr = ownershipuc.NewWorker(ownershipExecution, ownershipRepo, cfg.OwnershipMode, cfg.NotificationEnabled, log)
		if ownershipErr != nil {
			log.Error("ownership worker init failed", "err", ownershipErr)
			os.Exit(1)
		}
	}
	assessmentCycleStore := postgres.NewAssessmentCycleRepository(pool)
	assessmentSnapshotStore := postgres.NewAssessmentSnapshotRepository(pool)
	assessmentComparisonStore := postgres.NewAssessmentComparisonRepository(pool)
	assessmentLineageStore := postgres.NewFindingLineageRepository(pool)
	assessmentTransactions := postgres.NewTenantTransactionRunner(pool)
	comparisonVerification, err := comparisonuc.NewRetestVerificationReader(assessmentLineageStore, assessmentSnapshotStore, postgres.NewRetestRepository(pool))
	if err != nil {
		log.Error("assessment comparison verification reader init failed", "err", err)
		os.Exit(1)
	}
	assessmentComparisonService, err := comparisonuc.NewService(
		assessmentComparisonStore, assessmentSnapshotStore, assessmentCycleStore, assessmentLineageStore,
		assessmentTransactions, auditLog, clock, ids, comparisonVerification, nil,
	)
	if err != nil {
		log.Error("assessment comparison service init failed", "err", err)
		os.Exit(1)
	}
	var lineageObserver ports.FindingLineageObserver
	assessmentLineageService, err := lineageuc.NewService(assessmentLineageStore, assessmentTransactions, auditLog, clock, ids, lineageObserver)
	if err != nil {
		log.Error("assessment lineage service init failed", "err", err)
		os.Exit(1)
	}
	assessmentComparisonService.SetAPIStores(nil, queue, assessmentLineageService)
	closureDecisionReader, err := cycleuc.NewClosureDecisionReader(assessmentLineageStore, assessmentSnapshotStore, postgres.NewRetestRepository(pool), postgres.NewSLAStore(pool))
	if err != nil {
		log.Error("assessment closure decision reader init failed", "err", err)
		os.Exit(1)
	}
	assessmentClosureReportService, err := cycleuc.NewClosureReportService(assessmentCycleStore, assessmentCycleStore, assessmentSnapshotStore, assessmentComparisonStore, closureDecisionReader, auditLog)
	if err != nil {
		log.Error("assessment closure report service init failed", "err", err)
		os.Exit(1)
	}
	// A lifecycle worker can seal a report before the all/integrations composition
	// reaches its notification setup. Wire source capture before selecting a profile
	// so every profile that can render the report records report.generated exactly
	// when a new artifact is stored.
	if cfg.NotificationEnabled {
		if err := assessmentClosureReportService.SetNotifications(postgres.NewTenantTransactionRunner(pool), postgres.NewNotificationOutbox(pool)); err != nil {
			log.Error("assessment closure report notification producers init failed", "err", err)
			os.Exit(1)
		}
	}
	if cfg.WorkerProfile == config.WorkerProfileLifecycle {
		handlers := map[string]worker.Handler{
			comparisonuc.JobKind:                   assessmentComparisonJobHandler{svc: assessmentComparisonService},
			cycleuc.AssessmentClosureReportJobKind: assessmentClosureReportJobHandler{svc: assessmentClosureReportService},
		}
		var maintenance []func(context.Context)
		if ownershipWorker != nil {
			handlers[ownershipuc.RouteJobKind] = ownershipWorker
			// topology: id=loop:ownership-dispatcher
			maintenance = append(maintenance, ownershipWorker.Run)
			log.Info("durable finding ownership routing enabled", "mode", cfg.OwnershipMode, "profile", cfg.WorkerProfile)
		}
		markDataOnlyRoleReady()
		runWorkerRuntime(shutdown, cfg, queue, handlers, maintenance, ownsSingletons(cfg), postgres.NewLeaderStore(pool), auditLog, clock, ids, 6*time.Minute, telemetry, log)
		return
	}
	vulnerabilitySources := postgres.NewVulnerabilitySourceStore(pool)
	vulnerabilityRuns := postgres.NewSyncRunStore(pool, ids)
	vulnerabilityMaterializer := postgres.NewAdvisoryMaterializer(pool)
	vulnerabilityInventory := postgres.NewComponentInventoryStore(pool)
	vulnerabilityOccurrences := postgres.NewVulnerabilityOccurrenceStore(pool)
	vulnerabilityAssessments := postgres.NewVulnerabilityRiskAssessmentStore(pool)
	vulnerabilityActions := postgres.NewVulnerabilityActionStore(pool)
	vulnerabilityReconcileRuns := postgres.NewVulnerabilityReconcileRunStore(pool, ids)
	vulnerabilityTransactions := postgres.NewTenantTransactionRunner(pool)
	leaderStore := postgres.NewLeaderStore(pool)
	cloudRunStore := postgres.NewCloudRunStore(pool)
	scanRepo := postgres.NewScanRepository(pool)
	scanResultStore := postgres.NewScanResultStore(pool)
	scanJobStore := postgres.NewScanJobStore(pool)
	scanRunStore := postgres.NewScanRunStore(pool)
	findingRepo := postgres.NewFindingRepository(pool)
	importedSBOMStore := postgres.NewImportedSBOMStore(pool)

	// Credential vault – same master key as the API so secrets resolve.
	vaultCipher := mustVaultCipher(cfg, log)
	credVault := vault.NewPostgresVault(pool, vaultCipher)
	integrationStore := postgres.NewIntegrationStore(pool, vaultCipher)
	scmConnectorStore, scmErr := postgres.NewSCMConnectorRepository(pool, vaultCipher)
	if scmErr != nil {
		log.Error("source-control connector store init failed", "err", scmErr)
		os.Exit(1)
	}

	integrationRegistry := integrationdom.NewRegistry()
	if err := ticketproviders.Register(integrationRegistry, scmConnectorStore); err != nil {
		log.Error("ticket provider registry init failed", "err", err)
		os.Exit(1)
	}
	if err := documentproviders.Register(integrationRegistry); err != nil {
		log.Error("document provider registry init failed", "err", err)
		os.Exit(1)
	}

	if err := jenkinsintegration.Register(integrationRegistry); err != nil {
		log.Error("integration provider registry init failed", "err", err)
		os.Exit(1)
	}
	if err := jiraintegration.Register(integrationRegistry); err != nil {
		log.Error("Jira provider registry init failed", "err", err)
		os.Exit(1)
	}
	if err := confluenceintegration.Register(integrationRegistry); err != nil {
		log.Error("Confluence provider registry init failed", "err", err)
		os.Exit(1)
	}
	if err := azurepipelinesintegration.Register(integrationRegistry); err != nil {
		log.Error("integration provider registry init failed", "err", err)
		os.Exit(1)
	}
	integrationRules, err := cfg.IntegrationSelfHostedRules()
	if err != nil {
		log.Error("integration endpoint configuration invalid", "err", err)
		os.Exit(1)
	}
	integrationRegistry.SetSelfHostedRules(integrationRules)
	integrationService, err := integrationuc.NewService(integrationStore, integrationRegistry, postgres.NewProjectRepository(pool), postgres.NewProjectAnalysisStore(pool), ids, clock)
	if err != nil {
		log.Error("integration service init failed", "err", err)
		os.Exit(1)
	}
	integrationService.SetRunLock(postgres.NewLeaseRunLock(pool, ids.NewID().String(), time.Minute))
	var integrationMaintenanceTasks []func(context.Context)
	documentStore, err := postgres.NewDocumentStore(pool)
	if err != nil {
		log.Error("document store init failed", "err", err)
		os.Exit(1)
	}
	documentAuthority, err := postgres.NewDocumentAuthorityReader(pool)
	if err != nil {
		log.Error("document authority init failed", "err", err)
		os.Exit(1)
	}
	documentSourcePolicy, err := postgres.NewDocumentSourceReleaseReader(pool)
	if err != nil {
		log.Error("document source policy init failed", "err", err)
		os.Exit(1)
	}
	documentExecutor, err := docpublishuc.NewExecutor(documentStore, integrationStore, integrationService, documentAuthority, documentSourcePolicy, auditLog, clock)
	if err != nil {
		log.Error("document publication executor init failed", "err", err)
		os.Exit(1)
	}
	documentRunner, err := composition.NewDocumentPublicationRunner(documentExecutor, repo, log)
	if err != nil {
		log.Error("document publication runner init failed", "err", err)
		os.Exit(1)
	}
	// topology: id=loop:document-publication-runner
	integrationMaintenanceTasks = append(integrationMaintenanceTasks, documentRunner.Run)
	if cfg.TicketingEnabled {
		store, ticketErr := postgres.NewTicketStore(pool)
		if ticketErr != nil {
			log.Error("ticket store init failed", "err", ticketErr)
			os.Exit(1)
		}
		workflow, ticketErr := ticketuc.NewWorkflow(store, integrationStore, integrationService, postgres.NewFindingRepository(pool), repo, postgres.NewNotificationRepository(pool), auditLog, ids, clock)
		if ticketErr != nil {
			log.Error("ticket workflow init failed", "err", ticketErr)
			os.Exit(1)
		}
		workflow.SetPublicBaseURL(cfg.EffectivePublicBaseURL())
		workflow.SetProjects(postgres.NewProjectRepository(pool))
		workflow.SetDASTProofs(dastFindings)
		workflow.SetAutoPushSourceAvailable(cfg.NotificationEnabled)
		workflow.SetSLAStore(postgres.NewSLAStore(pool))
		runner, ticketErr := ticketruntime.New(workflow, repo, log)
		if ticketErr != nil {
			log.Error("ticket polling init failed", "err", ticketErr)
			os.Exit(1)
		}
		// topology: id=loop:ticket-runner
		integrationMaintenanceTasks = append(integrationMaintenanceTasks, runner.Run)
	}
	if cfg.IntegrationSchedulerEnabled {
		integrationScheduler, schedulerErr := integrationuc.NewScheduler(
			integrationStore,
			repo,
			queue,
			integrationService,
			clock,
			integrationuc.AlwaysLeader{},
			integrationuc.SchedulerConfig{
				Interval:      cfg.IntegrationSchedulerInterval,
				DispatchLimit: cfg.IntegrationSchedulerDispatch,
				MaxQueueDepth: cfg.IntegrationSchedulerQueueDepth,
			},
			log,
		)
		if schedulerErr != nil {
			log.Error("integration scheduler init failed", "err", schedulerErr)
			os.Exit(1)
		}
		// topology: id=loop:integration-scheduler
		integrationMaintenanceTasks = append(integrationMaintenanceTasks, integrationScheduler.Run)
		log.Info("integration scheduler ENABLED", "poll", cfg.IntegrationSchedulerInterval, "dispatch_limit", cfg.IntegrationSchedulerDispatch, "max_queue_depth", cfg.IntegrationSchedulerQueueDepth)
	}
	// Evidence blob store (shared with the API when MinIO is configured).
	var blobStore ports.BlobStore
	var objectStore ports.ObjectStore
	if cfg.BlobEndpoint != "" {
		// The object store is shared by the fleet like the database: an outage waits, then exits with
		// the shared-dependency status, so it cannot spend every host's start limit at once.
		bs, berr := waitForShared(ctx, newDBWait(cfg.WorkerDBWaitTimeout), "object store", func(attempt context.Context) (*blob.MinIO, error) {
			return blob.NewMinIO(attempt, blob.Config{Endpoint: cfg.BlobEndpoint, AccessKey: cfg.BlobAccessKey, SecretKey: cfg.BlobSecretKey, Bucket: cfg.BlobBucket, UseSSL: cfg.BlobUseSSL})
		}, log)
		if berr != nil {
			if ctx.Err() != nil {
				log.Info("worker stopped while waiting for its object store; claimed nothing")
				return
			}
			log.Error("object store unreachable for the whole startup wait; exiting with the shared-dependency status", "err", berr, "status", exitSharedDependency)
			os.Exit(exitSharedDependency)
		}
		blobStore = bs
		objectStore = bs
	} else {
		memoryStore := blob.NewMemory()
		blobStore = memoryStore
		objectStore = memoryStore
	}
	sourceObjects := objectStore
	if cfg.BlobEndpoint == "" {
		localSources, err := blob.NewFilesystem(cfg.EngagementSourceDir)
		if err != nil {
			log.Error("durable engagement source store init failed", "err", err)
			os.Exit(1)
		}
		defer func() { _ = localSources.Close() }()
		sourceObjects = localSources
	}
	uploadedSources := sourceupload.NewStoreWithRepository(sourceObjects, postgres.NewEngagementSourceRepository(pool), 0)

	evidenceService, err := evidenceuc.NewService(evidenceStore, blobStore, auditLog, clock, ids)
	if err != nil {
		log.Error("evidence service init failed", "err", err)
		os.Exit(1)
	}
	evidenceService.SetLogger(log)
	if cfg.NotificationEnabled {
		if err := evidenceService.SetNotifications(postgres.NewTenantTransactionRunner(pool), postgres.NewNotificationOutbox(pool), postgres.NewNotificationLifecycleFactsReader(pool)); err != nil {
			log.Error("evidence notification producers init failed", "err", err)
			os.Exit(1)
		}
	}

	// Tamper-resistant custody: the worker SEALS evidence (recon + agent), so it must
	// also attest + anchor the heads it advances – not leave them un-anchored until a later API
	// read. Wire the SAME ed25519 signer (shared seed ⇒ consistent attestation with the API) +
	// RFC-3161 TSA, fail-CLOSED in production (an ephemeral attestation key cannot back an
	// "origin" claim across restarts). recon.execute calls Verify after a seal to anchor here.
	// The response verifier trusts only evidence attested by this key, so the control worker reconciles
	// responses the API verified only when both carry the same seed.
	var evidencePublicKey string
	if seed, serr := signing.DecodeSeed(cfg.EvidenceSigningSeed); serr != nil {
		log.Error("evidence signing seed invalid", "err", serr) // never log the seed itself
		os.Exit(1)
	} else if signer, serr := signing.NewEd25519Signer(seed); serr != nil {
		log.Error("evidence signer init failed", "err", serr)
		os.Exit(1)
	} else {
		if signer.Ephemeral() && cfg.IsProduction() {
			log.Error("SYNAPSE_EVIDENCE_SIGNING_SEED is required in production for a stable attestation key")
			os.Exit(1)
		}
		evidenceService.SetSigner(signer.WithContext(evidence.AttestationContextEvidence))
		evidencePublicKey = signer.PublicKey()
		if signer.Ephemeral() {
			log.Warn("worker chain-head signing key is ephemeral – set SYNAPSE_EVIDENCE_SIGNING_SEED", "key_id", signer.KeyID())
		} else {
			log.Info("worker chain-head attestation enabled", "key_id", signer.KeyID())
		}
	}
	var tsaClient ports.TimestampAuthority
	if cfg.TSAURL != "" {
		tc, terr := timestamp.NewClient(cfg.TSAURL, 0)
		if terr != nil {
			log.Error("timestamp authority init failed", "err", terr)
			os.Exit(1)
		}
		tsaClient = tc
		log.Info("worker external RFC-3161 anchoring enabled", "tsa", cfg.TSAURL)
	}
	evidenceService.SetTimestamper(tsaClient, postgres.NewTimestampStore(pool))

	prov := ports.Provenance{
		ToolVersions: map[string]string{
			"go-enry": buildinfo.Module("github.com/go-enry/go-enry/v2"),
			"synapse": buildinfo.App(),
		},
		VulnDBSource: "osv.dev",
	}
	if cfg.Offline {
		prov.VulnDBSource = "" // Match API provenance when live OSV is disabled.
	}
	var (
		scaAcquirer  ports.Acquirer
		scaSBOMGen   ports.SBOMGenerator
		scaSources   []ports.DetectionSource
		scaSandbox   *sandbox.Runner
		scaExecution scacompose.Execution
	)
	if usesDispatchOnlySCA(cfg) {
		scaAcquirer, scaSBOMGen, scaSources = integrationsSCAAdapters()
		log.Info("SCA execution adapters omitted from integrations worker; stored report reads use fail-closed dispatch-only ports")
	} else {
		var eerr error
		scaExecution, eerr = scacompose.BuildExecution(cfg, log, postgres.NewAdvisoryRepository(pool), scmConnectorStore)
		if eerr != nil {
			log.Error(eerr.Error())
			os.Exit(1)
		}
		scaAcquirer, scaSBOMGen, scaSources, scaSandbox = scaExecution.Acquirer, scaExecution.SBOMGen, scaExecution.Sources, scaExecution.Sandbox
	}
	// The operator's floor on local paths and archives sits in front of the whole chain (#1701).
	targetFloor, ferr := scacompose.TargetFloor(cfg)
	if ferr != nil {
		log.Error(ferr.Error())
		os.Exit(1)
	}
	// A worker that does not mount the API's SYNAPSE_PROJECT_UPLOAD_DIR reads an uploaded Project
	// archive from object storage instead. The fetched file lands in this host's upload directory,
	// so the floor below still judges it.
	projectArchiveAcquirer, aerr := projectarchive.NewAcquirer(acquire.GuardPaths(sourceupload.NewAcquirer(scaAcquirer, uploadedSources), targetFloor), scacompose.ProjectArchiveObjects(cfg, objectStore), cfg.ProjectUploadDir, cfg.MaxWorkspaceBytes)
	if aerr != nil {
		log.Error("project archive acquirer init failed", "err", aerr)
		os.Exit(1)
	}
	scaService := scauc.NewService(repo, findingRepo, scanRepo, scanResultStore, scanJobStore, scanRunStore, evidenceService, ids, prov, clock, auditLog, shared.Severity(cfg.FindingMinSeverity), cfg.ScanTimeout, projectArchiveAcquirer,
		enry.New(), scaSBOMGen, scaSources,
		risk.New(cfg.KEVURL, cfg.EPSSURL, nil), license.New(), licensemeta.NewChain(licensemeta.NewOSMetadata(), licensemeta.New(cfg.DepsDevURL, nil), licensemeta.NewPyPI("", nil)))
	if cfg.AssessmentSnapshotEnabled {
		scaService.SetScanRunProvenance(scanRunStore, assessmentTransactions)
		scaService.SetAssessmentCycleMembership(assessmentCycleStore, assessmentSnapshotStore)
	}
	scaService.SetProjectSourceProjects(postgres.NewProjectRepository(pool))
	if cfg.FleetAssetsEnabled {
		assets := postgres.NewAssetRepository(pool)
		attributor, err := attackpathuc.NewRecorder(assets, postgres.NewAttackPathStore(pool), repo)
		if err != nil {
			log.Error("SCA attribution init failed", "err", err)
			os.Exit(1)
		}
		if err := scaService.SetFindingAttribution(assets, attributor); err != nil {
			log.Error("SCA attribution setup failed", "err", err)
			os.Exit(1)
		}
	}
	scaService.SetImportedSBOMStore(importedSBOMStore)
	scaService.SetUploadedSourceStore(uploadedSources)
	if err := configureWorkerSCASLAAssessor(cfg, scaService, postgres.NewSLAStore(pool), clock, ids); err != nil {
		log.Error("SCA SLA governance init failed", "err", err)
		os.Exit(1)
	}
	configureCleanup := func() {}
	if !usesDispatchOnlySCA(cfg) {
		configureCleanup = scacompose.Configure(scaService, cfg, scaSandbox, log)
	}
	defer configureCleanup()
	if !usesDispatchOnlySCA(cfg) {
		// Queued scans need the same judgment-backed analysis as API scans.
		if cfg.GoBinaryReachabilityEnabled && !cfg.JudgmentsEnabled {
			if _, explicit := os.LookupEnv("SYNAPSE_REACH_GOBIN"); explicit {
				log.Error("go-binary reachability requires SYNAPSE_JUDGMENTS_ENABLED; enable judgments or unset SYNAPSE_REACH_GOBIN")
				os.Exit(1)
			}
			log.Warn("go-binary reachability auto-skipped: SYNAPSE_JUDGMENTS_ENABLED is off")
		}
		if err := configureWorkerJudgmentScanners(scaService, cfg, scaSandbox, func() (*analysisuc.Service, error) {
			return analysisuc.NewService(postgres.NewJudgmentRepository(pool), evidenceService, auditLog, clock, ids)
		}, auditLog, clock, log); err != nil {
			log.Error("worker SCA judgment scanner init failed", "err", err)
			os.Exit(1)
		}
	}
	if cfg.ComplianceEnabled {
		scaService.SetComplianceEnabled(true) // attach the AppSec-baseline benchmark (per-control PASS/FAIL)
		log.Info("compliance report ENABLED (Synapse AppSec Baseline; deterministic, LLM-free)")
	}
	scaService.SetRunLock(postgres.NewLeaseRunLock(pool, ids.NewID().String(), cfg.ScanTimeout+time.Minute))
	// A Project analysis carries code-quality data; the engine is the API's, built by the shared
	// composition. Without a sandbox (the dispatch-only profiles, which run no scan) behavioral hotspots are
	// reported unavailable.
	scaService.SetCodeQuality(scacompose.CodeQuality(cfg, scaSandbox, log))
	// Project analysis publication (#1559 section 2). The API is dispatch-only in production, so every
	// Project scan runs here; without a recorder the scan now fails rather than succeed unpublished.
	// The recorder is configured by the same function the API uses. Captured source needs storage the
	// API can read, which arrives with section 3; until then the analysis records source as not retained.
	recorderProjects := postgres.NewProjectRepository(pool)
	recorder := projectuc.NewService(recorderProjects, repo, clock, ids, auditLog, !cfg.IsProduction())
	recorderCatalog, recorderCatalogErr := rulecatalog.Default()
	if recorderCatalogErr != nil {
		log.Error("rule catalog init failed", "err", recorderCatalogErr)
		os.Exit(1)
	}
	recorderGates := qualitygatesuc.NewService(postgres.NewQualityGateStore(pool), auditLog, clock)
	recorderGateMutator := postgres.NewQualityGateMutator(pool)
	recorderGates.SetMutator(recorderGateMutator)
	var recorderDecorator ports.PRDecorator
	if decorator, decErr := scmdecoration.NewMultiplexDecorator(scmConnectorStore, scmdecoration.WithSelfHostedRules(integrationRules)); decErr != nil {
		log.Warn("pr decoration disabled: multiplex decorator not constructed", "error", decErr.Error())
	} else {
		recorderDecorator = decorator
	}
	if err := projectcompose.ConfigureAnalysisRecording(recorder, projectcompose.AnalysisRecording{
		Analyses: postgres.NewProjectAnalysisStore(pool), Evidence: evidenceStore, ScanJobs: scanJobStore, Findings: findingRepo,
		QualityGates: recorderGates, QualityGateMutator: recorderGateMutator, RuleCatalog: recorderCatalog,
		QualityProfiles: qualityprofilesuc.NewService(postgres.NewQualityProfileStore(pool), recorderCatalog, recorderProjects, auditLog, clock),
		Decorator:       recorderDecorator, ShortLivedBranchKeep: cfg.ProjectAnalysisShortLivedKeep, CompletionTimeout: cfg.ProjectAnalysisCompletionTimeout,
	}); err != nil {
		log.Error("project analysis recording init failed", "err", err)
		os.Exit(1)
	}
	// With SYNAPSE_PROJECT_SOURCE_STORE=object the worker captures source and the comparison base into the
	// object store the API reads; with local it captures nothing, since the API cannot read its disk.
	recorderSources, recorderSourceErr := projectcompose.NewSourceStores(cfg, sourceObjects, false)
	if recorderSourceErr != nil {
		log.Error("project source store init failed", "err", recorderSourceErr)
		os.Exit(1)
	}
	if recorderSources.Writer != nil {
		recorder.SetSourceArtifactStore(recorderSources.Writer)
		scaService.SetProjectSourceArtifactStore(recorderSources.Writer)
		scaService.SetProjectComparisonSource(&gitdiff.ComparisonSource{})
		log.Info("project source capture ENABLED", "store", recorderSources.Writer.Backend())
	}
	scaService.SetProjectSourceProjects(recorderProjects)
	scaService.SetProjectAnalysisRecorder(recorder)
	scaService.SetProjectAnalysisCompletionTimeout(cfg.ProjectAnalysisCompletionTimeout)
	// A queued scan commits its analysis, its terminal record and the queue acknowledgement in one
	// tenant transaction guarded by the claim's fence and lease (#1559 section 2).
	scaService.SetAtomicCompletion(postgres.NewTenantTransactionRunner(pool), queue)
	// Scheduled document delivery uses the same bounded, tenant-scoped stored
	// report sources in the all and integrations worker profiles.
	documentReportRenderer := reportinfra.NewRenderer()
	documentReportService := reportuc.NewService(repo, findingRepo, postgres.NewRetestRepository(pool), evidenceService, documentReportRenderer, scaService, clock, buildinfo.App())
	documentReportService.SetDASTProofs(dastFindings)
	documentProjectService := projectuc.NewService(postgres.NewProjectRepository(pool), repo, clock, ids, auditLog, !cfg.IsProduction())
	documentProjectService.SetAnalysisStore(postgres.NewProjectAnalysisStore(pool))
	documentArtifacts, documentArtifactErr := docpublishuc.NewArtifactBuilder(repo, documentReportService, assessmentCycleStore, assessmentCycleStore, assessmentClosureReportService, documentProjectService, documentReportRenderer)
	if documentArtifactErr != nil {
		log.Error("scheduled document artifact builder init failed", "err", documentArtifactErr)
		os.Exit(1)
	}
	documentArtifacts.SetEvidenceProvider(evidenceService)
	documentArtifacts.SetEvidenceIntegrityProvider(scaService)
	documentPublisher, documentPublishErr := docpublishuc.NewService(documentStore, integrationStore, integrationService, documentArtifacts, documentAuthority, documentSourcePolicy, auditLog, ids, clock)
	if documentPublishErr != nil {
		log.Error("scheduled document publisher init failed", "err", documentPublishErr)
		os.Exit(1)
	}
	if cfg.NotificationEnabled {
		if err := documentPublisher.SetNotifications(postgres.NewTenantTransactionRunner(pool), postgres.NewNotificationOutbox(pool)); err != nil {
			log.Error("document publication notification producers init failed", "err", err)
			os.Exit(1)
		}
	}
	// Everything below that registers a control kind or a singleton is gated on ownsControlWork, so the
	// execution role composes only tool work (#1559); assertClaimSet refuses to start if any slipped through.
	ownsControlWork := ownsSingletons(cfg)
	var scheduleRuntime documentScheduleRuntime
	if cfg.NotificationEnabled && ownsControlWork {
		scheduleRuntime, err = configureDocumentScheduleRuntime(documentScheduleRuntimeDependencies{
			registry: telemetry.registry, cfg: cfg, pool: pool, vaultCipher: vaultCipher, sender: notificationSender,
			disabledNotificationTypes: disabledNotificationTypes, audit: auditLog, clock: clock, ids: ids, log: log, tenants: repo,
			schedule: docpublishuc.ScheduleDependencies{
				Store: documentStore, Authority: documentAuthority, ReportPolicy: documentSourcePolicy,
				Integrations: integrationStore, Projects: postgres.NewProjectRepository(pool),
				Artifacts: documentArtifacts, Channels: postgres.NewNotificationRepository(pool), EmailSender: notificationSender,
				Publisher: documentPublisher, Executor: documentExecutor,
				Audit: auditLog, IDs: ids, Clock: clock, PublicBaseURL: cfg.EffectivePublicBaseURL(),
			},
		})
		if err != nil {
			log.Error("document schedule runtime init failed", "err", err)
			os.Exit(1)
		}
		defer scheduleRuntime.close()
		log.Info("durable notification delivery ENABLED", "profile", cfg.WorkerProfile)
		log.Info("document schedule delivery ENABLED", "profile", cfg.WorkerProfile)
	}
	if integrationsProfile(cfg) {
		maintenance := append([]func(context.Context){}, integrationMaintenanceTasks...)
		// topology: exempt=aggregates tasks that carry their own markers where they are built
		maintenance = append(maintenance, scheduleRuntime.maintenance...)
		markDataOnlyRoleReady()
		runWorkerRuntime(shutdown, cfg, queue, integrationsProfileHandlers(integrationJobHandler{svc: integrationService}, scheduleRuntime.handlers), maintenance, ownsSingletons(cfg), leaderStore, auditLog, clock, ids, 6*time.Minute, telemetry, log)
		return
	}
	vulnerabilityRegistry := vulnerabilitymonitor.NewRegistry()
	vulnerabilityRegistry.AllowPrivateNetworkSources(cfg.VulnerabilitySourceAllowPrivateNetwork)
	vulnerabilityRollout, err := vulnerabilityrollout.New(vulnerabilityrollout.Config{
		ProviderSync: cfg.VulnerabilityProviderSyncEnabled, OccurrenceWrites: cfg.VulnerabilityOccurrenceWritesEnabled,
		FindingProjection: cfg.VulnerabilityFindingProjectionEnabled, Actions: cfg.VulnerabilityActionsEnabled,
		Notifications: cfg.VulnerabilityNotificationsEnabled, DryRun: cfg.VulnerabilityDryRunEnabled,
		TenantAllowlist: cfg.VulnerabilityTenantAllowlist,
	})
	if err != nil {
		log.Error("vulnerability rollout init failed", "err", err)
		os.Exit(1)
	}
	if err := vulnerabilityprovider.RegisterAll(vulnerabilityRegistry, vulnerabilityprovider.Dependencies{
		LookupCanonical: vulnerabilityMaterializer.GetCanonical,
		CurrentRecords:  vulnerabilityMaterializer.CurrentSourceRecordIDs,
		ResolveSecret: func(ctx context.Context, reference string) ([]byte, error) {
			// Feed provider keys live under the default tenant's operator namespace (engagement id
			// "default"); a feed sync runs outside any tenant request, so it binds that tenant here.
			return credVault.Resolve(shared.WithTenant(ctx, shared.DefaultTenant), shared.DefaultTenant, reference)
		},
	}); err != nil {
		log.Error("vulnerability provider registry init failed", "err", err)
		os.Exit(1)
	}
	vulnerabilityMonitor, err := vulnerabilitymonitor.NewService(vulnerabilitySources, vulnerabilityRuns, vulnerabilityMaterializer, vulnerabilityRegistry, clock)
	if err != nil {
		log.Error("vulnerability monitor init failed", "err", err)
		os.Exit(1)
	}
	vulnerabilityMonitor.SetRollout(vulnerabilityRollout)
	vulnerabilityMonitor.SetRunLock(postgres.NewLeaseRunLock(pool, ids.NewID().String(), cfg.ReconTimeout+time.Minute))
	vulnerabilityFindingRepo := postgres.NewFindingRepository(pool)
	vulnerabilityProjection, err := vulnerabilityprojection.NewService(vulnerabilityFindingRepo)
	if err != nil {
		log.Error("vulnerability finding projection init failed", "err", err)
		os.Exit(1)
	}
	vulnerabilityProjection.SetWorkflowSources(vulnerabilityOccurrences, vulnerabilityAssessments)
	vulnerabilityEvaluator, err := vulnerabilityevaluation.NewService(vulnerabilityMaterializer, vulnerabilityAssessments, vulnerabilityProjection, clock)
	if err != nil {
		log.Error("vulnerability evaluation init failed", "err", err)
		os.Exit(1)
	}
	vulnerabilityEvaluator.SetActionStore(vulnerabilityActions)
	vulnerabilityEvaluator.SetRollout(vulnerabilityRollout)
	if cfg.SLAEnabled {
		vulnerabilitySLA, slaErr := slauc.NewService(postgres.NewSLAStore(pool), clock, ids)
		if slaErr != nil {
			log.Error("vulnerability SLA service init failed", "err", slaErr)
			os.Exit(1)
		}
		vulnerabilityEvaluator.SetSLAAssessor(vulnerabilitySLA)
	}
	vulnerabilityAdvisoryCorrelation, err := vulnerabilitycorrelation.NewService(vulnerabilityInventory, vulnerabilityMaterializer, vulnerabilityOccurrences)
	if err != nil {
		log.Error("vulnerability advisory correlation init failed", "err", err)
		os.Exit(1)
	}
	vulnerabilityAdvisoryCorrelation.SetEvaluator(vulnerabilityEvaluator, clock)
	vulnerabilityAdvisoryCorrelation.SetRollout(vulnerabilityRollout)
	vulnerabilityAdvisoryCorrelation.SetTransactionRunner(vulnerabilityTransactions)
	vulnerabilityEvaluationCheckpoints, ok := any(vulnerabilityMaterializer).(ports.AdvisoryEvaluationCheckpointStore)
	if !ok {
		log.Error("advisory materializer does not support evaluation checkpoints")
		os.Exit(1)
	}
	vulnerabilityReconciliation, err := vulnerabilityreconciliation.NewService(vulnerabilityReconcileRuns, repo, vulnerabilityMaterializer, vulnerabilityMaterializer, vulnerabilityOccurrences, vulnerabilityAdvisoryCorrelation, vulnerabilityEvaluationCheckpoints, 0)
	if err != nil {
		log.Error("vulnerability reconciliation init failed", "err", err)
		os.Exit(1)
	}
	vulnerabilityReconciliation.SetRollout(vulnerabilityRollout)
	vulnerabilityReconciliation.SetInventoryStore(vulnerabilityInventory)
	vulnerabilityReconciliation.SetRunLock(postgres.NewLeaseRunLock(pool, ids.NewID().String(), cfg.ReconTimeout+time.Minute))
	vulnerabilitySBOMCorrelation, err := vulnerabilitycorrelation.NewSBOMReconciler(vulnerabilityInventory, vulnerabilityMaterializer, vulnerabilityMaterializer, vulnerabilityOccurrences)
	if err != nil {
		log.Error("vulnerability SBOM correlation init failed", "err", err)
		os.Exit(1)
	}
	vulnerabilitySBOMCorrelation.SetEvaluator(vulnerabilityEvaluator, clock)
	vulnerabilitySBOMCorrelation.SetRollout(vulnerabilityRollout)
	vulnerabilitySBOMCorrelation.SetTransactionRunner(vulnerabilityTransactions)
	vulnerabilityRuntime, err := vulnerabilityruntime.NewCoordinator(repo, repo, vulnerabilityAdvisoryCorrelation, vulnerabilitySBOMCorrelation, vulnerabilityEvaluationCheckpoints, clock)
	if err != nil {
		log.Error("vulnerability runtime init failed", "err", err)
		os.Exit(1)
	}
	vulnerabilityRuntime.SetAdvisoryRunStarter(vulnerabilityReconciliation)
	vulnerabilityRuntime.SetInventoryWorkStore(vulnerabilityInventory)
	vulnerabilityMonitor.SetReconciler(vulnerabilityRuntime)
	vulnerabilityHandlers := map[string]worker.Handler{
		vulnerabilitymonitor.JobKind:   vulnerabilitySyncJobHandler{svc: vulnerabilityMonitor},
		vulnerabilityreconcile.JobKind: vulnerabilityReconcileJobHandler{svc: vulnerabilityReconciliation},
	}
	var vulnerabilityMaintenance []func(context.Context)

	// Cadence-driven sync scheduler (#860 D1.1): a leader-gated maintenance task that enqueues each source
	// whose last successful sync is older than its Cadence and reclaims stranded runs. The worker runtime
	// runs maintenance tasks only on the leader, so exactly one scheduler runs; the in-flight-run check and
	// the hourly idempotency key are secondary guards. Off (interval 0) unless provider sync is also enabled.
	if cfg.VulnerabilitySyncSchedulerInterval > 0 && cfg.VulnerabilityProviderSyncEnabled && ownsControlWork {
		// The scheduler must run on exactly one worker; leader election is what guarantees that. Without it a
		// multi-worker deployment would run a scheduler on every worker and two ticks across an hour boundary
		// could enqueue redundant concurrent syncs for one source (the in-flight check and idempotency key
		// are not transactional across workers). Same requirement as the integration scheduler.
		if !cfg.LeaderElectionEnabled {
			log.Error("vulnerability sync scheduler requires SYNAPSE_LEADER_ENABLED=true")
			os.Exit(1)
		}
		syncScheduler, serr := vulnerabilityscheduler.New(vulnerabilitySources, vulnerabilityRuns, repo, queue, vulnerabilityMonitor, clock, vulnerabilityscheduler.AlwaysLeader{}, vulnerabilityscheduler.Config{
			PollInterval: cfg.VulnerabilitySyncSchedulerInterval, StaleAfter: cfg.VulnerabilitySyncStaleAfter,
			JitterPercent: cfg.VulnerabilitySchedulerJitter, DispatchLimit: cfg.VulnerabilitySyncSchedulerDispatch,
			MaxQueueDepth: cfg.VulnerabilitySchedulerQueueDepth, RecoveryLimit: cfg.VulnerabilitySyncSchedulerDispatch,
		})
		if serr != nil {
			log.Error("vulnerability sync scheduler init failed", "err", serr)
			os.Exit(1)
		}
		syncScheduler.SetLogger(log)
		syncScheduler.SetRuntimeRecovery(vulnerabilityRuntime)
		// topology: id=loop:vulnerability-scheduler
		vulnerabilityMaintenance = append(vulnerabilityMaintenance, syncScheduler.Run)
		log.Info("vulnerability sync scheduler ENABLED", "interval", cfg.VulnerabilitySyncSchedulerInterval, "stale_after", cfg.VulnerabilitySyncStaleAfter, "dispatch_limit", cfg.VulnerabilitySyncSchedulerDispatch)
	}

	if cfg.VulnerabilityMaintenanceInterval > 0 && ownsControlWork {
		maintenanceService, maintenanceErr := vulnerabilitymaintenance.New(
			postgres.NewVulnerabilityRetentionStore(pool), clock, ids,
			vulnerabilitymaintenance.Config{
				RawPayloadRetention: cfg.VulnerabilityRawPayloadRetention, SyncRunRetention: cfg.VulnerabilitySyncRunRetention,
				ResolvedOccurrenceRetention:   cfg.VulnerabilityResolvedOccurrenceRetention,
				UnreferencedAdvisoryRetention: cfg.VulnerabilityUnreferencedAdvisoryRetention,
				BatchSize:                     cfg.VulnerabilityMaintenanceBatchSize,
			},
		)
		if maintenanceErr != nil {
			log.Error("vulnerability maintenance init failed", "err", maintenanceErr)
			os.Exit(1)
		}
		// topology: id=loop:vulnerability-maintenance
		vulnerabilityMaintenance = append(vulnerabilityMaintenance, func(ctx context.Context) {
			ticker := time.NewTicker(cfg.VulnerabilityMaintenanceInterval)
			defer ticker.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-ticker.C:
					run, err := maintenanceService.Run(ctx, cfg.VulnerabilityMaintenanceDeleteEnabled)
					if err != nil && ctx.Err() == nil {
						log.Warn("vulnerability maintenance failed", "err", err)
					} else if err == nil {
						log.Info("vulnerability maintenance completed", "run_id", run.ID, "dry_run", run.DryRun, "eligible", run.Eligible, "removed", run.Removed, "protected", run.Protected)
					}
				}
			}
		})
		log.Info("vulnerability maintenance ENABLED", "interval", cfg.VulnerabilityMaintenanceInterval, "delete_enabled", cfg.VulnerabilityMaintenanceDeleteEnabled, "batch_size", cfg.VulnerabilityMaintenanceBatchSize)
	}

	var telemetryRetention []func(context.Context)
	if ownsControlWork {
		task, retentionErr := telemetryBatchRetentionTask(cfg, pool, repo, auditLog, clock, log)
		if retentionErr != nil {
			log.Error("telemetry batch retention init failed", "err", retentionErr)
			os.Exit(1)
		}
		if task != nil {
			// topology: id=loop:telemetry-batch-retention
			telemetryRetention = append(telemetryRetention, task)
		}
	}

	if cfg.WorkerProfile == config.WorkerProfileControl {
		// The control role (#1559): every data-only kind, and the control singletons under one lease.
		// It composes what the integrations, lifecycle and notifications profiles compose, plus the
		// vulnerability-intelligence kinds, and it never builds a sandbox or asks for an egress grant.
		handlers := integrationsProfileHandlers(integrationJobHandler{svc: integrationService}, scheduleRuntime.handlers)
		handlers[comparisonuc.JobKind] = assessmentComparisonJobHandler{svc: assessmentComparisonService}
		handlers[cycleuc.AssessmentClosureReportJobKind] = assessmentClosureReportJobHandler{svc: assessmentClosureReportService}
		for kind, handler := range vulnerabilityHandlers {
			handlers[kind] = handler
		}
		maintenance := append([]func(context.Context){}, integrationMaintenanceTasks...)
		// topology: exempt=aggregates tasks that carry their own markers where they are built
		maintenance = append(maintenance, scheduleRuntime.maintenance...)
		// topology: exempt=aggregates tasks that carry their own markers where they are built
		maintenance = append(maintenance, vulnerabilityMaintenance...)
		// topology: exempt=aggregates tasks that carry their own markers where they are built
		maintenance = append(maintenance, telemetryRetention...)
		if ownershipWorker != nil {
			handlers[ownershipuc.RouteJobKind] = ownershipWorker
			// topology: id=loop:ownership-dispatcher
			maintenance = append(maintenance, ownershipWorker.Run)
			log.Info("durable finding ownership routing enabled", "mode", cfg.OwnershipMode, "profile", cfg.WorkerProfile)
		}
		if task := accuracyEvalTask(cfg, pool, clock, ids, log); task != nil {
			// topology: id=loop:accuracy-eval
			maintenance = append(maintenance, task)
		}
		approvalComposed := cfg.AgentEnabled && cfg.LLMModel != ""
		if approvalComposed {
			reconcile, sweep, agentErr := agentRecoveryTasks(cfg, pool, queue, auditLog, clock, log)
			if agentErr != nil {
				log.Error("agent recovery init failed", "err", agentErr)
				os.Exit(1)
			}
			// topology: id=loop:agent-session-reconciler
			maintenance = append(maintenance, reconcile)
			// topology: id=loop:approval-sweeper
			maintenance = append(maintenance, sweep)
		}
		if cfg.SingletonOwner == config.SingletonOwnerControl {
			moved, movedErr := newAPISingletons(cfg, pool, repo, queue, notificationSender, evidenceService, evidencePublicKey, auditLog, clock, ids, approvalComposed, log)
			if movedErr != nil {
				log.Error("control ownership of the API singletons failed to initialize", "err", movedErr)
				os.Exit(1)
			}
			// topology: id=loop:identity-maintenance
			maintenance = append(maintenance, moved.identityCleanup)
			if moved.identityAlerts != nil {
				// topology: id=loop:identity-alert-delivery
				maintenance = append(maintenance, moved.identityAlerts)
			}
			// topology: id=loop:fleet-audit-reconcile
			maintenance = append(maintenance, moved.fleetAudit)
			if moved.approvalSweep != nil {
				// topology: id=loop:approval-sweeper
				maintenance = append(maintenance, moved.approvalSweep)
			}
			if moved.promotionReconcile != nil {
				// topology: id=loop:promotion-reconcile
				maintenance = append(maintenance, moved.promotionReconcile)
			}
			if moved.detectionReconcile != nil {
				// topology: id=loop:detection-reconcile
				maintenance = append(maintenance, moved.detectionReconcile)
			}
			// topology: id=loop:response-reconcile
			maintenance = append(maintenance, moved.responseReconcile)
			log.Info("control owns the API singletons", "owner", cfg.SingletonOwner, "promotion_reconcile", moved.promotionReconcile != nil, "detection_reconcile", moved.detectionReconcile != nil, "response_live", cfg.ResponseExecutionEnabled)
			for _, gap := range reconcilerGaps(moved, cfg.ResponseExecutionEnabled) {
				log.Warn(gap)
			}
		}
		reconSweeper, sweeperErr := dispatchOnlyReconSweeper(cfg, pool, repo, evidenceService, auditLog, clock, ids)
		if sweeperErr != nil {
			log.Error("recon stale-run sweeper init failed", "err", sweeperErr)
			os.Exit(1)
		}
		// topology: id=loop:sca-stale-scan-sweeper
		maintenance = append(maintenance, staleSweepTask("sca stale-scan", cfg.ScanTimeout+5*time.Minute, scaService.SweepStaleScans, log))
		// topology: id=loop:recon-stale-run-sweeper
		maintenance = append(maintenance, staleSweepTask("recon stale-run", cfg.ReconTimeout+5*time.Minute, reconSweeper.SweepStaleRuns, log))
		if siemErr := startSIEMExport(ctx, cfg, pool, vaultCipher, auditLog, clock, ids, telemetry.registry, log); siemErr != nil {
			log.Error("siem export init failed", "err", siemErr)
			os.Exit(1)
		}
		if err := assertClaimSet(cfg, handlers, maintenance); err != nil {
			log.Error("control worker claim set is wrong", "err", err)
			os.Exit(1)
		}
		markDataOnlyRoleReady()
		runWorkerRuntime(shutdown, cfg, queue, handlers, maintenance, ownsSingletons(cfg), leaderStore, auditLog, clock, ids, 6*time.Minute, telemetry, log)
		return
	}
	guard, err := execution.NewGuard(repo, clock, auditLog)
	if err != nil {
		log.Error("guard init failed", "err", err)
		os.Exit(1)
	}
	if cfg.AssessmentShadowEnabled {
		shadowSnapshotService, shadowErr := snapshotuc.NewService(assessmentSnapshotStore, assessmentCycleStore, repo, scanRunStore, assessmentTransactions, ids, clock, auditLog)
		if shadowErr != nil {
			log.Error("worker assessment snapshot shadow init failed", "err", shadowErr)
			os.Exit(1)
		}
		shadowProjector, shadowErr := lineageuc.NewShadowProjector(assessmentLineageService, assessmentCycleStore, assessmentSnapshotStore, findingRepo, cfg.AssessmentShadowForTenant)
		if shadowErr != nil {
			log.Error("worker assessment lineage shadow init failed", "err", shadowErr)
			os.Exit(1)
		}
		shadowSnapshotService.SetFinalizationObserver(shadowProjector)
		shadowProjector.SetNativeEvidence(scanRunStore, scanRunStore)
		shadowCoordinator, shadowErr := lifecycleuc.NewShadowCoordinator(assessmentCycleStore, assessmentSnapshotStore, shadowSnapshotService, assessmentComparisonService, cfg.AssessmentShadowForTenant)
		if shadowErr != nil {
			log.Error("worker assessment lifecycle shadow coordinator init failed", "err", shadowErr)
			os.Exit(1)
		}
		scaService.SetScanRunObserver(shadowCoordinator)
		log.Info("worker assessment lifecycle shadow writers configured", "tenant_count", len(cfg.AssessmentShadowTenants))
	}

	// The sandbox is REQUIRED here – the worker exists to run recon contained.
	sb, serr := newWorkerSandbox(ctx, cfg, log)
	if serr != nil {
		log.Error("synapse-worker requires the sandbox (bubblewrap) – install it", "err", serr)
		os.Exit(1)
	}
	sb.SetVault(credVault)
	toolRegistry := binregistry.New(cfg.ToolHashes, true)
	if cfg.CSPMEnabled {
		if !filepath.IsAbs(cfg.CSPMHelperBin) {
			log.Error("SYNAPSE_CSPM_HELPER_BIN must be an absolute path when CSPM is enabled")
			os.Exit(1)
		}
		resolvedHelper, err := filepath.EvalSymlinks(cfg.CSPMHelperBin)
		if err != nil {
			log.Error("resolve CSPM helper path", "err", err)
			os.Exit(1)
		}
		cfg.CSPMHelperBin = resolvedHelper
		if _, ok := cfg.ToolHashes[resolvedHelper]; !ok {
			if _, ok = cfg.ToolHashes[filepath.Base(resolvedHelper)]; !ok {
				log.Error("CSPM helper requires an authoritative SHA-256 pin in SYNAPSE_TOOL_HASHES")
				os.Exit(1)
			}
		}
	}
	sb.SetBinaryRegistry(toolRegistry)
	egressLive := false
	var grantAuthority egressbroker.GrantAuthority
	if strings.TrimSpace(cfg.EgressGrantAuthorityURL) != "" || strings.TrimSpace(cfg.EgressGrantAuthorityToken) != "" {
		grantAuthority, err = egressbroker.NewHTTPGrantAuthority(cfg.EgressGrantAuthorityURL, cfg.EgressGrantAuthorityToken, 10*time.Second)
		if err != nil {
			log.Error("egress grant authority configuration invalid", "err", err)
			os.Exit(1)
		}
	}
	broker, berr := egressbroker.NewClient(cfg.EgressBrokerSocket, 10*time.Second, grantAuthority)
	if berr != nil {
		log.Error("egress broker configuration invalid", "err", berr)
		os.Exit(1)
	}
	perr := waitForEgressBroker(ctx, broker)
	if perr == nil && grantAuthority != nil {
		sb.SetEgressEnforcer(broker)
		sb.SetConnMonitor(ebpf.NewMonitor()) // per-run eBPF connect-log (best-effort)
		egressLive = true
		log.Info("worker: root-owned kernel egress broker enabled")
	} else if cfg.IsProduction() {
		if perr == nil {
			perr = errors.New("egress grant authority is required")
		}
		log.Error("production worker requires a usable scoped-egress broker", "err", perr)
		os.Exit(1)
	} else if perr != nil {
		log.Warn("worker has no usable scoped-egress broker – recon will remain network-isolated", "err", perr)
	} else {
		log.Warn("worker has no egress grant authority – recon will remain network-isolated")
	}

	logBroker := logstream.NewBroker(0)
	reconPool := jobs.NewPool(cfg.ReconConcurrency, cfg.ReconQueueSize) // required by the service; the worker uses RunJob
	reconService, err := reconuc.NewService(guard, sb, reconRunStore, evidenceService, repo, logBroker, reconPool, clock, ids,
		recontools.Registry(), cfg.ReconTimeout, cfg.ReconMaxOutput, cfg.ReconAllowCapabilitySensitive)
	if err != nil {
		log.Error("recon service init failed", "err", err)
		os.Exit(1)
	}
	if egressLive {
		reconService.SetSandboxEnforcement(egresspolicy.Compile)
	}
	reconService.SetCapabilityRemediation(workerCapabilityRemediation)
	reconService.SetRunLock(postgres.NewLeaseRunLock(pool, ids.NewID().String(), cfg.ReconTimeout+time.Minute))
	// A delivery that lost its claim cannot write the run (#1559 section 2).
	reconService.SetClaimFencing(postgres.NewTenantTransactionRunner(pool), queue)

	var maintenanceTasks []func(context.Context)
	if ownsControlWork {
		// topology: exempt=aggregates tasks that carry their own markers where they are built
		maintenanceTasks = append(maintenanceTasks, integrationMaintenanceTasks...)
		if task := accuracyEvalTask(cfg, pool, clock, ids, log); task != nil {
			// topology: id=loop:accuracy-eval
			maintenanceTasks = append(maintenanceTasks, task)
		}
	}
	handlers := map[string]worker.Handler{
		reconuc.JobKind:   reconJobHandler{svc: reconService}, // Handle + OnDeadLetter (finalize the run)
		scauc.ScanJobKind: scaJobHandler{svc: scaService},
	}
	if ownsControlWork {
		handlers[integrationuc.JobKind] = integrationJobHandler{svc: integrationService}
		handlers[comparisonuc.JobKind] = assessmentComparisonJobHandler{svc: assessmentComparisonService}
		handlers[cycleuc.AssessmentClosureReportJobKind] = assessmentClosureReportJobHandler{svc: assessmentClosureReportService}
	}
	if ownershipWorker != nil {
		var ownershipReader ports.ToolRunner = scaExecution.Sandbox
		if scaExecution.Sandbox == nil {
			ownershipReader = toolrunner.NewExecRunner(15*time.Second, 3_000_001)
		}
		if ownershipErr := scaService.SetOwnershipSource(ownershipcapture.New(ownershipReader), ownershipRepo); ownershipErr != nil {
			log.Error("ownership capture init failed", "err", ownershipErr)
			os.Exit(1)
		}
		if ownsControlWork {
			handlers[ownershipuc.RouteJobKind] = ownershipWorker
			// topology: id=loop:ownership-dispatcher
			maintenanceTasks = append(maintenanceTasks, ownershipWorker.Run)
			log.Info("durable finding ownership routing enabled", "mode", cfg.OwnershipMode, "profile", cfg.WorkerProfile)
		}
	}
	if cfg.NotificationEnabled && ownsControlWork {
		for kind, handler := range scheduleRuntime.handlers {
			handlers[kind] = handler
		}
		// topology: exempt=aggregates tasks that carry their own markers where they are built
		maintenanceTasks = append(maintenanceTasks, scheduleRuntime.maintenance...)
	}
	if ownsControlWork {
		for kind, handler := range vulnerabilityHandlers {
			handlers[kind] = handler
		}
		// topology: exempt=aggregates tasks that carry their own markers where they are built
		maintenanceTasks = append(maintenanceTasks, vulnerabilityMaintenance...)
		// topology: exempt=aggregates tasks that carry their own markers where they are built
		maintenanceTasks = append(maintenanceTasks, telemetryRetention...)
	}

	// #823 durable DAST verification. A governed, approved probe used to execute on the API request
	// thread; it now runs here as a lease job. The stack is the SAME the API's in-process path uses
	// (runtime verifier + sandboxed runner + safety gate + approval consume + evidence seal), so the
	// single-use consume and the evidence seal happen exactly once, on the worker. DAST actively probes a
	// URL, so it can only execute when the sandbox kernel-enforces egress (egressLive). The handler is
	// registered UNCONDITIONALLY, though: the API enqueues a run whenever the durable queue exists, so a
	// worker without a live egress broker must still claim the job and fail it egress_unavailable rather
	// than leave the run orphaned at 'queued' forever (invisible to the operator polling GET .../runs).
	{
		var dastProber dastrunuc.Prober
		if egressLive {
			dastRecorder, ferr := newRecorderFindings(cfg, pool, postgres.NewFindingRepository(pool), repo, postgres.NewAssetRepository(pool), postgres.NewAttackPathStore(pool), auditLog, clock, ids)
			if ferr != nil {
				log.Error("DAST finding recorder init failed", "err", ferr)
				os.Exit(1)
			}
			dastJudgmentSvc, jerr := newDASTJudgmentService(postgres.NewJudgmentRepository(pool), evidenceService, dastRecorder, auditLog, clock, ids)
			if jerr != nil {
				log.Error("DAST judgment service init failed", "err", jerr)
				os.Exit(1)
			}
			runtimeVerifierSvc, rverr := dastverifieruc.NewService(dastJudgmentSvc)
			if rverr != nil {
				log.Error("DAST runtime verifier init failed", "err", rverr)
				os.Exit(1)
			}
			dastRunnerSvc, drerr := dastrunneruc.NewService(sb, evidenceService, runtimeVerifierSvc, "curl", 10*time.Second, cfg.ReconMaxOutput)
			if drerr != nil {
				log.Error("DAST runner init failed", "err", drerr)
				os.Exit(1)
			}
			dastApprovalStore := postgres.NewApprovalStore(pool)
			dastApprovalSvc, aerr := approval.NewService(dastApprovalStore, auditLog, clock, agent.ApprovalMode(cfg.AgentApprovalMode), cfg.AgentApprovalTimeout)
			if aerr != nil {
				log.Error("DAST approval service init failed", "err", aerr)
				os.Exit(1)
			}
			if cfg.NotificationEnabled {
				facts := postgres.NewNotificationLifecycleFactsReader(pool)
				if err := dastApprovalSvc.SetNotifications(postgres.NewTenantTransactionRunner(pool), postgres.NewNotificationOutbox(pool), facts, facts); err != nil {
					log.Error("DAST approval notification producers init failed", "err", err)
					os.Exit(1)
				}
			}
			dastGate, gerr := safety.NewGate(guard, dastApprovalSvc, evidenceService)
			if gerr != nil {
				log.Error("DAST safety gate init failed", "err", gerr)
				os.Exit(1)
			}
			dastWorkflowSvc, werr := dastworkflowuc.NewService(dastGate, dastApprovalSvc, dastApprovalStore, dastRunnerSvc, evidenceService, clock, ids)
			if werr != nil {
				log.Error("DAST workflow init failed", "err", werr)
				os.Exit(1)
			}
			if err := dastWorkflowSvc.SetTransactionRunner(postgres.NewTenantTransactionRunner(pool)); err != nil {
				log.Error("DAST custody transaction init failed", "err", err)
				os.Exit(1)
			}
			dastProber = dastWorkflowSvc
			log.Info("DAST verification runs execute on this worker (dast_run handler)")
		} else {
			log.Warn("worker has no scoped-egress broker – DAST runs will fail egress_unavailable")
		}
		dastRunSvc, rserr := dastrunuc.NewService(postgres.NewDASTRunStore(pool), dastProber, auditLog, clock, ids)
		if rserr != nil {
			log.Error("DAST durable run service init failed", "err", rserr)
			os.Exit(1)
		}
		dastRunSvc.SetCustodyReader(evidenceService)
		dastRunSvc.SetApprovalOwnershipReader(postgres.NewApprovalStore(pool))
		handlers[dastrunuc.JobKind] = dastRunJobHandler{svc: dastRunSvc}
	}
	if cfg.CSPMEnabled {
		connectors := make(map[cloudposture.Provider]ports.CloudConnector, len(cfg.CSPMProviders))
		for _, name := range cfg.CSPMProviders {
			provider := cloudposture.Provider(strings.ToLower(strings.TrimSpace(name)))
			if !provider.Valid() {
				log.Error("unknown CSPM provider", "provider", provider)
				os.Exit(1)
			}
			connectors[provider] = cspm.Evaluator{}
		}
		assetRepo := postgres.NewAssetRepository(pool)
		assetSvc, cerr := assetuc.NewService(assetRepo, auditLog, clock, ids)
		if cerr != nil {
			log.Error("CSPM asset service init failed", "err", cerr)
			os.Exit(1)
		}
		findingRepo := postgres.NewFindingRepository(pool)
		cloudSvc, cerr := cspm.NewService(connectors, assetSvc, findingRepo, repo, auditLog, clock)
		if cerr != nil {
			log.Error("CSPM service init failed", "err", cerr)
			os.Exit(1)
		}
		if cerr = cloudSvc.SetDurableExecution(cloudRunStore, queue, ids); cerr != nil {
			log.Error("CSPM durable execution init failed", "err", cerr)
			os.Exit(1)
		}
		evidenceSealer, cerr := cspm.NewEvidenceSealer(evidenceService)
		if cerr != nil {
			log.Error("CSPM evidence init failed", "err", cerr)
			os.Exit(1)
		}
		cloudSvc.SetEvidenceSealer(evidenceSealer)
		cloudSvc.SetObservationStore(postgres.NewCloudObservationStore(pool))
		cloudSvc.SetRunLock(postgres.NewLeaseRunLock(pool, ids.NewID().String(), cfg.ReconTimeout+time.Minute))
		cloudSvc.SetClaimFencing(postgres.NewTenantTransactionRunner(pool), queue)
		egressHosts := map[cloudposture.Provider][]string{}
		for _, entry := range cfg.CSPMEgressHosts {
			providerName, host, ok := strings.Cut(entry, "=")
			provider := cloudposture.Provider(strings.TrimSpace(providerName))
			if !ok || !provider.Valid() || strings.TrimSpace(host) == "" {
				log.Error("invalid SYNAPSE_CSPM_EGRESS_HOSTS entry", "entry", entry)
				os.Exit(1)
			}
			egressHosts[provider] = append(egressHosts[provider], strings.TrimSpace(host))
		}
		executor, xerr := cloudsandbox.New(sb, credVault, cfg.CSPMHelperBin, cfg.CSPMRate, cfg.ReconTimeout, cfg.ReconMaxOutput, egressHosts)
		if xerr != nil || !egressLive {
			log.Error("CSPM requires sandboxed helper with kernel egress enforcement", "err", xerr)
			os.Exit(1)
		}
		cloudSvc.SetSandboxExecutor(executor)
		attributor, cerr := attackpathuc.NewRecorder(assetRepo, postgres.NewAttackPathStore(pool), repo)
		if cerr != nil {
			log.Error("CSPM attribution init failed", "err", cerr)
			os.Exit(1)
		}
		cloudSvc.SetAttributor(attributor)
		// Expectations read each analysis's source from the backend it records: the object store, or the
		// local directory when this worker shares it with the API (a single-host install).
		expectationSources, sourceErr := projectcompose.NewSourceStores(cfg, sourceObjects, true)
		if sourceErr != nil {
			log.Error("CSPM expectation source stores init failed", "err", sourceErr)
			os.Exit(1)
		}
		expectations, cerr := cspm.NewExpectationSource(repo, postgres.NewProjectAnalysisStore(pool), sourcestore.New(expectationSources.Readers...))
		if cerr != nil {
			log.Error("CSPM expectation source init failed", "err", cerr)
			os.Exit(1)
		}
		cloudSvc.SetExpectationSource(expectations)
		handlers[cspm.JobKind] = cspmJobHandler{svc: cloudSvc}
		log.Info("CSPM worker handler ENABLED", "providers", cfg.CSPMProviders)
	}
	visibility := cfg.ReconTimeout + time.Minute
	if cfg.ScanTimeout+time.Minute > visibility {
		visibility = cfg.ScanTimeout + time.Minute
	}

	// durable agent runs. Register the agent handler with a DEDICATED
	// dispatcher-backed recon service (its own pool, NO SetQueue) – so the agent executor's
	// blocking recon poll never starves THIS worker's recon-claim loop (the self-deadlock the
	// design flags). The agent session lock is the connection-holding advisory RunLock (it must
	// not expire mid-LLM-loop); recon uses the row-lease lock above.
	if cfg.AgentEnabled && cfg.LLMModel == "" {
		// The API hard-errors in this case; the worker degrades to no-agent (fail-safe) but must say so,
		// or a misconfigured worker silently runs without the durable agent handler (operator visibility).
		log.Warn("SYNAPSE_AGENT_ENABLED is set but SYNAPSE_LLM_MODEL is empty: the durable agent handler is DISABLED on this worker (set SYNAPSE_LLM_MODEL to match the API)")
	}
	if cfg.AgentEnabled && cfg.LLMModel != "" {
		agentSessionStore := postgres.NewAgentSessionStore(pool)
		approvalStore := postgres.NewApprovalStore(pool)
		findingRepo := postgres.NewFindingRepository(pool)
		planStore := postgres.NewAgentPlanStore(pool)
		decisionStore := postgres.NewAgentDecisionStore(pool)

		agentReconPool := jobs.NewPool(cfg.AgentReconConcurrency, cfg.ReconQueueSize)
		// The pool cancels its runs on shutdown. This deferred wait runs after the claim loops and gets
		// what is left of the shutdown deadline, so a stuck run cannot hold the process past the stop
		// timeout.
		defer func() {
			stopCtx, cancel := context.WithDeadline(context.Background(), shutdown.Deadline())
			defer cancel()
			agentReconPool.Shutdown(stopCtx)
		}()
		agentReconSvc, aerr := reconuc.NewService(guard, sb, reconRunStore, evidenceService, repo, logBroker, agentReconPool, clock, ids,
			recontools.Registry(), cfg.ReconTimeout, cfg.ReconMaxOutput, cfg.ReconAllowCapabilitySensitive)
		if aerr != nil {
			log.Error("agent recon service init failed", "err", aerr)
			os.Exit(1)
		}
		agentReconSvc.SetCapabilityRemediation(workerCapabilityRemediation)
		if egressLive {
			agentReconSvc.SetSandboxEnforcement(egresspolicy.Compile) // NO SetQueue / SetRunLock – in-process only
		}

		llm, lerr := openai.New(cfg.LLMBaseURL, cfg.LLMAPIKey, cfg.LLMModel, cfg.LLMTimeout)
		if lerr != nil {
			log.Error("llm client init failed", "err", lerr) // never logs the key
			os.Exit(1)
		}
		approvalSvc, perr := newAgentApprovalService(cfg, pool, queue, agentSessionStore, auditLog, clock)
		if perr != nil {
			log.Error("approval service init failed", "err", perr)
			os.Exit(1)
		}
		agentGate, gerr := safety.NewGate(guard, approvalSvc, evidenceService)
		if gerr != nil {
			log.Error("safety gate init failed", "err", gerr)
			os.Exit(1)
		}
		reconToolList := make([]ports.ReconTool, 0, len(recontools.Registry()))
		for _, t := range recontools.Registry() {
			reconToolList = append(reconToolList, t)
		}
		agentCatalog, cerr := agenttools.New(shownFindings, evidenceStore, reconToolList, auditLog, clock, ids)
		if cerr != nil {
			log.Error("agent catalog init failed", "err", cerr)
			os.Exit(1)
		}
		// Build the SAME toolset dependencies the inline API agent wires so a DURABLE run advertises an
		// IDENTICAL tool set (#161 parity). Before this, the worker enabled only planning + finding
		// proposals, so an agent driven durably saw a strictly smaller toolset than the same session run
		// inline. Findings/hypotheses (exploitation) + reachability (scan-result store) are always on;
		// judgments + writeup drafts mirror their feature flags — matching the API exactly. All are
		// PROPOSE-only here: a distinct human confirms/verifies out of band via the API (PermReview).
		exploitSvc, eerr := exploitationuc.NewService(findingRepo, evidenceService, auditLog, clock, ids)
		if eerr != nil {
			log.Error("exploitation service init failed", "err", eerr)
			os.Exit(1)
		}
		toolset := agenttools.AgentToolset{
			Findings:     exploitSvc,
			Hypotheses:   exploitSvc,
			Reachability: postgres.NewScanResultStore(pool),
		}
		if cfg.JudgmentsEnabled {
			judgmentSvc, jerr := analysisuc.NewService(postgres.NewJudgmentRepository(pool), evidenceService, auditLog, clock, ids)
			if jerr != nil {
				log.Error("analysis (judgment) service init failed", "err", jerr)
				os.Exit(1)
			}
			toolset.Judgments = judgmentSvc
		}
		if cfg.WriteupDraftsEnabled {
			writeupSvc, werr := writeupdraftuc.NewService(postgres.NewWriteupDraftRepository(pool), auditLog, clock, ids)
			if werr != nil {
				log.Error("writeup-draft service init failed", "err", werr)
				os.Exit(1)
			}
			toolset.WriteupDrafts = writeupSvc
		}
		// The incident read tool is not behind a feature flag on either side: the API wires it from the
		// same always-present event-sourced store. Building it here keeps the durable catalog identical
		// to the inline one, which is the whole point of this block.
		incidentSvc, inerr := incidentuc.NewService(postgres.NewIncidentEventRepository(pool))
		if inerr != nil {
			log.Error("incident read service init failed", "err", inerr)
			os.Exit(1)
		}
		toolset.Incidents = incidentSvc
		if terr := agentCatalog.EnableAgentToolset(toolset); terr != nil {
			log.Error("agent toolset wiring failed (durable/inline parity)", "err", terr)
			os.Exit(1)
		}
		agentExec, xerr := orchestrator.NewReconExecutor(agentReconSvc, evidenceService, clock, 500*time.Millisecond, cfg.ReconTimeout+time.Minute)
		if xerr != nil {
			log.Error("agent executor init failed", "err", xerr)
			os.Exit(1)
		}
		orch, oerr := orchestrator.New(llm, agentCatalog, agentGate, agentExec, evidenceService, agentSessionStore, approvalStore, auditLog, clock, ids,
			orchestrator.Config{Model: cfg.LLMModel, ProviderBase: cfg.LLMBaseURL, MaxSteps: cfg.AgentMaxSteps, TokenBudget: cfg.AgentTokenBudget, MaxDuration: cfg.AgentMaxDuration, MaxParallel: cfg.AgentMaxParallel})
		if oerr != nil {
			log.Error("orchestrator init failed", "err", oerr)
			os.Exit(1)
		}
		orch.SetRunLock(postgres.NewRunLock(pool))                   // advisory session lock (cannot expire mid-loop)
		orch.SetPlanStore(planStore)                                 // drive a proposed plan DAG (node-CAS idempotency)
		orch.SetDecisionStore(decisionStore)                         // structured decision-log projection
		handlers[orchestrator.JobKind] = agentJobHandler{orch: orch} // Handle + OnDeadLetter (finalize the session)

		// Re-drive sessions stranded by a crash; sweep approval timeouts (fail-closed) + resume.
		reconciler, rerr := orchestrator.NewReconciler(agentSessionStore, queue, clock, cfg.AgentMaxDuration+5*time.Minute, log)
		if rerr != nil {
			log.Error("reconciler init failed", "err", rerr)
			os.Exit(1)
		}
		if ownsControlWork {
			// topology: id=loop:agent-session-reconciler
			maintenanceTasks = append(maintenanceTasks, func(ctx context.Context) { reconciler.Run(ctx, 5*time.Minute) })
			// topology: id=loop:approval-sweeper
			maintenanceTasks = append(maintenanceTasks, func(ctx context.Context) { approvalSvc.RunSweeper(ctx, cfg.ApprovalSweepInterval) })
		}
		if cfg.AgentMaxDuration+time.Minute > visibility {
			visibility = cfg.AgentMaxDuration + time.Minute
		}
		log.Info("AI agent worker handler ENABLED (durable)", "model", cfg.LLMModel)
	}

	// Deployment-global recovery work is leader-gated. Queue claim loops are deliberately
	// not leader-gated: every worker must claim and execute durable jobs.
	if ownsControlWork {
		// topology: id=loop:sca-stale-scan-sweeper
		maintenanceTasks = append(maintenanceTasks, staleSweepTask("sca stale-scan", cfg.ScanTimeout+5*time.Minute, scaService.SweepStaleScans, log))
		// topology: id=loop:recon-stale-run-sweeper
		maintenanceTasks = append(maintenanceTasks, staleSweepTask("recon stale-run", cfg.ReconTimeout+5*time.Minute, reconService.SweepStaleRuns, log))
	}

	// The launch gate (#1559 section 5, AC14) runs after composition and before any claim loop for both
	// roles that reach this point, execution and all. Data-only roles returned above and never reach it.
	gateErr := runLaunchGate(ctx, cfg, broker, launchReady, telemetry, log)
	if ctx.Err() != nil {
		// SIGTERM arrived while the gate ran; its checks failed because they were cancelled.
		log.Info("worker stopped during its launch gate; claimed nothing")
		return
	}
	if gateErr != nil {
		log.Error("worker failed its launch gate; refusing to claim work", "err", gateErr)
		os.Exit(exitLaunchGateFailed)
	}
	limits := workerSandboxLimits(cfg, sb, scaSandbox)

	if cfg.WorkerProfile == config.WorkerProfileExecution {
		// The execution role (#1559): only the kinds that run a tool, and no lease. SIEM export below is
		// control work, so the role returns here with the handlers composed above; assertClaimSet
		// refuses a handler outside the execution set or any singleton that was registered.
		if err := assertClaimSet(cfg, handlers, maintenanceTasks); err != nil {
			log.Error("execution worker claim set is wrong", "err", err)
			os.Exit(1)
		}
		handlers = withholdUnenforcedRunnerKinds(handlers, limits, log)
		runWorkerRuntime(shutdown, cfg, queue, handlers, maintenanceTasks, ownsSingletons(cfg), leaderStore, auditLog, clock, ids, visibility, telemetry, log)
		return
	}

	if siemErr := startSIEMExport(ctx, cfg, pool, vaultCipher, auditLog, clock, ids, telemetry.registry, log); siemErr != nil {
		log.Error("siem export init failed", "err", siemErr)
		os.Exit(1)
	}

	if err := assertClaimSet(cfg, handlers, maintenanceTasks); err != nil {
		log.Error("worker claim set is wrong", "err", err)
		os.Exit(1)
	}
	handlers = withholdUnenforcedRunnerKinds(handlers, limits, log)
	runWorkerRuntime(shutdown, cfg, queue, handlers, maintenanceTasks, ownsSingletons(cfg), leaderStore, auditLog, clock, ids, visibility, telemetry, log)
}

const (
	workerSandboxReadyWait     = 60 * time.Second
	workerSandboxReadyInterval = 250 * time.Millisecond
)

// newWorkerSandbox builds the worker's sandbox runner, retrying until cgroup limits are enforced
// like the launch gate does. If the readiness window closes without limits, it still returns the
// probe-validated runner so the caller can log the absence and withhold execution work that needs
// those limits. A permanently unusable sandbox still fails startup through NewRunner.
func newWorkerSandbox(ctx context.Context, cfg config.Config, log *slog.Logger) (*sandbox.Runner, error) {
	readyCtx, cancel := context.WithTimeout(ctx, workerSandboxReadyWait)
	defer cancel()
	sb, err := sandbox.NewRunnerReady(readyCtx, cfg.ReconTimeout, cfg.ReconMaxOutput, cfg.SandboxMemMax, cfg.SandboxPidsMax, workerSandboxReadyInterval)
	if err == nil {
		return sb, nil
	}
	sb, fallbackErr := sandbox.NewRunner(cfg.ReconTimeout, cfg.ReconMaxOutput, cfg.SandboxMemMax, cfg.SandboxPidsMax)
	if fallbackErr != nil {
		return nil, fallbackErr
	}
	if log != nil {
		log.Warn("worker sandbox cgroup resource limits are NOT enforced; work that needs the sandbox will not be claimed", "err", err)
	}
	return sb, nil
}

// configureWorkerJudgmentScanners is the worker's production configuration gate.
// The binding benchmark calls this same function with an in-memory judgment store.
func configureWorkerJudgmentScanners(scaService *scauc.Service, cfg config.Config, sb *sandbox.Runner, newJudgmentService func() (*analysisuc.Service, error), auditLog ports.AuditLogger, clock ports.Clock, log *slog.Logger) error {
	// Record what was selected before deciding what can be built, so a selection the worker cannot satisfy
	// reaches the engine outcome as unavailable rather than disappearing into not_selected.
	scacompose.RecordSemanticSelection(scaService, cfg)
	if !(cfg.PythonTaintEnabled || cfg.JsTaintEnabled || cfg.JavaTaintEnabled || cfg.JVMReachabilityEnabled || cfg.GoBinaryReachabilityEnabled) || !cfg.JudgmentsEnabled {
		return nil
	}
	if newJudgmentService == nil {
		return fmt.Errorf("%w: worker judgment service factory is required", shared.ErrValidation)
	}
	scaJudgmentSvc, err := newJudgmentService()
	if err != nil {
		return fmt.Errorf("worker SCA judgment service init: %w", err)
	}
	if err := scacompose.ConfigureJudgmentScanners(scaService, cfg, sb, scaJudgmentSvc, auditLog, clock, log); err != nil {
		return fmt.Errorf("worker SCA judgment scanners: %w", err)
	}
	if !cfg.GoBinaryReachabilityEnabled {
		return nil
	}
	if err := installGoBinaryReachability(scaService, scaJudgmentSvc, auditLog, clock); err != nil {
		return fmt.Errorf("worker go-binary reachability coordinator: %w", err)
	}
	log.Info("worker Go-binary affected-symbol reachability ENABLED (raise-only, PCLNTAB calls from main.main)")
	return nil
}

// installGoBinaryReachability wires the worker scan pipeline to the raise-only Go-binary proof coordinator.
func installGoBinaryReachability(scaService *scauc.Service, judgmentSvc *analysisuc.Service, auditLog ports.AuditLogger, clock ports.Clock) error {
	if scaService == nil {
		return fmt.Errorf("%w: Go-binary reachability requires an SCA service", shared.ErrValidation)
	}
	coord, err := reachproof.NewCoordinatorForLanguage(gobinreach.NewEntryCallAnalyzer(), judgmentSvc, auditLog, clock, judgment.Tier2, reachproof.LanguageGoBinary)
	if err != nil {
		return err
	}
	scaService.SetGoBinaryReachability(coord.WithRaiseOnly())
	return nil
}

func runWorkerRuntime(
	shutdown *processStop,
	cfg config.Config,
	queue ports.JobQueue,
	handlers map[string]worker.Handler,
	maintenanceTasks []func(context.Context),
	campaign bool,
	leaderStore ports.LeaderStore,
	auditLog ports.AuditLogger,
	clock ports.Clock,
	ids ports.IDGenerator,
	visibility time.Duration,
	telemetry workerTelemetry,
	log *slog.Logger,
) {
	if !campaign && len(maintenanceTasks) > 0 {
		// A role that owns no singleton must not have composed any; this is the runtime twin of
		// assertClaimSet, so a maintenance task registered on the wrong tier fails closed here too.
		log.Error("worker role owns no singleton but was given maintenance tasks", "profile", cfg.WorkerProfile, "tasks", len(maintenanceTasks))
		os.Exit(1)
	}
	ctx := shutdown.Context()
	// singletonsStopped closes once the supervised singleton group has stopped on shutdown.
	var singletonsStopped <-chan struct{}
	if cfg.LeaderElectionEnabled && campaign {
		resource := workerMaintenanceResource(cfg)
		// Validate everything before campaigning: exiting after the elector won would hold the lease for
		// a term without anyone running the singletons.
		if err := cfg.ValidateLeaderStopBound(); err != nil {
			log.Error("worker singleton stop bound invalid", "err", err)
			os.Exit(1)
		}
		elector, err := leaderuc.NewElector(leaderStore, auditLog, clock, resource, ids.NewID().String(), cfg.LeaderTerm, cfg.LeaderRenew)
		if err != nil {
			log.Error("worker leader election configuration invalid", "err", err)
			os.Exit(1)
		}
		tasks := make([]leaderuc.Task, 0, len(maintenanceTasks))
		for index, task := range maintenanceTasks {
			tasks = append(tasks, leaderuc.Task{Name: fmt.Sprintf("maintenance-%d", index+1), Run: task})
		}
		supervisor, err := leaderuc.NewSupervisor(elector, tasks, cfg.LeaderStopBound, config.LeaderPoll, func(err error) {
			// The group may still be mutating; the next leader must not run beside it.
			log.Error("worker singleton group did not stop; exiting", "err", err)
			os.Exit(1)
		}, log)
		if err != nil {
			log.Error("worker singleton supervisor configuration invalid", "err", err)
			os.Exit(1)
		}
		supervisor.SetObserver(telemetry.singletonObserver())
		singletonsStopped = superviseSingletons(ctx, elector, supervisor, cfg.LeaderSafetyMargin(), otherOwnerGate(cfg, leaderStore, clock, log))
		log.Info("worker maintenance leader election ENABLED", "resource", resource, "term", cfg.LeaderTerm, "renew", cfg.LeaderRenew, "stop_bound", cfg.LeaderStopBound)
	} else if len(maintenanceTasks) > 0 {
		// Without election every replica runs the tasks; it still runs them only while the other owner's
		// lease is free, as a campaigning worker does, so a legacy rollback without election cannot overlap a
		// control leader either.
		gate := otherOwnerGate(cfg, leaderStore, clock, log)
		if gate != nil {
			stopBound := cfg.LeaderStopBound
			if stopBound <= 0 {
				stopBound = 5 * time.Second
			}
			// A task still running after the bound would run beside the other owner, as a supervised group
			// that outlives its bound would.
			if err := gate.SetStopBound(stopBound, func() {
				log.Error("worker singleton tasks did not stop after the other owner took over; exiting", "bound", stopBound)
				os.Exit(1)
			}); err != nil {
				log.Error("worker owner gate configuration invalid", "err", err)
				os.Exit(1)
			}
		}
		// topology: exempt=owner gate for the unelected singleton tasks; it launches them and runs none itself
		go runAsOwner(ctx, gate, func(owned context.Context) {
			runUnelectedSingletons(owned, ctx, maintenanceTasks)
		})
	}

	// The shutdown context is the stop-claim context: SIGTERM stops claims at once, and each in-flight
	// run drains for up to SYNAPSE_WORKER_DRAIN_TIMEOUT before it is cancelled (#1559 section 5).
	if len(handlers) == 0 {
		log.Warn("worker has no claimable kinds; claiming nothing")
		<-ctx.Done()
		return
	}
	loopConfig := workerLoopConfig(cfg, visibility)
	// One observer for every claim loop: its series are resolved once for this role's handler set.
	loopConfig.Observer = telemetry.claimObserver(handlers)
	telemetry.setReady()
	stopped := runClaimLoops(shutdown, cfg.WorkerConcurrency, func(ctx context.Context, loop int) error {
		return worker.New(queue, handlers, loopConfig, log.With("loop", loop+1)).Run(ctx)
	}, log)
	if !stopped {
		log.Error("claim loops did not stop before the shutdown deadline; exiting")
		os.Exit(1)
	}
	if singletonsStopped != nil && !waitUntil(singletonsStopped, shutdown.Deadline()) {
		log.Error("singleton group did not stop before the shutdown deadline; exiting")
		os.Exit(1)
	}
	log.Info("synapse-worker stopped", "loops", cfg.WorkerConcurrency)
}

// workerLoopConfig builds one claim loop's configuration. The drain and cleanup bounds come from
// SYNAPSE_WORKER_DRAIN_TIMEOUT and SYNAPSE_WORKER_CLEANUP_TIMEOUT. StopTimeout is the process's
// shutdown budget, so a draining claim's lease ends when the process does.
func workerLoopConfig(cfg config.Config, visibility time.Duration) worker.Config {
	return worker.Config{
		Visibility:     visibility,
		MaxAttempts:    3,
		DrainTimeout:   cfg.WorkerDrainTimeout,
		CleanupTimeout: cfg.WorkerCleanupTimeout,
		StopTimeout:    config.WorkerStopTimeout - config.WorkerStopMargin,
	}
}

// scaSLAAssessorWiring keeps the composition boundary narrow: SCA only needs the
// finding-facing SLA assessment port, while the concrete service remains owned by
// the SLA use case.
type scaSLAAssessorWiring interface {
	SetSLAAssessor(ports.FindingSLAAssessor)
}

func configureWorkerSCASLAAssessor(cfg config.Config, target scaSLAAssessorWiring, store ports.SLAStore, clock ports.Clock, ids ports.IDGenerator) error {
	if !cfg.SLAEnabled {
		return nil
	}
	assessor, err := slauc.NewService(store, clock, ids)
	if err != nil {
		return err
	}
	target.SetSLAAssessor(assessor)
	return nil
}

// mustVaultCipher builds the vault cipher from the master key (ephemeral in dev), exiting
// on failure. Mirrors the API so secrets sealed by one resolve in the other – INCLUDING the
// production fail-closed guard: without a configured key the worker would seal/resolve under a
// per-process ephemeral key that diverges from the API's, so every credentialed recon run
// breaks. Fail closed in production rather than fail open to an ephemeral key.
type egressReadinessWaiter interface {
	WaitReady(context.Context, time.Duration) error
}

func waitForEgressBroker(ctx context.Context, broker egressReadinessWaiter) error {
	probeCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	return broker.WaitReady(probeCtx, 100*time.Millisecond)
}

func mustVaultCipher(cfg config.Config, log *slog.Logger) *vault.Cipher {
	var key []byte
	if cfg.VaultMasterKey != "" {
		k, err := vault.DecodeKey(cfg.VaultMasterKey)
		if err != nil {
			log.Error("vault master key invalid", "err", err) // never log the key itself
			os.Exit(1)
		}
		key = k
	} else {
		if cfg.IsProduction() {
			log.Error("SYNAPSE_VAULT_MASTER_KEY is required in production (durable credential encryption shared with the API)")
			os.Exit(1)
		}
		key = make([]byte, 32)
		if _, err := rand.Read(key); err != nil {
			log.Error("vault ephemeral key generation failed", "err", err)
			os.Exit(1)
		}
		log.Warn("credential vault key is ephemeral – set SYNAPSE_VAULT_MASTER_KEY; stored secrets will not survive restart")
	}
	c, err := vault.NewCipher(key)
	if err != nil {
		log.Error("vault cipher init failed", "err", err)
		os.Exit(1)
	}
	return c
}

// scaJobHandler binds the SCA service to the worker's Handler + DeadLetterer interfaces:
// running a scan job is RunScanJob; dead-lettering one finalizes the backing ScanJob to a
// terminal failed state (parity with recon + agent), so a stranded scan is operator-visible
// rather than stuck non-terminal with no result.
type scaJobHandler struct{ svc *scauc.Service }

type notificationJobHandler struct{ svc *notificationuc.Service }

type personalMailJobHandler struct{ svc *inbox.Service }

func (h personalMailJobHandler) Handle(ctx context.Context, job ports.QueuedJob) error {
	return h.svc.HandleJob(ctx, job)
}

type contactVerificationJobHandler struct{ svc *usercontacts.Service }

func (h contactVerificationJobHandler) Handle(ctx context.Context, job ports.QueuedJob) error {
	return h.svc.HandleJob(ctx, job)
}

func (h contactVerificationJobHandler) OnDeadLetter(ctx context.Context, job ports.QueuedJob, _ error) error {
	return h.svc.OnDeadLetter(ctx, job)
}

func (h notificationJobHandler) Handle(ctx context.Context, job ports.QueuedJob) error {
	return h.svc.HandleJob(ctx, job)
}

func (h notificationJobHandler) OnDeadLetter(ctx context.Context, job ports.QueuedJob, cause error) error {
	return h.svc.OnDeadLetter(ctx, job, cause)
}

func (h scaJobHandler) Handle(ctx context.Context, job ports.QueuedJob) error {
	return h.svc.RunScanJob(ctx, job.Payload)
}

func (h scaJobHandler) OnDeadLetter(ctx context.Context, job ports.QueuedJob, cause error) error {
	return h.svc.FailStrandedScanJob(ctx, job.Payload, cause)
}

// reconJobHandler binds the recon service to the worker's Handler + DeadLetterer interfaces:
// running a recon job is RunJob; dead-lettering one finalizes the backing run so it is not left
// stranded with no terminal record (there is no stale-run reclaim sweep).
type reconJobHandler struct{ svc *reconuc.Service }

func (h reconJobHandler) Handle(ctx context.Context, job ports.QueuedJob) error {
	return h.svc.RunJob(ctx, job.Payload)
}

func (h reconJobHandler) OnDeadLetter(ctx context.Context, job ports.QueuedJob, cause error) error {
	return h.svc.FailStrandedJob(ctx, job.Payload, cause)
}

// agentJobHandler binds the orchestrator to the worker's Handler + DeadLetterer interfaces:
// running an agent job is RunJob; dead-lettering one finalizes the backing session, so the
// reconciler stops re-driving it (closes the dead-letter → re-drive livelock).
// dastRunJobHandler binds durable DAST verification execution and dead-letter finalization.
type dastRunJobHandler struct{ svc *dastrunuc.Service }

func (h dastRunJobHandler) Handle(ctx context.Context, job ports.QueuedJob) error {
	return h.svc.RunJob(ctx, job.Payload)
}

func (h dastRunJobHandler) OnDeadLetter(ctx context.Context, job ports.QueuedJob, cause error) error {
	return h.svc.FailStrandedJob(ctx, job.Payload, cause)
}

// cspmJobHandler binds durable CSPM execution and dead-letter finalization.
type cspmJobHandler struct{ svc *cspm.Service }

type vulnerabilitySyncJobHandler struct{ svc *vulnerabilitymonitor.Service }

type integrationJobHandler struct{ svc *integrationuc.Service }

func (handler integrationJobHandler) Handle(ctx context.Context, job ports.QueuedJob) error {
	return handler.svc.HandleJob(ctx, job.ID, job.Payload)
}

func (handler integrationJobHandler) OnDeadLetter(ctx context.Context, job ports.QueuedJob, _ error) error {
	return handler.svc.OnDeadLetter(ctx, job.Payload)
}

type assessmentComparisonJobHandler struct{ svc *comparisonuc.Service }

type assessmentClosureReportJobHandler struct{ svc *cycleuc.ClosureReportService }

func (handler assessmentClosureReportJobHandler) Handle(ctx context.Context, job ports.QueuedJob) error {
	return handler.svc.HandleJob(ctx, job)
}

func (handler assessmentComparisonJobHandler) Handle(ctx context.Context, job ports.QueuedJob) error {
	return handler.svc.HandleJob(ctx, job.Payload)
}

func (handler assessmentComparisonJobHandler) OnDeadLetter(ctx context.Context, job ports.QueuedJob, _ error) error {
	return handler.svc.OnDeadLetter(ctx, job.Payload)
}

type vulnerabilityReconcileJobHandler struct {
	svc *vulnerabilityreconciliation.Service
}

func (h vulnerabilityReconcileJobHandler) Handle(ctx context.Context, job ports.QueuedJob) error {
	_, err := h.svc.ExecuteJob(ctx, job.ID)
	return err
}

func (h vulnerabilityReconcileJobHandler) OnDeadLetter(ctx context.Context, job ports.QueuedJob, cause error) error {
	return h.svc.FailJob(ctx, job.ID, cause)
}

func (h vulnerabilitySyncJobHandler) Handle(ctx context.Context, job ports.QueuedJob) error {
	_, err := h.svc.ExecuteJob(ctx, job.ID)
	return err
}

func (h vulnerabilitySyncJobHandler) OnDeadLetter(ctx context.Context, job ports.QueuedJob, cause error) error {
	return h.svc.FailJob(ctx, job.ID, cause)
}

func (h cspmJobHandler) Handle(ctx context.Context, job ports.QueuedJob) error {
	return h.svc.RunJob(ctx, job.Payload)
}

func (h cspmJobHandler) OnDeadLetter(ctx context.Context, job ports.QueuedJob, cause error) error {
	return h.svc.FailStrandedJob(ctx, job.Payload, cause)
}

type agentJobHandler struct{ orch *orchestrator.Orchestrator }

func (h agentJobHandler) Handle(ctx context.Context, job ports.QueuedJob) error {
	return h.orch.RunJob(ctx, job.Payload)
}

func (h agentJobHandler) OnDeadLetter(ctx context.Context, job ports.QueuedJob, cause error) error {
	return h.orch.FailStrandedJob(ctx, job.Payload, cause)
}

// newNotificationRepository returns a notification store that projects every event it publishes
// through the event builders (#1344): the delivery service publishes pause notices and the source
// publishes captured events.
func newNotificationRepository(pool *pgxpool.Pool) *postgres.NotificationRepository {
	repo := postgres.NewNotificationRepository(pool)
	repo.SetEventProjector(notificationuc.NewEventBuilders())
	return repo
}

// superviseSingletons runs the elector and the supervisor for one maintenance lease and returns a channel
// that closes once the group has stopped and the lease is resigned. The group stops the safety margin
// before the lease, as last renewed, can lapse. The elector runs on its own context and is cancelled only
// after the supervisor has returned: it resigns on cancel, and a lease resigned while a slow task is still
// stopping would let the next leader run beside it.
//
// gate, when set, holds both back while another singleton owner's lease is held (see otherOwnerGate). The
// elector campaigns only once the gate opens. When the gate closes, the supervisor stops the group within
// its stop bound, the elector then resigns, and both wait for the gate to open again, so the two owners
// do not keep running side by side.
func superviseSingletons(ctx context.Context, elector *leaderuc.Elector, supervisor *leaderuc.Supervisor, margin time.Duration, gate *leaderuc.LeaseGate) <-chan struct{} {
	elector.SetSafetyMargin(margin)
	stopped := make(chan struct{})
	// topology: exempt=singleton supervisor; starts and stops the group the leader owns
	go func() {
		defer close(stopped)
		runAsOwner(ctx, gate, func(ctx context.Context) {
			electorCtx, stopElector := context.WithCancel(context.WithoutCancel(ctx))
			electorStopped := make(chan struct{})
			// topology: exempt=leader elector; the lease, not an owner
			go func() {
				defer close(electorStopped)
				elector.Run(electorCtx)
			}()
			supervisor.Run(ctx)
			stopElector()
			<-electorStopped // the lease is resigned only now
		})
	}()
	return stopped
}

// runAsOwner runs run while gate is open, as leaderuc.LeaseGate.Hold does, with the gate's checks running
// beside it until run is done for good. Without a gate it runs run once.
func runAsOwner(ctx context.Context, gate *leaderuc.LeaseGate, run func(context.Context)) {
	if gate == nil {
		run(ctx)
		return
	}
	watchCtx, stopWatch := context.WithCancel(ctx)
	defer stopWatch()
	// topology: exempt=reads the other owner's leases for the gate; it runs no work itself
	go gate.Run(watchCtx)
	gate.Hold(ctx, run)
}

// runUnelectedSingletons starts every task on ctx and returns once ctx ends. When ctx ends because the
// owner gate closed while the process keeps running, it returns only after every task has, so the gate
// neither restarts them beside their previous copies nor lets them run past its stop bound (the gate exits
// the process then). On shutdown it does not wait, as before.
func runUnelectedSingletons(ctx, shutdown context.Context, singletons []func(context.Context)) {
	var wait sync.WaitGroup
	for _, task := range singletons {
		wait.Add(1)
		// topology: exempt=launches the singleton tasks the leader owns; each task carries its own marker
		go func() {
			defer wait.Done()
			task(ctx)
		}()
	}
	<-ctx.Done()
	if shutdown.Err() != nil {
		return
	}
	wait.Wait()
}

// legacyOwnerLeases are the leases of every owner the control owner replaces: the API's elector, the
// worker profiles that ran the same singletons, and the control worker's own lease under the legacy owner.
func legacyOwnerLeases(cfg config.Config) []string {
	legacy := cfg
	legacy.SingletonOwner = config.SingletonOwnerLegacy
	return []string{
		cfg.LeaderResource,
		cfg.LeaderResource + "-worker-maintenance",
		cfg.LeaderResource + "-worker-integrations-maintenance",
		cfg.LeaderResource + "-worker-lifecycle-maintenance",
		notificationMaintenanceResource(cfg),
		legacy.ControlMaintenanceResource(),
	}
}

// otherOwnerGate returns the gate that keeps a worker's singletons exclusive of the other singleton
// owner's for as long as they run (#1559 section 4: verify old tasks and leases have ended before enabling
// the new owner). A control worker under SYNAPSE_SINGLETON_OWNER=control watches every legacy owner's
// lease. A worker under the legacy owner watches the control owner's lease, so a rollback from control to
// legacy is safe in either rollout order too. The gate opens after two consecutive checks one lease term
// apart find the leases free, which a standby's takeover gap of one renew interval cannot satisfy, and
// closes when one is held again. Any other worker, or a store without a lease reader, gets nil and runs
// without a gate.
func otherOwnerGate(cfg config.Config, store ports.LeaderStore, clock ports.Clock, log *slog.Logger) *leaderuc.LeaseGate {
	reader, ok := store.(ports.LeaderLeaseReader)
	if !ok {
		return nil
	}
	var (
		leases           []string
		waiting, yielded func(held []string)
	)
	switch {
	case cfg.SingletonOwner == config.SingletonOwnerControl && cfg.WorkerProfile == config.WorkerProfileControl:
		leases = legacyOwnerLeases(cfg)
		waiting = func(held []string) {
			log.Warn("waiting for legacy singleton owners to stop before campaigning", "held", held)
		}
		yielded = func(held []string) {
			log.Error("a legacy singleton owner took its lease; stopping the worker singletons until it stops", "held", held)
		}
	case cfg.SingletonOwner == config.SingletonOwnerLegacy:
		leases = []string{cfg.ControlOwnerResource()}
		waiting = func(held []string) {
			log.Warn("waiting for the control singleton owner to stop before campaigning", "held", held)
		}
		yielded = func(held []string) {
			log.Error("the control singleton owner took its lease; stopping the worker singletons until it stops", "held", held)
		}
	default:
		return nil
	}
	gate, err := leaderuc.NewLeaseGate(reader, clock, leases, cfg.OwnerWaitInterval(), waiting, yielded)
	if err != nil {
		// The leases are fixed names and the interval is positive, so this does not fail; a worker without
		// its gate must not run its singletons.
		log.Error("worker owner gate configuration invalid", "err", err)
		os.Exit(1)
	}
	return gate
}

// setupDatabase is one attempt at the worker's database startup: migrations when auto-migrate is on,
// the pool, the migration check when it is off, and the RLS role check. It closes the pool on failure.
func setupDatabase(ctx context.Context, cfg config.Config, log *slog.Logger) (*pgxpool.Pool, error) {
	if cfg.DBAutoMigrate {
		migrationStarted := time.Now()
		if err := postgres.MigrateLocked(ctx, cfg.MigrationDSN()); err != nil {
			return nil, fmt.Errorf("db migrate: %w", err)
		}
		log.Info("db migrations complete", "duration", time.Since(migrationStarted))
	}
	pool, err := postgres.ConnectPool(ctx, cfg.DBDSN, postgres.PoolConfig{
		MaxConns: int32(cfg.DBMaxConns), MinConns: int32(cfg.DBMinConns),
		MaxConnLifetime: cfg.DBMaxConnLifetime, MaxConnIdleTime: cfg.DBMaxConnIdleTime,
		SIEMCaptureEnabled: &cfg.SIEMEnabled,
	})
	if err != nil {
		return nil, fmt.Errorf("db connect: %w", withoutDSN(err))
	}
	if !cfg.DBAutoMigrate {
		if err := postgres.CheckMigrationsReady(ctx, pool); err != nil {
			pool.Close()
			return nil, fmt.Errorf("database migrations are not current: %w", err)
		}
	}
	if err := postgres.CheckRLSRuntimeRole(ctx, pool); err != nil {
		pool.Close()
		return nil, fmt.Errorf("the worker DB role cannot enforce row level security: %w", err)
	}
	return pool, nil
}
