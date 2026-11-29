// Package detectioncompose builds the detection ledger, its reconciliation runner and the incident
// correlation the ledger feeds, for the API and the control worker alike (#1559 section 4). The API keeps
// its startup barrier; under SYNAPSE_SINGLETON_OWNER=control the control worker's leader runs the periodic
// repair from the same graph, so a detection completed by repair is correlated, alerted and risk-scored
// exactly as one completed in the API.
package detectioncompose

import (
	"context"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/alerting"
	"github.com/KKloudTarus/synapse-ce/internal/domain/correlation"
	"github.com/KKloudTarus/synapse-ce/internal/domain/riskassessment"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	alertwebhook "github.com/KKloudTarus/synapse-ce/internal/infrastructure/alertsink/webhook"
	"github.com/KKloudTarus/synapse-ce/internal/platform/config"
	alertinguc "github.com/KKloudTarus/synapse-ce/internal/usecase/alerting"
	evidenceuc "github.com/KKloudTarus/synapse-ce/internal/usecase/evidence"
	baselineuc "github.com/KKloudTarus/synapse-ce/internal/usecase/fleet/baselineuc"
	behaviorbaseline "github.com/KKloudTarus/synapse-ce/internal/usecase/fleet/behaviorbaseline"
	correlationuc "github.com/KKloudTarus/synapse-ce/internal/usecase/fleet/correlationuc"
	detectledger "github.com/KKloudTarus/synapse-ce/internal/usecase/fleet/detectledger"
	exposurereader "github.com/KKloudTarus/synapse-ce/internal/usecase/fleet/exposurereader"
	exposureuc "github.com/KKloudTarus/synapse-ce/internal/usecase/fleet/exposureuc"
	legalholduc "github.com/KKloudTarus/synapse-ce/internal/usecase/fleet/legalholduc"
	riskscorebridge "github.com/KKloudTarus/synapse-ce/internal/usecase/fleet/riskscorebridge"
	riskscoreuc "github.com/KKloudTarus/synapse-ce/internal/usecase/fleet/riskscoreuc"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

// Alerts builds the legacy operator alert webhook, or returns nil when SYNAPSE_ALERT_WEBHOOK_URL is unset.
func Alerts(cfg config.Config, audit ports.AuditLogger, clock ports.Clock, ids ports.IDGenerator, log *slog.Logger) (*alertinguc.Service, error) {
	if cfg.AlertWebhookURL == "" {
		return nil, nil
	}
	alertinguc.WarnLegacyWebhookDeprecated(log, true)
	rule := alerting.Rule{MinSeverity: shared.Severity(strings.ToLower(strings.TrimSpace(cfg.AlertMinSeverity)))}
	sink, err := alertwebhook.New(cfg.AlertWebhookURL, cfg.AlertWebhookSecret, 10*time.Second, cfg.AlertWebhookAllowPrivate, cfg.AlertWebhookAllowUnsigned)
	if err != nil {
		return nil, fmt.Errorf("alert webhook (SYNAPSE_ALERT_WEBHOOK_URL / SYNAPSE_ALERT_WEBHOOK_SECRET): %w", err)
	}
	svc, err := alertinguc.NewService([]ports.AlertSink{sink}, rule, audit, clock, ids)
	if err != nil {
		return nil, fmt.Errorf("alerting (SYNAPSE_ALERT_MIN_SEVERITY): %w", err)
	}
	return svc, nil
}

// Behavior builds the behavioral baseline producer (#594 D). detections folds the host's recent
// per-class detection rate into the baseline when the store implements behaviorbaseline.DetectionRates.
func Behavior(baselines ports.BaselineStore, processes behaviorbaseline.ProcessLister, detections any, audit ports.AuditLogger, clock ports.Clock) (*behaviorbaseline.Service, error) {
	now := func() time.Time { return clock.Now().UTC() }
	baselineSvc, err := baselineuc.NewService(baselines, audit, now, baselineuc.DefaultPolicy())
	if err != nil {
		return nil, fmt.Errorf("behavioral baseline service: %w", err)
	}
	var rates behaviorbaseline.DetectionRates
	if dr, ok := detections.(behaviorbaseline.DetectionRates); ok {
		rates = dr
	}
	svc, err := behaviorbaseline.NewService(baselineSvc, processes, rates, now, 0)
	if err != nil {
		return nil, fmt.Errorf("behavior-baseline producer: %w", err)
	}
	return svc, nil
}

// TriScoreDeps feed the tri-score assembler. Components selects the running-vs-installed exposure reader
// when it implements exposurereader.ComponentLister.
type TriScoreDeps struct {
	Incidents   riskscoreuc.IncidentStore
	Behavior    riskscorebridge.BehaviorProducer
	Coverage    riskscorebridge.CoverageWindowReader
	Memberships exposurereader.MembershipReader
	Contexts    exposurereader.ContextResolver
	Occurrences exposurereader.OccurrenceReader
	Risk        exposurereader.RiskReader
	Processes   exposurereader.ProcessLister
	Components  any
	Audit       ports.AuditLogger
	IDs         ports.IDGenerator
	Clock       ports.Clock
	Log         *slog.Logger
}

// TriScore builds the tri-score assembler (#594 C3/D/X5) that backs the manual reassess route and the
// auto-reassess pass in correlation.
func TriScore(d TriScoreDeps) (*riskscoreuc.Service, error) {
	scorer, err := riskassessment.NewScorer(riskassessment.DefaultPolicy())
	if err != nil {
		return nil, fmt.Errorf("tri-score scorer: %w", err)
	}
	// Exposure (X5, #634): with a component lister the reader marks which vulnerable components are
	// running, so exposure reflects runtime reachability. Without one it records installed-only coverage.
	var reader *exposurereader.Reader
	if components, ok := d.Components.(exposurereader.ComponentLister); ok {
		reader, err = exposurereader.NewReaderWithRuntime(d.Memberships, d.Contexts, d.Occurrences, d.Risk, d.Processes, components)
		d.Log.Info("exposure: running-vs-installed ENABLED (B5 process store + component inventory)")
	} else {
		reader, err = exposurereader.NewReader(d.Memberships, d.Contexts, d.Occurrences, d.Risk)
	}
	if err != nil {
		return nil, fmt.Errorf("exposure reader: %w", err)
	}
	exposure, err := exposureuc.NewService(reader)
	if err != nil {
		return nil, fmt.Errorf("exposure service: %w", err)
	}
	svc, err := riskscoreuc.NewService(
		d.Incidents,
		riskscorebridge.NewExposure(exposure),
		riskscorebridge.NewBehavior(d.Behavior),
		riskscorebridge.NewCoverage(d.Coverage),
		scorer, d.Audit, d.IDs, func() time.Time { return d.Clock.Now().UTC() },
	)
	if err != nil {
		return nil, fmt.Errorf("tri-score assembler: %w", err)
	}
	return svc, nil
}

// CorrelatorDeps feed the incident correlator. Reassessor, Notifier and Transactions are optional.
type CorrelatorDeps struct {
	Detections ports.CorrelationDetectionSource
	Provenance ports.CorrelationProvenanceSource
	Timeline   ports.EndpointTimelineStore
	State      ports.CorrelationStateStore
	Incidents  correlationuc.IncidentRecorder
	// Reassessor auto-scores each created incident; nil when tri-score is off.
	Reassessor *riskscoreuc.Service
	// Notifier sends each created incident to the legacy webhook; nil when it is unset.
	Notifier *alertinguc.Service
	// Transactions commits an incident with its correlation state; nil without PostgreSQL.
	Transactions ports.TenantTransactionRunner
	Audit        ports.AuditLogger
	Clock        ports.Clock
}

// NewCorrelator builds the correlation service (#594 C2/C3) that folds sealed detections into incidents.
func NewCorrelator(cfg config.Config, d CorrelatorDeps) (*correlationuc.Service, error) {
	// A nil *riskscoreuc.Service must not be boxed into the interface.
	var reassessor correlationuc.RiskReassessor
	if d.Reassessor != nil {
		reassessor = d.Reassessor
	}
	corr, err := correlationuc.NewService(d.Detections, d.Provenance, d.Timeline, d.State, d.Incidents, reassessor, correlation.Config{
		Window:                      cfg.FleetCorrelationWindow,
		AllowedLateness:             cfg.FleetCorrelationAllowedLateness,
		MaxPerIncident:              cfg.FleetCorrelationMaxPerIncident,
		PageSize:                    cfg.FleetCorrelationPageSize,
		MaxActiveSessions:           cfg.FleetCorrelationMaxActiveSessions,
		MaxTimelineRefsPerDetection: cfg.FleetCorrelationMaxTimelineRefsPerDetection,
		MaxTimelineRefsPerPage:      cfg.FleetCorrelationMaxTimelineRefsPerPage,
	}, d.Audit, func() time.Time { return d.Clock.Now().UTC() })
	if err != nil {
		return nil, fmt.Errorf("correlation service: %w", err)
	}
	if d.Notifier != nil {
		corr.SetNotifier(d.Notifier)
	}
	if d.Transactions != nil {
		corr.SetTransactionRunner(d.Transactions)
	}
	return corr, nil
}

// Correlator folds an engagement's sealed detections into incidents. *correlationuc.Service satisfies it.
type Correlator interface {
	CorrelateEngagement(ctx context.Context, actor string, engagementID shared.ID) (correlationuc.Result, error)
}

// LedgerDeps feed the detection ledger. Correlator is optional; every other field is required.
type LedgerDeps struct {
	Records    ports.DetectionRecordStore
	Provenance ports.DetectionProvenanceStore
	Telemetry  ports.TelemetryReferenceResolver
	Evidence   *evidenceuc.Service
	Keys       detectledger.AgentKeyResolver
	LegalHolds ports.LegalHoldStore
	Tenants    ports.DetectionReconciliationTenantStore
	// Correlator folds newly sealed or repaired detections into incidents; nil when correlation is off.
	// Pass an untyped nil, never a nil *correlationuc.Service.
	Correlator Correlator
	Audit      ports.IdempotentAuditLogger
	Clock      ports.Clock
	IDs        ports.IDGenerator
	Log        *slog.Logger
}

// Ledger is the composed detection ledger.
type Ledger struct {
	Service    *detectledger.Service
	LegalHolds *legalholduc.Service
	Runner     *detectledger.ReconciliationRunner
}

// NewLedger composes the detection ledger over the evidence chain, with correlation, the legal-hold guard
// and the tenant-scoped reconciliation runner.
func NewLedger(d LedgerDeps) (Ledger, error) {
	if d.Records == nil || d.Provenance == nil || d.Telemetry == nil || d.Evidence == nil || d.Keys == nil ||
		d.LegalHolds == nil || d.Tenants == nil || d.Audit == nil || d.Clock == nil || d.IDs == nil || d.Log == nil {
		return Ledger{}, fmt.Errorf("%w: detection composition is missing a dependency", shared.ErrValidation)
	}
	// SealOnce is idempotent on (engagement, detection id), so a seal-then-crash retry returns the first
	// link. VerifyChainError turns a broken chain into an ErrChainBroken-wrapping error.
	evidence := d.Evidence
	sealOnce := func(ctx context.Context, engagementID shared.ID, kind, idempotencyKey string, content []byte, createdBy string) (shared.ID, error) {
		ev, err := evidence.SealOnce(ctx, engagementID, kind, idempotencyKey, content, createdBy)
		if err != nil {
			return "", err
		}
		return ev.ID, nil
	}
	verifyChain := func(ctx context.Context, engagementID shared.ID) error {
		return evidence.VerifyChainError(ctx, engagementID)
	}
	chain, err := detectledger.NewEvidenceChainBridge(sealOnce, verifyChain)
	if err != nil {
		return Ledger{}, fmt.Errorf("detection evidence chain bridge: %w", err)
	}
	// retention 0 keeps the projection forever; the evidence chain is always permanent.
	svc, err := detectledger.NewServiceWithProvenance(d.Records, d.Provenance, d.Telemetry, chain, d.Keys, d.Audit, d.Clock, d.IDs, 0)
	if err != nil {
		return Ledger{}, fmt.Errorf("detection ledger: %w", err)
	}
	if d.Correlator != nil {
		corr := d.Correlator
		svc.SetCorrelator(func(ctx context.Context, actor string, engagementID shared.ID) (detectledger.CorrelationProgress, error) {
			res, err := corr.CorrelateEngagement(ctx, actor, engagementID)
			return detectledger.CorrelationProgress{Created: len(res.Created), Phase: string(res.Phase), HasMore: res.HasMore}, err
		})
	}
	holds, err := legalholduc.NewService(d.LegalHolds, d.Audit, d.Clock.Now)
	if err != nil {
		return Ledger{}, fmt.Errorf("legal-hold service: %w", err)
	}
	// Retention expiry and erasure both consult the hold before deleting, fail-closed.
	svc.SetLegalHoldChecker(holds)
	runner, err := detectledger.NewReconciliationRunner(d.Tenants, svc, d.Log)
	if err != nil {
		return Ledger{}, fmt.Errorf("detection reconciliation runner: %w", err)
	}
	return Ledger{Service: svc, LegalHolds: holds, Runner: runner}, nil
}
