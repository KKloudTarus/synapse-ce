// Package responsecompose builds the governed response service and its reconciliation runner that the API
// and the control worker share (#1559 section 4). The API keeps its startup barrier, which fails closed
// with live execution on. Under SYNAPSE_SINGLETON_OWNER=control the control worker's leader runs the
// periodic loop from the same graph, and an API with live execution on keeps its own periodic loop too.
package responsecompose

import (
	"crypto/ed25519"
	"encoding/base64"
	"fmt"
	"log/slog"
	"strings"
	"time"

	evdom "github.com/KKloudTarus/synapse-ce/internal/domain/evidence"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/responsefleet"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/approval"
	evidenceuc "github.com/KKloudTarus/synapse-ce/internal/usecase/evidence"
	incidentuc "github.com/KKloudTarus/synapse-ce/internal/usecase/fleet/incidentuc"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/fleetwork"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
	responseuc "github.com/KKloudTarus/synapse-ce/internal/usecase/response"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/safety"
)

// VerifierIdentity is the telemetry verifier principal both binaries compose.
const VerifierIdentity = "control-plane:response-verifier"

// EvidenceKeyID is the fingerprint of the evidence attestation key the response verifier trusts, or
// "invalid" when publicKey is not a base64 Ed25519 public key. Both binaries log it at startup, so an API
// and a control worker that derive different keys from SYNAPSE_EVIDENCE_SIGNING_SEED show it.
func EvidenceKeyID(publicKey string) string {
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(publicKey))
	if err != nil || len(raw) != ed25519.PublicKeySize {
		return "invalid"
	}
	return evdom.KeyFingerprint(ed25519.PublicKey(raw))
}

// Verifications holds accepted signed observations and target evidence receipts.
type Verifications interface {
	ports.ResponseVerificationAuditStore
	ports.ResponseTargetEvidenceReceiptStore
}

// Coverage holds coverage-window revisions with the bounded reader the receipt builder uses.
type Coverage interface {
	ports.CoverageWindowStore
	ports.BoundedCoverageWindowReader
}

// Fleet is the fleet state the live executor reads.
type Fleet struct {
	Agents          ports.FleetAgentStore
	Bindings        ports.TelemetryAssetBindingLister
	Observers       ports.ResponseObserverBindingStore
	AgentStaleAfter time.Duration
}

// Live selects the signed fleet executor. A nil Live selects the no-host simulation executor.
type Live struct {
	Work         *fleetwork.Service
	Signer       ports.ResponseCommandSigner
	CommandTTL   time.Duration
	PollInterval time.Duration
}

// Notifications are the response lifecycle notification producers.
type Notifications struct {
	Transactions ports.TenantTransactionRunner
	Outbox       ports.NotificationOutbox
	Facts        ports.NotificationLifecycleFactsReader
}

// Deps are the stores and services the response service reads and writes.
type Deps struct {
	Gate                *safety.Gate
	Store               ports.ResponseAuditStore
	Verifications       Verifications
	Timeline            ports.EndpointTimelineStore
	Coverage            Coverage
	Evidence            *evidenceuc.Service
	EvidencePublicKey   string
	SigningKeys         ports.AgentSigningKeyStore
	Approvals           *approval.Service
	Audit               ports.IdempotentAuditLogger
	Clock               ports.Clock
	VerificationTimeout time.Duration
	Fleet               Fleet
	// Live is nil unless SYNAPSE_RESPONSE_EXECUTION_ENABLED is on.
	Live *Live
	// OwnAttemptsLog, when set, makes reconciliation act only on attempts this executor journaled
	// (Service.SetReconcileOwnAttemptsOnly). A process that reconciles responses another process admits
	// sets it, because it cannot see that process's executor.
	OwnAttemptsLog *slog.Logger
	// HaltWriter is the narrowly privileged halt-generation writer. Only an operator halt advances the
	// generation, so a process that only reconciles may leave it nil.
	HaltWriter ports.ResponseHaltWriter
	// Notifications is nil when SYNAPSE_NOTIFICATION_ENABLED is off.
	Notifications *Notifications
}

// New composes the response service. A missing dependency is a configuration error.
func New(d Deps) (*responseuc.Service, error) {
	if d.Gate == nil || d.Store == nil || d.Verifications == nil || d.Timeline == nil || d.Coverage == nil ||
		d.Evidence == nil || strings.TrimSpace(d.EvidencePublicKey) == "" || d.SigningKeys == nil || d.Approvals == nil ||
		d.Audit == nil || d.Clock == nil {
		return nil, fmt.Errorf("%w: response composition is missing a dependency", shared.ErrValidation)
	}
	verifier, err := responseuc.NewTelemetryEffectVerifier(VerifierIdentity, d.Verifications, d.Verifications, d.Timeline, d.Coverage, d.Evidence)
	if err != nil {
		return nil, fmt.Errorf("response telemetry verifier: %w", err)
	}
	executor, err := newExecutor(d, verifier)
	if err != nil {
		return nil, err
	}
	service, err := responseuc.NewService(d.Gate, executor, d.Store, d.Audit, d.Clock, verifier, d.Evidence, d.EvidencePublicKey, d.Verifications, d.Verifications, d.SigningKeys)
	if err != nil {
		return nil, fmt.Errorf("governed response service: %w", err)
	}
	if d.HaltWriter != nil {
		if err := service.SetHaltWriter(d.HaltWriter); err != nil {
			return nil, fmt.Errorf("governed response halt writer: %w", err)
		}
	}
	if err := service.SetVerificationTimeout(d.VerificationTimeout); err != nil {
		return nil, fmt.Errorf("governed response verification timeout: %w", err)
	}
	service.SetApprovalDecider(d.Approvals)
	if d.OwnAttemptsLog != nil {
		if err := service.SetReconcileOwnAttemptsOnly(d.OwnAttemptsLog); err != nil {
			return nil, fmt.Errorf("own-attempt reconciliation: %w", err)
		}
	}
	if n := d.Notifications; n != nil {
		if err := service.SetNotifications(n.Transactions, n.Outbox, n.Facts); err != nil {
			return nil, fmt.Errorf("response notification producers: %w", err)
		}
	}
	return service, nil
}

// newExecutor returns the signed fleet executor with its observer dispatcher attached to the verifier, or
// the no-host simulation.
func newExecutor(d Deps, verifier *responseuc.TelemetryEffectVerifier) (responseuc.Executor, error) {
	f := d.Fleet
	if d.Live == nil {
		return responseuc.SimulationExecutor{}, nil
	}
	l := d.Live
	if l.Work == nil || l.Signer == nil || f.Agents == nil || f.Bindings == nil || f.Observers == nil {
		return nil, fmt.Errorf("%w: live response execution needs the fleet work service, the command signer and the fleet stores", shared.ErrValidation)
	}
	executor, err := responsefleet.New(l.Work, f.Agents, f.Bindings, l.Signer, d.Clock, responsefleet.Config{
		CommandTTL: l.CommandTTL, PollInterval: l.PollInterval, AgentStaleAfter: f.AgentStaleAfter,
	})
	if err != nil {
		return nil, fmt.Errorf("fleet response executor: %w", err)
	}
	observers, err := responsefleet.NewObserverDispatcher(l.Work, f.Agents, f.Observers, d.Clock, l.CommandTTL, f.AgentStaleAfter)
	if err != nil {
		return nil, fmt.Errorf("fleet response observer dispatcher: %w", err)
	}
	receipts, err := responsefleet.NewTargetEvidenceReceiptBuilder(f.Bindings, f.Agents, d.Timeline, d.Coverage, d.Verifications, d.Clock, f.AgentStaleAfter)
	if err != nil {
		return nil, fmt.Errorf("response target evidence receipt builder: %w", err)
	}
	observers.SetTargetEvidenceReceiptBuilder(receipts)
	verifier.SetObservationDispatcher(observers)
	return executor, nil
}

// NewRunner binds the response service to the incident log and returns the coordinator and the runner. The
// runner replays halt dispatches, reconciles verifications and audits, then repairs incident links, for
// every tenant.
func NewRunner(service *responseuc.Service, incidents *incidentuc.Service, tenants responseuc.TenantLister, clock ports.Clock, log *slog.Logger) (*responseuc.IncidentCoordinator, *responseuc.ReconciliationRunner, error) {
	if service == nil || incidents == nil || tenants == nil || clock == nil || log == nil {
		return nil, nil, fmt.Errorf("%w: response reconciliation composition is missing a dependency", shared.ErrValidation)
	}
	coordinator, err := responseuc.NewIncidentCoordinator(service, incidents, clock)
	if err != nil {
		return nil, nil, fmt.Errorf("incident response coordinator: %w", err)
	}
	runner, err := responseuc.NewReconciliationRunner(tenants, service, log, coordinator)
	if err != nil {
		return nil, nil, fmt.Errorf("response reconciliation runner: %w", err)
	}
	return coordinator, runner, nil
}
