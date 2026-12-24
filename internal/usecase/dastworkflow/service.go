// Package dastworkflow coordinates the governed DAST verification lifecycle.
//
// It deliberately reuses Synapse's existing approval and safety gate primitives instead of
// inventing a second approval path: propose creates an intrusive, approval-required action; decide
// records a human decision; run re-admits the decided action through safety.Gate and then calls the
// safe dastrunner.
package dastworkflow

import (
	"context"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/KKloudTarus/synapse-ce/internal/domain/agent"
	"github.com/KKloudTarus/synapse-ce/internal/domain/dastprobe"
	"github.com/KKloudTarus/synapse-ce/internal/domain/engagement"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/approval"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/dastrunner"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/evidence"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/safety"
)

type Service struct {
	gate          *safety.Gate
	approvals     *approval.Service
	store         ports.ApprovalStore
	runner        *dastrunner.Service
	clock         ports.Clock
	ids           ports.IDGenerator
	session       scanSession
	helperBin     string
	evidence      *evidence.Service
	ceilings      ScanCeilings
	evaluator     ports.DASTCheckEvaluator
	proofVerifier ports.DASTProofVerifier
	judgments     scanJudgmentProposer
	verifier      scanProofVerifier
	tx            ports.IndependentTenantTransactionRunner
	// activeSession and activeVerifier are nil unless SetActiveChecks ran. Production composition
	// never calls it.
	activeSession  activeScanSession
	activeVerifier ports.DASTActiveProofVerifier
}

func NewService(gate *safety.Gate, approvals *approval.Service, store ports.ApprovalStore, runner *dastrunner.Service, ev *evidence.Service, clock ports.Clock, ids ports.IDGenerator) (*Service, error) {
	if gate == nil || approvals == nil || store == nil || runner == nil || ev == nil || clock == nil || ids == nil {
		return nil, fmt.Errorf("%w: dast workflow requires gate, approvals, store, runner, evidence, clock, and ids", shared.ErrValidation)
	}
	return &Service{gate: gate, approvals: approvals, store: store, runner: runner, evidence: ev, clock: clock, ids: ids}, nil
}

// SetTransactionRunner enables atomic custody: durable verifier runs, and the consumption receipt of
// synchronous probes and scans, commit with the approval they consume.
func (s *Service) SetTransactionRunner(tx ports.TenantTransactionRunner) error {
	independent, ok := tx.(ports.IndependentTenantTransactionRunner)
	if !ok || independent == nil {
		s.tx = nil
		return fmt.Errorf("%w: durable DAST requires an independent tenant transaction", shared.ErrValidation)
	}
	s.tx = independent
	return nil
}

type Proposal struct {
	Action   agent.ProposedAction   `json:"action"`
	Decision agent.ApprovalDecision `json:"decision"`
}

func (s *Service) Propose(ctx context.Context, actor string, engagementID shared.ID, probe dastrunner.Probe) (Proposal, error) {
	if actor == "" {
		return Proposal{}, fmt.Errorf("%w: actor is required", shared.ErrValidation)
	}
	if engagementID == "" || probe.JudgmentID == "" {
		return Proposal{}, fmt.Errorf("%w: engagement id and judgment id are required", shared.ErrValidation)
	}
	method := probe.NormalizedMethod()
	probe.URL = strings.TrimSpace(probe.URL)
	if err := dastprobe.RequireVerifierHostName(probe.URL); err != nil {
		return Proposal{}, err
	}
	p := agent.ProposedAction{
		ID:           s.ids.NewID(),
		SessionID:    verifierSessionID(probe.JudgmentID, actor),
		EngagementID: engagementID,
		Tool:         dastrunner.ToolRunDASTVerifier,
		Action:       dastrunner.ActionSafeHTTPProbe,
		Target:       engagement.Target{Kind: engagement.TargetURL, Value: probe.URL},
		Argv:         []string{"synapse-dast-probe", "--config-sha256=" + probeDigest(probe, method)},
		Risk:         agent.RiskIntrusive,
		Rationale:    strings.TrimSpace(probe.Rationale),
		ProposedAt:   s.clock.Now(),
	}
	if p.Rationale == "" {
		p.Rationale = "runtime verifier proof requested for " + probe.JudgmentID.String()
	}
	_, err := s.gate.Admit(ctx, p, actor)
	if err != nil && !errors.Is(err, safety.ErrPendingApproval) {
		return Proposal{}, err
	}
	_, dec, gerr := s.store.Get(ctx, p.ID)
	if gerr != nil {
		return Proposal{}, gerr
	}
	return Proposal{Action: p, Decision: dec}, nil
}
func (s *Service) Decide(ctx context.Context, human string, engagementID, actionID shared.ID, approve bool, reason string) (agent.ApprovalDecision, error) {
	p, _, err := s.store.Get(ctx, actionID)
	if err != nil {
		return agent.ApprovalDecision{}, err
	}
	if p.EngagementID != engagementID || !isDASTAction(p) {
		return agent.ApprovalDecision{}, fmt.Errorf("%w: DAST approval not found for this engagement", shared.ErrNotFound)
	}
	if approve && p.Tool == ToolActiveScan {
		if proposer, ok := activeProposer(p.SessionID); !ok || proposer == human {
			return agent.ApprovalDecision{}, fmt.Errorf("%w: an active DAST scan must be approved by someone other than its proposer", shared.ErrForbidden)
		}
	}
	if approve && p.Tool == dastrunner.ToolRunDASTVerifier {
		if proposer, ok := verifierProposer(p.SessionID); !ok || proposer == strings.TrimSpace(human) {
			return agent.ApprovalDecision{}, errVerifierSelfApproval
		}
	}
	return s.approvals.Decide(ctx, human, actionID, approve, reason)
}

func (s *Service) Run(ctx context.Context, actor string, engagementID, actionID shared.ID, probe dastrunner.Probe) (dastrunner.Result, error) {
	p, decision, err := s.store.Get(ctx, actionID)
	if err != nil {
		return dastrunner.Result{}, err
	}
	if p.EngagementID != engagementID || p.Tool != dastrunner.ToolRunDASTVerifier || p.Action != dastrunner.ActionSafeHTTPProbe {
		return dastrunner.Result{}, fmt.Errorf("%w: DAST approval not found for this engagement", shared.ErrNotFound)
	}
	// The decision may have been recorded before this rule existed or through a route that reaches
	// the shared approval service directly, so separation of duties is checked again where the probe
	// is sent. An approval that does not name its proposer cannot show the rule held.
	if decision.State == agent.ApprovalApproved {
		if proposer, ok := verifierProposer(p.SessionID); !ok || proposer == decision.DecidedBy {
			return dastrunner.Result{}, errVerifierSelfApproval
		}
	}
	method := probe.NormalizedMethod()
	if err := dastprobe.RequireVerifierHostName(probe.URL); err != nil {
		return dastrunner.Result{}, err
	}
	if len(p.Argv) != 2 || p.Argv[0] != "synapse-dast-probe" || subtle.ConstantTimeCompare([]byte(p.Argv[1]), []byte("--config-sha256="+probeDigest(probe, method))) != 1 {
		return dastrunner.Result{}, fmt.Errorf("%w: DAST approval does not bind this probe configuration", shared.ErrValidation)
	}
	var adm safety.AdmittedAction
	if probe.RunID.IsZero() {
		adm, err = s.gate.Admit(ctx, p, actor)
		if err == nil {
			err = s.consume(ctx, engagementID, actionID, actor)
		}
	} else {
		consumer, ok := s.store.(ports.DASTApprovalConsumer)
		tenant, hasTenant := shared.TenantFrom(ctx)
		if !ok || s.tx == nil || !hasTenant || tenant.IsZero() {
			return dastrunner.Result{}, fmt.Errorf("%w: durable DAST custody is unavailable", shared.ErrForbidden)
		}
		err = evidence.AnchorAfterCommit(ctx, func(anchorctx context.Context) error {
			return s.tx.RunIndependent(anchorctx, tenant, func(txctx context.Context) error {
				var admitErr error
				adm, admitErr = s.gate.Admit(txctx, p, actor)
				if admitErr != nil {
					return admitErr
				}
				if err := consumer.ConsumeForDASTRun(txctx, actionID, probe.RunID); err != nil {
					if errors.Is(err, shared.ErrConflict) {
						return fmt.Errorf("%w: DAST approval was already consumed", shared.ErrForbidden)
					}
					return err
				}
				payload, err := json.Marshal(ports.DASTApprovalConsumption{TenantID: tenant, EngagementID: engagementID, RunID: probe.RunID, ActionID: actionID, Actor: actor, AdmissionID: adm.EvidenceID()})
				if err != nil {
					return fmt.Errorf("marshal DAST approval consumption: %w", err)
				}
				if _, err := s.evidence.SealWithID(txctx, ports.DASTConsumptionEvidenceID(probe.RunID), engagementID, "agent_approval_consumed", payload, actor); err != nil {
					return fmt.Errorf("seal DAST approval consumption: %w", err)
				}
				return nil
			})
		})
	}
	if err != nil {
		return dastrunner.Result{}, err
	}
	return s.runner.Execute(ctx, adm, probe)
}

// consume marks the approval used and seals its consumption receipt as one tenant-bound unit.
//
// The two writes must commit together. A consumed approval without its receipt cannot be retried
// (Consume answers "already consumed") yet has no custody record; a receipt without the consumption
// claims a use that never happened. With a transaction runner and a tenant, the consumption, the
// receipt and the evidence head commit in one independent tenant transaction: a failed receipt write
// rolls the decision back to approved, and a racing consumer either loses the guarded update after
// the winner commits or proceeds after the winner rolls back. Timestamp anchoring waits for that
// commit. Without a runner (a bare store in tests or minimal wiring) the writes run in order with no
// rollback.
func (s *Service) consume(ctx context.Context, engagementID, actionID shared.ID, actor string) error {
	tenant, hasTenant := shared.TenantFrom(ctx)
	if s.tx == nil || !hasTenant || tenant.IsZero() {
		return s.consumeAndSeal(ctx, engagementID, actionID, actor)
	}
	return evidence.AnchorAfterCommit(ctx, func(anchorctx context.Context) error {
		return s.tx.RunIndependent(anchorctx, tenant, func(txctx context.Context) error {
			return s.consumeAndSeal(txctx, engagementID, actionID, actor)
		})
	})
}

func (s *Service) consumeAndSeal(ctx context.Context, engagementID, actionID shared.ID, actor string) error {
	if err := s.store.Consume(ctx, actionID); err != nil {
		if errors.Is(err, shared.ErrConflict) {
			return fmt.Errorf("%w: DAST approval was already consumed", shared.ErrForbidden)
		}
		return err
	}
	payload := fmt.Appendf(nil, `{"action_id":%q,"actor":%q}`, actionID.String(), actor)
	if _, err := s.evidence.Seal(ctx, engagementID, "agent_approval_consumed", payload, actor); err != nil {
		return fmt.Errorf("seal DAST approval consumption: %w", err)
	}
	return nil
}

func isDASTAction(p agent.ProposedAction) bool {
	return (p.Tool == dastrunner.ToolRunDASTVerifier && p.Action == dastrunner.ActionSafeHTTPProbe) || (p.Tool == ToolAuthenticatedScan && p.Action == ActionAuthenticatedScan) || (p.Tool == ToolActiveScan && p.Action == ActionActiveScan)
}

func probeDigest(probe dastrunner.Probe, method string) string {
	probe.Method = method
	return probe.ApprovalDigest()
}

// validateDASTURL delegates to dastrunner.ValidateURL, the single source of truth for probe-target
// validation, so the durable submit edge and the execution edge reject exactly the same URLs.
func validateDASTURL(raw string) error {
	return dastrunner.ValidateURL(raw)
}

var errVerifierSelfApproval = fmt.Errorf("%w: a DAST verifier probe must be approved by someone other than its proposer; propose it again if it was proposed before this rule", shared.ErrForbidden)

const verifierProposerMarker = "#proposer="

// verifierSessionID keeps the judgment the probe verifies and records who proposed it, so a
// decision can refuse a self-approval. The proposer is base64url encoded, which contains no '#',
// so the last marker always starts the proposer even when the judgment id contains the marker.
func verifierSessionID(judgment shared.ID, proposer string) shared.ID {
	return shared.ID("dast:" + judgment.String() + verifierProposerMarker + base64.RawURLEncoding.EncodeToString([]byte(strings.TrimSpace(proposer))))
}

func verifierProposer(session shared.ID) (string, bool) {
	raw := session.String()
	if !strings.HasPrefix(raw, "dast:") {
		return "", false
	}
	at := strings.LastIndex(raw, verifierProposerMarker)
	if at < 0 {
		return "", false
	}
	decoded, err := base64.RawURLEncoding.DecodeString(raw[at+len(verifierProposerMarker):])
	if err != nil || len(decoded) == 0 {
		return "", false
	}
	return string(decoded), true
}
