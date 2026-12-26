// Package analysis runs the evidence-gated lifecycle for AI "judgments" – the generalized
// twin of the exploitation gate. A judgment is PROPOSED at EvidenceScore 0; a DISTINCT
// verifier's verdict (gated capabilities) or a human's acceptance (ungated) is the only thing that
// confirms it, and the verdict is SEALED into the hash-chained evidence ledger BEFORE the score
// moves (fail-closed). Verify/Accept are NOT agent-callable: this package is on the agent tool
// catalog's forbidden-import list (agenttools/arch_test.go), so the proposing agent has no path to
// confirm its own judgment.
package analysis

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"

	"github.com/KKloudTarus/synapse-ce/internal/domain/evidence"
	"github.com/KKloudTarus/synapse-ce/internal/domain/judgment"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/domain/verdict"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

// Evidence kinds sealed across a judgment's lifecycle.
const (
	ProposedEvidenceKind = "judgment_proposed"
	VerdictEvidenceKind  = "judgment_verdict"
	AcceptedEvidenceKind = "judgment_accepted"
)

// Store is the narrow slice of the judgment repository this use case needs. The score/state
// MOVERS (SetVerdictStateWithAudit, SetAcceptedStateWithAudit) live here – NOT on the broad
// ports.JudgmentStore read port – so a read-only consumer (the agent tool catalog) cannot move a
// score. Every mover commits its transition together with a pending audit entry, so no confirmed
// judgment can exist without its audit obligation. Concrete repos satisfy it.
type Store interface {
	ports.JudgmentStore
	ports.JudgmentAuditStore
	// GetByID returns shared.ErrNotFound for an id outside the engagement.
	GetByID(ctx context.Context, engagementID, id shared.ID) (judgment.Judgment, error)
}

// evidenceSealer seals one link into the engagement's hash-chained evidence ledger.
type evidenceSealer interface {
	Seal(ctx context.Context, engagementID shared.ID, kind string, content []byte, createdBy string) (evidence.Evidence, error)
}

// Service runs the propose→verify/accept→publishable lifecycle for judgments.
type Service struct {
	store    Store
	evidence evidenceSealer
	audit    ports.IdempotentAuditLogger
	clock    ports.Clock
	ids      ports.IDGenerator
	// threatRecorder (optional) promotes a CONFIRMED threat judgment to a Kind=threat finding,
	// best-effort. Injected from the composition root – never reachable by the agent (R11 stays intact).
	threatRecorder ports.ConfirmedThreatRecorder
	// sastRecorder (optional) promotes a CONFIRMED CapSAST (taint) judgment to a Kind=sast finding,
	// best-effort. Injected from the composition root – never reachable by the agent.
	sastRecorder ports.ConfirmedSASTRecorder
	// dastRecorder (optional) promotes a CONFIRMED CapSAST judgment to a Kind=dast finding when the
	// confirming verdict came from a RUNTIME probe (via VerifyRuntime) rather than a static/LLM verdict,
	// best-effort. Injected from the composition root – never reachable by the agent.
	dastRecorder      ports.ConfirmedDASTRecorder
	promotionRecorder ports.ConfirmedPromotionRecorder
	// proofReviewer reviews the sealed proof behind a confirmed DAST judgment, both when it is
	// presented and before verify confirms or emits it. Without it no DAST judgment is confirmed.
	proofReviewer confirmedProofReviewer
}

// NewService validates dependencies (all required; the sealer is mandatory because a verdict that
// cannot be sealed must never move a score).
func NewService(store Store, ev evidenceSealer, audit ports.IdempotentAuditLogger, clock ports.Clock, ids ports.IDGenerator) (*Service, error) {
	if store == nil || ev == nil || audit == nil || clock == nil || ids == nil {
		return nil, fmt.Errorf("%w: analysis service is missing a dependency", shared.ErrValidation)
	}
	return &Service{store: store, evidence: ev, audit: audit, clock: clock, ids: ids}, nil
}

type sealedProposal struct {
	JudgmentID  string          `json:"judgment_id"`
	Capability  string          `json:"capability"`
	SubjectKind string          `json:"subject_kind"`
	SubjectID   string          `json:"subject_id"`
	ProposedBy  string          `json:"proposed_by"`
	Claim       json.RawMessage `json:"claim"`
}

type sealedVerdict struct {
	JudgmentID string `json:"judgment_id"`
	Verifier   string `json:"verifier"`
	Score      int    `json:"score"`
	Rationale  string `json:"rationale"`
}

type sealedAcceptance struct {
	JudgmentID string `json:"judgment_id"`
	AcceptedBy string `json:"accepted_by"`
}

// Propose records a PROPOSED judgment at EvidenceScore 0, sealing the inert (typed) claim into the
// evidence chain under the proposer (attribution only; confers no power to score). The agent reaches
// this only via a propose-only catalog tool (added per-capability with E28/E38).
func (s *Service) Propose(ctx context.Context, proposer string, engagementID shared.ID, capability judgment.Capability, subjectKind judgment.SubjectKind, subjectID shared.ID, claim judgment.Claim) (judgment.Judgment, error) {
	if proposer == "" {
		return judgment.Judgment{}, fmt.Errorf("%w: proposer is required", shared.ErrValidation)
	}
	if engagementID.IsZero() { // parity with exploitation.Propose (a use-case precondition, before minting an id)
		return judgment.Judgment{}, fmt.Errorf("%w: engagement id is required", shared.ErrValidation)
	}
	j, err := judgment.New(s.ids.NewID(), engagementID, capability, subjectKind, subjectID, claim, proposer, s.clock.Now())
	if err != nil {
		return judgment.Judgment{}, err
	}
	claimJSON, err := judgment.MarshalClaim(j.Claim)
	if err != nil {
		return judgment.Judgment{}, fmt.Errorf("marshal claim: %w", err)
	}
	payload, err := json.Marshal(sealedProposal{
		JudgmentID: j.ID.String(), Capability: string(j.Capability), SubjectKind: string(j.SubjectKind),
		SubjectID: j.SubjectID.String(), ProposedBy: j.ProposedBy, Claim: claimJSON,
	})
	if err != nil {
		return judgment.Judgment{}, fmt.Errorf("marshal judgment proposal: %w", err)
	}
	// Seal the inert claim first (custody), then persist; an orphaned proposal seal on a save
	// failure is harmless (it is score 0, not gating).
	if _, err := s.evidence.Seal(ctx, engagementID, ProposedEvidenceKind, payload, j.ProposedBy); err != nil {
		return judgment.Judgment{}, fmt.Errorf("seal judgment proposal: %w", err)
	}
	entry := ports.AuditEntry{
		Actor: proposer, Action: "judgment.proposed", Target: j.ID.String(),
		Metadata: map[string]string{"idempotency_key": "judgment.proposed:" + j.ID.String(), "engagement": engagementID.String(), "capability": string(j.Capability), "subject": string(j.SubjectKind) + ":" + j.SubjectID.String()},
		At:       s.clock.Now(),
	}
	if err := s.store.SaveWithProposalAudit(ctx, j, entry); err != nil {
		return judgment.Judgment{}, fmt.Errorf("persist judgment proposal: %w", err)
	}
	if err := s.deliverAudit(ctx, ports.PendingJudgmentAudit{Kind: ports.JudgmentProposalAudit, JudgmentID: j.ID, Version: j.Version, EngagementID: engagementID, Entry: entry}); err != nil {
		// The proposal is saved with its pending audit entry. Report a partial write so a caller
		// does not read a wrapped refusal (a conflict, say) as "nothing was recorded" and retry
		// into a second judgment.
		return judgment.Judgment{}, &ports.PartialWriteError{Operation: "judgment proposal", IDs: []shared.ID{j.ID}, Err: err}
	}
	return j, nil
}

// Verify applies a DISTINCT verifier's verdict to a GATED judgment. It seals the verdict FIRST
// (fail-closed), then moves the score+state under optimistic concurrency (expectedVersion). A
// verdict that loses the race leaves an orphan sealed verdict with no score move – acceptable (the
// assessment really happened), mirroring the exploitation gate's one-directional provenance.
func (s *Service) Verify(ctx context.Context, verifier string, engagementID, judgmentID shared.ID, score int, rationale string, expectedVersion int) (judgment.Judgment, error) {
	return s.verify(ctx, verifier, engagementID, judgmentID, score, rationale, expectedVersion, false)
}

// VerifyRuntime is Verify for a verdict produced by a RUNTIME probe (the safe HTTP DAST verifier). It is
// identical to Verify EXCEPT that a confirmed CapSAST judgment auto-emits a Kind=dast finding (dynamically
// proven) instead of Kind=sast (statically/LLM confirmed). The runtime-probe path (dastverifier) calls this;
// the static/LLM path (human review, llmverifier) calls Verify. The distinct verifier, score bar, verdict
// sealing, and self-confirm guard are all unchanged — only the finding projection differs.
func (s *Service) VerifyRuntime(ctx context.Context, verifier string, engagementID, judgmentID shared.ID, score int, rationale string, expectedVersion int) (judgment.Judgment, error) {
	return s.verify(ctx, verifier, engagementID, judgmentID, score, rationale, expectedVersion, true)
}

func (s *Service) verify(ctx context.Context, verifier string, engagementID, judgmentID shared.ID, score int, rationale string, expectedVersion int, runtimeProof bool) (judgment.Judgment, error) {
	v := verdict.Verdict{Verifier: verifier, Score: score, Rationale: rationale}
	if err := v.Validate(); err != nil {
		return judgment.Judgment{}, err
	}
	cur, err := s.load(ctx, engagementID, judgmentID)
	if err != nil {
		return judgment.Judgment{}, err
	}
	if cur.Publishable() && (cur.Capability == judgment.CapThreat || cur.Capability == judgment.CapSAST || cur.Capability == judgment.CapDAST || cur.Capability == judgment.CapPromotion) {
		if cur.Version != expectedVersion {
			return judgment.Judgment{}, shared.ErrConflict
		}
		if err := s.reviewConfirmedProof(ctx, engagementID, cur); err != nil {
			return judgment.Judgment{}, err
		}
		if cur.Capability == judgment.CapPromotion {
			if err := s.deliverPendingForJudgment(ctx, engagementID, judgmentID); err != nil {
				return judgment.Judgment{}, err
			}
			if err := s.recordPromotion(ctx, cur); err != nil {
				return judgment.Judgment{}, err
			}
			return cur, nil
		}
		// The stored confirmation stands, but a probe that did not confirm it proves no runtime finding.
		if !runtimeProof || verdict.MeetsBar(score) {
			s.emitFinding(ctx, verifier, cur, runtimeProof)
		}
		return cur, nil
	}
	var withdrawn []shared.ID
	if claim, ok := cur.Claim.(judgment.ReachabilityClaim); ok && len(claim.WithdrawnIDs) > 0 {
		if cur.Capability != judgment.CapReachability || cur.SubjectKind != judgment.SubjectFinding {
			return judgment.Judgment{}, fmt.Errorf("%w: invalid withdrawal subject", shared.ErrValidation)
		}
		history, err := s.store.ListBySubject(ctx, engagementID, cur.SubjectID)
		if err != nil {
			return judgment.Judgment{}, fmt.Errorf("list withdrawal targets: %w", err)
		}
		remaining := make(map[shared.ID]bool, len(claim.WithdrawnIDs))
		for _, id := range claim.WithdrawnIDs {
			remaining[id] = true
		}
		for _, prior := range history {
			old, ok := prior.Claim.(judgment.ReachabilityClaim)
			if ok && prior.Publishable() && old.SuppressesFinding() && prior.Capability == judgment.CapReachability &&
				prior.SubjectKind == judgment.SubjectFinding && prior.EngagementID == cur.EngagementID &&
				prior.SubjectID == cur.SubjectID && prior.ProposedBy == cur.ProposedBy {
				delete(remaining, prior.ID)
			}
		}
		if len(remaining) != 0 {
			return judgment.Judgment{}, fmt.Errorf("%w: invalid withdrawn judgment", shared.ErrValidation)
		}
		withdrawn = claim.WithdrawnIDs
	}
	// Pure transition first: re-asserts gated + self-confirm + proposed-state, so an ineligible
	// judgment is rejected WITHOUT writing a spurious evidence link.
	updated, err := cur.ApplyVerdict(v, s.clock.Now())
	if err != nil {
		return judgment.Judgment{}, err
	}
	// A stale request is a conflict whatever its proof says, and it seals nothing.
	if cur.Version != expectedVersion {
		return judgment.Judgment{}, shared.ErrConflict
	}
	if err := s.reviewConfirmedProof(ctx, engagementID, updated); err != nil {
		return judgment.Judgment{}, err
	}
	payload, err := json.Marshal(sealedVerdict{JudgmentID: judgmentID.String(), Verifier: v.Verifier, Score: v.Score, Rationale: v.Rationale})
	if err != nil {
		return judgment.Judgment{}, fmt.Errorf("marshal judgment verdict: %w", err)
	}
	if _, err := s.evidence.Seal(ctx, engagementID, VerdictEvidenceKind, payload, verifier); err != nil {
		return judgment.Judgment{}, fmt.Errorf("seal judgment verdict: %w", err)
	}
	entry := ports.AuditEntry{
		Actor: verifier, Action: "judgment.verdict", Target: judgmentID.String(),
		Metadata: map[string]string{"idempotency_key": "judgment.verdict:" + judgmentID.String() + ":" + strconv.Itoa(expectedVersion+1), "engagement": engagementID.String(), "score": strconv.Itoa(v.Score), "state": string(updated.State), "publishable": strconv.FormatBool(updated.Publishable())},
		At:       s.clock.Now(),
	}
	// The outbox preserves the linkage even when the supplemental supersession event fails.
	if len(withdrawn) > 0 {
		encoded, err := json.Marshal(withdrawn)
		if err != nil {
			return judgment.Judgment{}, fmt.Errorf("marshal withdrawn ids: %w", err)
		}
		entry.Metadata["withdrawn_ids"] = string(encoded)
		if len(withdrawn) == 1 {
			entry.Metadata["superseded_id"] = withdrawn[0].String()
		}
	}
	saved, err := s.store.SetVerdictStateWithAudit(ctx, engagementID, judgmentID, updated.EvidenceScore, updated.State, updated.VerifiedBy, updated.VerdictRationale, expectedVersion, entry)
	if err != nil {
		return judgment.Judgment{}, fmt.Errorf("apply judgment verdict: %w", err)
	}
	if err := s.deliverAudit(ctx, ports.PendingJudgmentAudit{Kind: ports.JudgmentVerdictAudit, JudgmentID: judgmentID, Version: saved.Version, EngagementID: engagementID, Entry: entry}); err != nil {
		return judgment.Judgment{}, err
	}
	if saved.Publishable() {
		if saved.Capability == judgment.CapPromotion {
			if err := s.recordPromotion(ctx, saved); err != nil {
				return judgment.Judgment{}, err
			}
		} else {
			s.emitFinding(ctx, verifier, saved, runtimeProof)
		}
	}
	return saved, nil
}

// reviewConfirmedProof gates confirmation and emission of a confirmed CapDAST judgment on the
// sealed proof behind it. A closed rejection reason is an explicit validation refusal; a lookup
// failure or a missing reviewer is a non-validation error, so the caller fails closed. Judgments
// outside this review pass.
func (s *Service) reviewConfirmedProof(ctx context.Context, engagementID shared.ID, j judgment.Judgment) error {
	if j.Capability != judgment.CapDAST || j.State != judgment.StateConfirmed {
		return nil
	}
	if s.proofReviewer == nil {
		return errors.New("DAST proof review is not configured")
	}
	reason, err := s.proofReviewer.ReviewConfirmed(ctx, engagementID, j.Claim)
	if err != nil {
		return fmt.Errorf("review sealed DAST proof: %w", err)
	}
	if reason != "" {
		return fmt.Errorf("%w: sealed DAST proof cannot support confirmation (%s)", shared.ErrValidation, reason)
	}
	return nil
}

var (
	// errNoFindingRecorder is the projection failure of a process that confirms without a recorder.
	errNoFindingRecorder = errors.New("no finding recorder is configured")
	// errProbeSelfApproved is why a confirmation whose probe its own proposer approved gets no finding.
	errProbeSelfApproved = errors.New("the probe was approved by its proposer")
)

// emitFinding records the finding of a confirmed judgment. A failure never undoes the confirmation, so it
// leaves an audit entry instead.
func (s *Service) emitFinding(ctx context.Context, verifier string, saved judgment.Judgment, runtimeProof bool) {
	var kind string
	err := errNoFindingRecorder
	switch {
	case saved.Capability == judgment.CapThreat:
		kind = "threat"
		if s.threatRecorder != nil {
			err = s.threatRecorder.RecordConfirmedThreat(ctx, verifier, saved)
		}
	case saved.Capability == judgment.CapDAST, saved.Capability == judgment.CapSAST && runtimeProof:
		kind = "dast"
		if s.dastRecorder != nil {
			err = s.dastRecorder.RecordConfirmedDAST(ctx, verifier, saved)
		}
	case saved.Capability == judgment.CapSAST:
		kind = "sast"
		if s.sastRecorder != nil {
			err = s.sastRecorder.RecordConfirmedSAST(ctx, verifier, saved)
		}
	default:
		return
	}
	if err != nil {
		s.recordProjectionFailure(ctx, verifier, kind, saved, err)
	}
}

// EmitRuntimeFinding records the DAST finding of a judgment that a runtime probe already confirmed, for a
// caller that found it missing. It moves no score and seals nothing. The verifier who confirmed the
// judgment stays the actor.
func (s *Service) EmitRuntimeFinding(ctx context.Context, j judgment.Judgment) error {
	if !j.Publishable() || j.VerifiedBy == "" || j.VerifiedBy == j.ProposedBy {
		return fmt.Errorf("%w: judgment %s has no distinct confirmation", shared.ErrValidation, j.ID)
	}
	if err := s.reviewConfirmedProof(ctx, j.EngagementID, j); err != nil {
		return err
	}
	s.emitFinding(ctx, j.VerifiedBy, j, true)
	return nil
}

// RefuseSelfApprovedFinding audits that j keeps no DAST finding because one person proposed and approved
// the probe that confirmed it.
func (s *Service) RefuseSelfApprovedFinding(ctx context.Context, j judgment.Judgment) {
	s.recordProjectionFailure(ctx, j.VerifiedBy, "dast", j, errProbeSelfApproved)
}

// recordProjectionFailure audits a missing finding once per judgment version and reason, so a recovery
// loop that keeps failing does not fill the audit chain.
func (s *Service) recordProjectionFailure(ctx context.Context, verifier, kind string, j judgment.Judgment, cause error) {
	reason := "record_failed"
	switch {
	case errors.Is(cause, errNoFindingRecorder):
		reason = "recorder_not_configured"
	case errors.Is(cause, errProbeSelfApproved):
		reason = "probe_self_approved"
	}
	action := kind + "_finding.emit_failed"
	_ = s.audit.RecordOnce(ctx, ports.AuditEntry{
		Actor: verifier, Action: action, Target: j.ID.String(),
		Metadata: map[string]string{
			"idempotency_key": action + ":" + j.ID.String() + ":" + strconv.Itoa(j.Version) + ":" + reason,
			"engagement":      j.EngagementID.String(), "reason": reason,
		},
		At: s.clock.Now(),
	})
}

func (s *Service) deliverAudit(ctx context.Context, pending ports.PendingJudgmentAudit) error {
	return deliverJudgmentAudit(ctx, s.store, s.audit, pending)
}

func deliverJudgmentAudit(ctx context.Context, store ports.JudgmentAuditStore, audit ports.IdempotentAuditLogger, pending ports.PendingJudgmentAudit) error {
	if err := audit.RecordOnce(ctx, pending.Entry); err != nil {
		return fmt.Errorf("deliver judgment %s audit: %w", pending.Kind, err)
	}
	if err := store.AcknowledgeJudgmentAudit(ctx, pending.Kind, pending.JudgmentID, pending.Version); err != nil {
		return fmt.Errorf("acknowledge judgment %s audit: %w", pending.Kind, err)
	}
	return nil
}

func (s *Service) deliverPendingForJudgment(ctx context.Context, engagementID, judgmentID shared.ID) error {
	pending, err := s.store.ListPendingJudgmentAudits(ctx, engagementID)
	if err != nil {
		return fmt.Errorf("list pending judgment audits: %w", err)
	}
	for _, item := range pending {
		if item.JudgmentID == judgmentID && item.Kind == ports.JudgmentVerdictAudit {
			return s.deliverAudit(ctx, item)
		}
	}
	return nil
}

func (s *Service) recordPromotion(ctx context.Context, j judgment.Judgment) error {
	if s.promotionRecorder == nil {
		return fmt.Errorf("%w: promotion recorder is not configured", shared.ErrValidation)
	}
	if err := s.promotionRecorder.RecordConfirmed(ctx, j); err != nil {
		return fmt.Errorf("record confirmed promotion: %w", err)
	}
	return nil
}

// SetThreatRecorder wires the optional confirmed-threat → finding promoter. nil ⇒ the missing finding is
// audited on confirm. Composition-root only.
func (s *Service) SetThreatRecorder(r ports.ConfirmedThreatRecorder) { s.threatRecorder = r }

// SetSASTRecorder wires the optional confirmed-CapSAST → finding promoter. nil ⇒ the missing finding is
// audited on confirm. Composition-root only.
func (s *Service) SetSASTRecorder(r ports.ConfirmedSASTRecorder) { s.sastRecorder = r }

// SetDASTRecorder wires the optional runtime-confirmed-CapSAST → Kind=dast finding promoter, used only by
// the VerifyRuntime path. nil ⇒ a runtime confirmation still confirms the judgment and audits the
// missing DAST finding. Composition-root only.
func (s *Service) SetDASTRecorder(r ports.ConfirmedDASTRecorder) { s.dastRecorder = r }

func (s *Service) SetPromotionRecorder(r ports.ConfirmedPromotionRecorder) { s.promotionRecorder = r }

// Accept seals an ungated decision, then commits the transition and its audit obligation
// together. A rollback can leave an unused seal. A lost commit reply or failed audit delivery
// can leave a confirmed decision. The same reviewer can retry with the original version.
func (s *Service) Accept(ctx context.Context, by string, engagementID, judgmentID shared.ID, expectedVersion int) (judgment.Judgment, error) {
	cur, err := s.load(ctx, engagementID, judgmentID)
	if err != nil {
		return judgment.Judgment{}, err
	}
	if cur.State == judgment.StateConfirmed && !cur.Capability.Gated() && cur.Version == expectedVersion+1 {
		return s.resumeAcceptance(ctx, by, cur)
	}
	if cur.Version != expectedVersion {
		return judgment.Judgment{}, shared.ErrConflict
	}
	updated, err := cur.Accept(by, s.clock.Now())
	if err != nil {
		return judgment.Judgment{}, err
	}
	payload, err := json.Marshal(sealedAcceptance{JudgmentID: judgmentID.String(), AcceptedBy: by})
	if err != nil {
		return judgment.Judgment{}, fmt.Errorf("marshal judgment acceptance: %w", err)
	}
	sealed, err := s.evidence.Seal(ctx, engagementID, AcceptedEvidenceKind, payload, by)
	if err != nil {
		return judgment.Judgment{}, fmt.Errorf("seal judgment acceptance: %w", err)
	}
	if sealed.ID.IsZero() {
		return judgment.Judgment{}, fmt.Errorf("seal judgment acceptance: sealed link has no evidence id: %w", shared.ErrValidation)
	}
	// The pending entry carries the seal of THIS attempt. Only the attempt whose state
	// transition commits writes an entry, so the delivered event names the winning seal even
	// when an earlier attempt sealed and then rolled back.
	entry := ports.AuditEntry{
		Actor: by, Action: ports.JudgmentAcceptedAction, Target: judgmentID.String(),
		Metadata: map[string]string{"idempotency_key": acceptanceIdempotencyKey(judgmentID, cur.Version+1), "engagement": engagementID.String(), "capability": string(updated.Capability), "state": string(updated.State), acceptanceEvidenceKey: sealed.ID.String()},
		At:       s.clock.Now(),
	}
	saved, err := s.store.SetAcceptedStateWithAudit(ctx, engagementID, judgmentID, updated.EvidenceScore, updated.State, cur.Version, entry)
	if err != nil {
		return judgment.Judgment{}, fmt.Errorf("apply judgment acceptance: %w", err)
	}
	if err := s.deliverAudit(ctx, ports.PendingJudgmentAudit{Kind: ports.JudgmentAcceptanceAudit, JudgmentID: judgmentID, Version: saved.Version, EngagementID: engagementID, Entry: entry}); err != nil {
		return judgment.Judgment{}, err
	}
	return saved, nil
}

// The outbox retains the reviewer and seal even after reconciliation acknowledges delivery.
func (s *Service) resumeAcceptance(ctx context.Context, by string, cur judgment.Judgment) (judgment.Judgment, error) {
	entry, pending, err := s.store.AcceptanceAudit(ctx, cur.EngagementID, cur.ID, cur.Version)
	if errors.Is(err, shared.ErrNotFound) {
		return judgment.Judgment{}, shared.ErrConflict
	}
	if err != nil {
		return judgment.Judgment{}, fmt.Errorf("load judgment acceptance: %w", err)
	}
	if entry.Actor != by || entry.Metadata[acceptanceEvidenceKey] == "" {
		return judgment.Judgment{}, shared.ErrConflict
	}
	if pending {
		item := ports.PendingJudgmentAudit{Kind: ports.JudgmentAcceptanceAudit, JudgmentID: cur.ID, EngagementID: cur.EngagementID, Version: cur.Version, Entry: entry}
		if err := s.deliverAudit(ctx, item); err != nil {
			return judgment.Judgment{}, err
		}
	}
	return cur, nil
}

// acceptanceEvidenceKey is the audit metadata key naming the sealed acceptance link that
// belongs to the committed version.
const acceptanceEvidenceKey = "evidence_id"

func acceptanceIdempotencyKey(judgmentID shared.ID, version int) string {
	return ports.JudgmentAcceptedAction + ":" + judgmentID.String() + ":" + strconv.Itoa(version)
}

// List returns the engagement's judgments – the read path for the HTTP layer. Tenant isolation is
// enforced at the route (withEngTenant resolves the engagement in the caller's tenant) before this
// is called; the store scopes by engagement.
func (s *Service) List(ctx context.Context, engagementID shared.ID) ([]judgment.Judgment, error) {
	return s.store.ListByEngagement(ctx, engagementID)
}

// load returns one judgment scoped to its engagement. A scan verifies each judgment that it records, so this must
// not read the others.
func (s *Service) load(ctx context.Context, engagementID, id shared.ID) (judgment.Judgment, error) {
	j, err := s.store.GetByID(ctx, engagementID, id)
	if err != nil {
		return judgment.Judgment{}, fmt.Errorf("load judgment %s: %w", id, err)
	}
	return j, nil
}

// GovernanceReconciler retries immutable judgment audit outboxes. It has no
// transition authority; it can only deliver already-committed payloads.
type GovernanceReconciler struct {
	store ports.JudgmentAuditStore
	audit ports.IdempotentAuditLogger
}

func NewGovernanceReconciler(store ports.JudgmentAuditStore, audit ports.IdempotentAuditLogger) (*GovernanceReconciler, error) {
	if store == nil || audit == nil {
		return nil, fmt.Errorf("%w: judgment governance reconciler is missing a dependency", shared.ErrValidation)
	}
	return &GovernanceReconciler{store: store, audit: audit}, nil
}

var _ ports.GovernanceReconciler = (*GovernanceReconciler)(nil)

func (r *GovernanceReconciler) Reconcile(ctx context.Context, engagementID shared.ID) (bool, error) {
	pending, err := r.store.ListPendingJudgmentAudits(ctx, engagementID)
	if err != nil {
		return false, fmt.Errorf("list pending judgment audits: %w", err)
	}
	// Preserve proposal and verdict order. An ungated acceptance can fail
	// independently without delaying another decision or its promotion.
	var firstFailure error
	for _, item := range pending {
		if err := ctx.Err(); err != nil {
			return false, err
		}
		if err := deliverJudgmentAudit(ctx, r.store, r.audit, item); err != nil {
			if item.Kind != ports.JudgmentAcceptanceAudit || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
				return false, err
			}
			if firstFailure == nil {
				firstFailure = err
			}
		}
	}
	if err := ctx.Err(); err != nil {
		return false, err
	}
	return true, firstFailure
}
