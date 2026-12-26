// Package promotioncompose builds the judgment lifecycle and the promotion reconciliation runner that the
// API and the control worker share (#1559 section 4). The API keeps its startup barrier; under
// SYNAPSE_SINGLETON_OWNER=control the control worker's leader runs the periodic loop from the same graph.
package promotioncompose

import (
	"fmt"
	"log/slog"

	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	analysisuc "github.com/KKloudTarus/synapse-ce/internal/usecase/analysis"
	dastrunneruc "github.com/KKloudTarus/synapse-ce/internal/usecase/dastrunner"
	dastworkflowuc "github.com/KKloudTarus/synapse-ce/internal/usecase/dastworkflow"
	evidenceuc "github.com/KKloudTarus/synapse-ce/internal/usecase/evidence"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
	promotionuc "github.com/KKloudTarus/synapse-ce/internal/usecase/promotion"
)

// FindingRecorders turns a confirmed threat, SAST or runtime-confirmed judgment into a finding. The
// findings service satisfies it.
type FindingRecorders interface {
	ports.ConfirmedThreatRecorder
	ports.ConfirmedSASTRecorder
	ports.ConfirmedDASTRecorder
}

// Deps are the stores and services the graph reads and writes. Every field is required.
type Deps struct {
	Judgments  analysisuc.Store
	Evidence   *evidenceuc.Service
	DASTProofs *dastworkflowuc.ProofReviewer
	// ProbeApprovals is nil only with in-memory approvals.
	ProbeApprovals ports.DASTProbeApprovalReader
	Findings       FindingRecorders
	Promotions     ports.PendingPromotionAuditStore
	FindingRepo    ports.FindingRepository
	Engagements    ports.EngagementRepository
	Scopes         ports.PromotionReconciliationScopeReader
	AttackPaths    ports.AttackPathStore
	Assets         ports.AssetRepository
	Detections     ports.DetectionRecordStore
	Audit          ports.IdempotentAuditLogger
	Clock          ports.Clock
	IDs            ports.IDGenerator
	Log            *slog.Logger
}

// Graph is the composed judgment lifecycle and its promotion recovery.
type Graph struct {
	// Judgments is the judgment service with every confirmed recorder attached.
	Judgments *analysisuc.Service
	// Runner delivers pending judgment audits, records the DAST findings that confirmed judgments are
	// missing, then re-evaluates source signals (proposing only) and recovers confirmed promotions for every tenant-bound engagement.
	Runner *promotionuc.ReconciliationRunner
}

// New composes the graph. A missing dependency is a configuration error.
func New(d Deps) (Graph, error) {
	if d.Judgments == nil || d.Evidence == nil || d.DASTProofs == nil || d.Findings == nil || d.Promotions == nil || d.FindingRepo == nil ||
		d.Engagements == nil || d.Scopes == nil || d.AttackPaths == nil || d.Assets == nil || d.Detections == nil ||
		d.Audit == nil || d.Clock == nil || d.IDs == nil || d.Log == nil {
		return Graph{}, fmt.Errorf("%w: promotion composition is missing a dependency", shared.ErrValidation)
	}
	judgments, err := analysisuc.NewService(d.Judgments, d.Evidence, d.Audit, d.Clock, d.IDs)
	if err != nil {
		return Graph{}, fmt.Errorf("judgment service: %w", err)
	}
	// Confirming, listing and recovering a DAST judgment all hold it to the sealed proof behind it.
	judgments.SetProofReviewer(d.DASTProofs)
	judgments.SetThreatRecorder(d.Findings) // a ratified threat auto-emits a Kind=threat finding
	judgments.SetSASTRecorder(d.Findings)   // a confirmed CapSAST (taint) judgment auto-emits a Kind=sast finding
	judgments.SetDASTRecorder(d.Findings)   // a runtime-confirmed CapSAST judgment auto-emits a Kind=dast finding
	recorder, err := promotionuc.NewConfirmedRecorder(d.Evidence, d.Promotions, d.FindingRepo, d.Engagements, d.Audit, d.Clock)
	if err != nil {
		return Graph{}, fmt.Errorf("promotion recorder: %w", err)
	}
	judgments.SetPromotionRecorder(recorder)
	reconciler, err := promotionuc.NewReconciler(d.Judgments, d.Promotions, recorder, d.Audit, d.Clock)
	if err != nil {
		return Graph{}, fmt.Errorf("promotion reconciler: %w", err)
	}
	evaluator, err := promotionuc.NewEvaluator(judgments, d.FindingRepo, d.Judgments, d.AttackPaths, d.Assets, d.Detections, d.Engagements, d.Promotions, d.Clock, d.Audit)
	if err != nil {
		return Graph{}, fmt.Errorf("promotion evaluator: %w", err)
	}
	runner, err := promotionuc.NewReconciliationRunner(d.Scopes, evaluator, reconciler, d.Log)
	if err != nil {
		return Graph{}, fmt.Errorf("promotion reconciliation runner: %w", err)
	}
	// A confirmed promotion is applied only after its verdict audit outbox is delivered, so the runner
	// recovers judgment governance first.
	governance, err := analysisuc.NewGovernanceReconciler(d.Judgments, d.Audit)
	if err != nil {
		return Graph{}, fmt.Errorf("judgment governance reconciler: %w", err)
	}
	runner.SetGovernanceReconciler(governance)
	recovery, err := dastrunneruc.NewFindingRecovery(judgments, d.FindingRepo, d.Evidence, d.ProbeApprovals)
	if err != nil {
		return Graph{}, fmt.Errorf("DAST finding recovery: %w", err)
	}
	runner.SetFindingRecovery(recovery)
	return Graph{Judgments: judgments, Runner: runner}, nil
}
