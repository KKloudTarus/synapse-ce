package main

import (
	"fmt"

	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/dastactive"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/dastchecks"
	analysisuc "github.com/KKloudTarus/synapse-ce/internal/usecase/analysis"
	dastworkflowuc "github.com/KKloudTarus/synapse-ce/internal/usecase/dastworkflow"
	evidenceuc "github.com/KKloudTarus/synapse-ce/internal/usecase/evidence"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

// newDASTJudgmentService builds the judgment service that durable DAST verification runs confirm
// through. A probe may target a judgment backed by a sealed proof, so it carries the same
// proof review the API attaches: the worker must not confirm what the API refuses.
func newDASTJudgmentService(store analysisuc.Store, evidence *evidenceuc.Service, audit ports.IdempotentAuditLogger, clock ports.Clock, ids ports.IDGenerator) (*analysisuc.Service, error) {
	svc, err := analysisuc.NewService(store, evidence, audit, clock, ids)
	if err != nil {
		return nil, fmt.Errorf("judgment service: %w", err)
	}
	reviewer, err := newDASTProofReviewer(evidence)
	if err != nil {
		return nil, err
	}
	svc.SetProofReviewer(reviewer)
	return svc, nil
}

func newDASTProofReviewer(evidence *evidenceuc.Service) (*dastworkflowuc.ProofReviewer, error) {
	reviewer, err := dastworkflowuc.NewProofReviewer(evidence, dastchecks.NewEvaluator(), dastactive.Verifier{})
	if err != nil {
		return nil, fmt.Errorf("proof reviewer: %w", err)
	}
	return reviewer, nil
}

// newDASTFindingPresenter gives scheduled documents the same DAST proof review as API reports.
func newDASTFindingPresenter(judgments ports.JudgmentStore, evidence *evidenceuc.Service) (*dastworkflowuc.FindingPresenter, error) {
	reviewer, err := newDASTProofReviewer(evidence)
	if err != nil {
		return nil, err
	}
	return dastworkflowuc.NewFindingPresenter(judgments, reviewer)
}
