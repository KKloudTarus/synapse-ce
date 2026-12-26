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
// proof review the API attaches: the worker must not confirm what the API refuses. findings records the
// finding of each judgment a probe confirms.
func newDASTJudgmentService(store analysisuc.Store, evidence *evidenceuc.Service, findings ports.ConfirmedDASTRecorder, audit ports.IdempotentAuditLogger, clock ports.Clock, ids ports.IDGenerator) (*analysisuc.Service, error) {
	svc, err := analysisuc.NewService(store, evidence, audit, clock, ids)
	if err != nil {
		return nil, fmt.Errorf("judgment service: %w", err)
	}
	reviewer, err := newDASTProofReviewer(evidence)
	if err != nil {
		return nil, err
	}
	svc.SetProofReviewer(reviewer)
	svc.SetDASTRecorder(findings)
	return svc, nil
}

func newDASTProofReviewer(evidence *evidenceuc.Service) (*dastworkflowuc.ProofReviewer, error) {
	reviewer, err := dastworkflowuc.NewProofReviewer(evidence, dastchecks.NewEvaluator(), dastactive.Verifier{})
	if err != nil {
		return nil, fmt.Errorf("proof reviewer: %w", err)
	}
	return reviewer, nil
}

// newDASTFindingPresenter gives scheduled documents, tickets and the agent the same DAST proof review as
// the API. It only reads evidence, so it needs neither the artifact store nor the chain signer.
func newDASTFindingPresenter(judgments ports.JudgmentStore, store ports.EvidenceStore, audit ports.AuditLogger, clock ports.Clock, ids ports.IDGenerator) (*dastworkflowuc.FindingPresenter, error) {
	evidence, err := evidenceuc.NewService(store, nil, audit, clock, ids)
	if err != nil {
		return nil, fmt.Errorf("evidence reader: %w", err)
	}
	reviewer, err := newDASTProofReviewer(evidence)
	if err != nil {
		return nil, err
	}
	return dastworkflowuc.NewFindingPresenter(judgments, reviewer)
}
