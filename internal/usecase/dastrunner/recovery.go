package dastrunner

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	evdom "github.com/KKloudTarus/synapse-ce/internal/domain/evidence"
	"github.com/KKloudTarus/synapse-ce/internal/domain/finding"
	"github.com/KKloudTarus/synapse-ce/internal/domain/judgment"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/dastverifier"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

// confirmedJudgments reads judgments and records the finding of one that is already confirmed.
// *analysis.Service satisfies it.
type confirmedJudgments interface {
	List(ctx context.Context, engagementID shared.ID) ([]judgment.Judgment, error)
	EmitRuntimeFinding(ctx context.Context, j judgment.Judgment) error
	RefuseSelfApprovedFinding(ctx context.Context, j judgment.Judgment)
}

type findingLister interface {
	ListByEngagement(ctx context.Context, engagementID shared.ID) ([]finding.Finding, error)
}

// FindingRecovery records the DAST finding of a confirmed judgment that has none, because the process
// that confirmed it stopped first or had no recorder. It cannot confirm a judgment.
type FindingRecovery struct {
	judgments confirmedJudgments
	findings  findingLister
	evidence  ports.EvidenceLookup
	approvals ports.DASTProbeApprovalReader
}

// NewFindingRecovery validates its dependencies. approvals is nil only for in-memory approvals: they were
// all recorded by this process, which refuses a self-approved probe.
func NewFindingRecovery(judgments confirmedJudgments, findings findingLister, evidence ports.EvidenceLookup, approvals ports.DASTProbeApprovalReader) (*FindingRecovery, error) {
	if judgments == nil || findings == nil || evidence == nil {
		return nil, fmt.Errorf("%w: DAST finding recovery is missing a dependency", shared.ErrValidation)
	}
	return &FindingRecovery{judgments: judgments, findings: findings, evidence: evidence, approvals: approvals}, nil
}

// Recover records each missing DAST finding of one engagement. ctx carries the engagement's tenant. A
// judgment that has its finding is skipped, so a repeated call writes nothing. One failure does not stop
// the other judgments.
func (r *FindingRecovery) Recover(ctx context.Context, engagementID shared.ID) error {
	all, err := r.judgments.List(ctx, engagementID)
	if err != nil {
		return fmt.Errorf("list judgments: %w", err)
	}
	keys := make(map[shared.ID]string)
	for _, j := range all {
		if key := dastFindingKey(j); key != "" && j.Publishable() {
			keys[j.ID] = key
		}
	}
	if len(keys) == 0 {
		return nil
	}
	stored, err := r.findings.ListByEngagement(ctx, engagementID)
	if err != nil {
		return fmt.Errorf("list findings: %w", err)
	}
	recorded := make(map[string]bool, len(stored))
	for _, f := range stored {
		recorded[f.DedupKey] = true
	}
	var failures []error
	for _, j := range all {
		key := keys[j.ID]
		if key == "" || recorded[key] {
			continue
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if j.Capability == judgment.CapSAST {
			confirmed, err := r.probeConfirmed(ctx, j)
			if err != nil {
				failures = append(failures, fmt.Errorf("judgment %s: %w", j.ID, err))
			}
			if !confirmed {
				continue
			}
		}
		self, err := r.selfApproved(ctx, j)
		if err != nil {
			failures = append(failures, fmt.Errorf("judgment %s: %w", j.ID, err))
			continue
		}
		if self {
			r.judgments.RefuseSelfApprovedFinding(ctx, j)
			continue
		}
		err = r.judgments.EmitRuntimeFinding(ctx, j)
		if errors.Is(err, shared.ErrValidation) {
			continue // the sealed proof does not support the judgment, which its reader already sees
		}
		if err != nil {
			failures = append(failures, fmt.Errorf("judgment %s: %w", j.ID, err))
			continue
		}
		recorded[key] = true
	}
	return errors.Join(failures...)
}

// dastFindingKey is the dedup key of the DAST finding a confirmed judgment projects to, or "" when it
// projects to none. A code judgment qualifies only when its verdict names the sealed result of a probe.
func dastFindingKey(j judgment.Judgment) string {
	switch claim := j.Claim.(type) {
	case judgment.DASTClaim:
		return finding.DASTDedupKey(j.ID.String(), strings.TrimSpace(claim.Source), strings.TrimSpace(claim.Fingerprint))
	case judgment.SASTClaim:
		if verdictEvidenceID(j.VerdictRationale) != "" {
			return finding.DASTDedupKey(j.ID.String(), "", "")
		}
	}
	return ""
}

// probeConfirmed reports whether the sealed result named by the verdict is a probe of this judgment that
// confirmed it for the same verifier. The rationale alone proves nothing: a reviewer can type one.
func (r *FindingRecovery) probeConfirmed(ctx context.Context, j judgment.Judgment) (bool, error) {
	item, found, err := r.evidence.LookupSealedByID(ctx, j.EngagementID, verdictEvidenceID(j.VerdictRationale))
	if err != nil {
		return false, fmt.Errorf("load sealed probe result: %w", err)
	}
	if !found || item.Kind != evidenceKindResult || item.EngagementID != j.EngagementID || item.CreatedBy != j.VerifiedBy {
		return false, nil
	}
	if evdom.ComputeHash(item) != item.Hash {
		return false, fmt.Errorf("sealed probe result %s: %w", item.ID, evdom.ErrChainBroken)
	}
	var result sealedResult
	if err := json.Unmarshal(item.Content, &result); err != nil {
		return false, fmt.Errorf("read sealed probe result %s: %w", item.ID, err)
	}
	return result.JudgmentID == j.ID.String() && result.ProofClass == string(dastverifier.ProofClassRuntimeConfirmed), nil
}

// selfApproved reports whether the records show that the verifier proposed the probe behind the verdict.
// Releases before the separation rule allowed that.
func (r *FindingRecovery) selfApproved(ctx context.Context, j judgment.Judgment) (bool, error) {
	evidenceID := verdictEvidenceID(j.VerdictRationale)
	if r.approvals == nil || evidenceID == "" {
		return false, nil
	}
	runID := strings.TrimSuffix(evidenceID.String(), ports.DASTResultEvidenceID("").String())
	return r.approvals.DASTProbeSelfApproved(ctx, j.EngagementID, j.ID, shared.ID(runID), j.VerifiedBy)
}

// verdictEvidenceID reads back the evidence id Execute appends to the verdict rationale. The last one
// wins because the operator's own text comes first.
func verdictEvidenceID(rationale string) shared.ID {
	at := strings.LastIndex(rationale, verdictEvidenceMarker)
	if at < 0 {
		return ""
	}
	id, _, _ := strings.Cut(rationale[at+len(verdictEvidenceMarker):], ";")
	return shared.ID(id)
}
