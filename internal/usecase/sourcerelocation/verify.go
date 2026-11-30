package sourcerelocation

import (
	"context"
	"fmt"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/projectanalysis"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

// Outcomes of a verification.
const (
	OutcomeVerified = "verified" // every object the analysis references read back intact
	// A verification fails with Reason "missing" (an object is absent), "mismatched" (an object differs
	// from the record), or a read failure class such as "transient".
)

// VerifyRequest selects one tenant's object read-back.
type VerifyRequest struct {
	TenantID    shared.ID
	ResumeAfter string
	BatchSize   int
}

// VerifyItem is one analysis's read-back. Reason is a fixed class; the counts say how many objects were
// read and how many were absent or different. Paths are never reported.
type VerifyItem struct {
	Item
	ports.SourceObjectCheck
}

// Verifier reads captured source back from the object store after a restore (#1559 section 7).
type Verifier struct {
	store     ports.ProjectSourceVerificationStore
	objects   ports.ProjectSourceObjectVerifier
	clock     ports.Clock
	retention time.Duration
}

// NewVerifier builds a verifier. retention is the source retention the object store applies; a capture
// past it may have been swept, so it is reported as expired and not read.
func NewVerifier(store ports.ProjectSourceVerificationStore, objects ports.ProjectSourceObjectVerifier, clock ports.Clock, retention time.Duration) (*Verifier, error) {
	if store == nil || objects == nil || clock == nil {
		return nil, fmt.Errorf("%w: source verification needs a store, an object verifier, and a clock", shared.ErrValidation)
	}
	return &Verifier{store: store, objects: objects, clock: clock, retention: retention}, nil
}

// Run reads back every one of the tenant's analyses whose source is in the object store and passes each
// result to emit, in ID order. A failure of one analysis is an item; Run returns an error only when it
// cannot go on. Report.Incomplete is true when any analysis failed.
func (v *Verifier) Run(ctx context.Context, req VerifyRequest, emit func(VerifyItem)) (Report, error) {
	report := Report{TenantID: req.TenantID.String(), Counts: map[string]int{}}
	if req.TenantID.IsZero() || emit == nil {
		return report, fmt.Errorf("%w: source verification needs a tenant and an item sink", shared.ErrValidation)
	}
	batch := req.BatchSize
	if batch <= 0 {
		batch = DefaultBatchSize
	}
	cursor := req.ResumeAfter
	for {
		if err := ctx.Err(); err != nil {
			return report, err
		}
		page, err := v.store.ListSourceObjectAnalyses(ctx, req.TenantID, cursor, batch)
		if err != nil {
			return report, fmt.Errorf("list source object analyses: %w", err)
		}
		for _, analysis := range page.Candidates {
			if err := ctx.Err(); err != nil {
				return report, err
			}
			item := v.verify(ctx, req.TenantID, analysis)
			report.Counts[item.Outcome]++
			report.Checkpoint = item.AnalysisID
			emit(item)
		}
		if page.Scanned < batch || page.LastScanned == "" {
			return report, nil
		}
		cursor = page.LastScanned
	}
}

func (v *Verifier) verify(ctx context.Context, tenantID shared.ID, analysis projectanalysis.Analysis) VerifyItem {
	item := VerifyItem{Item: Item{TenantID: tenantID.String(), AnalysisID: analysis.ID, ProjectID: analysis.ProjectID}}
	if !analysis.CreatedAt.IsZero() && v.retention > 0 && RetainedFrom(analysis).Before(v.clock.Now().Add(-v.retention)) {
		item.Outcome = OutcomeExpired
		return item
	}
	switch {
	case analysis.ProjectID == "" || analysis.CreatedAt.IsZero():
		item.Outcome, item.Reason = OutcomeFailed, "invalid"
		return item
	case analysis.TenantID != "" && analysis.TenantID != tenantID.String():
		item.Outcome, item.Reason = OutcomeFailed, "tenant_mismatch"
		return item
	}
	check, err := v.objects.VerifyObjects(ctx, tenantID, shared.ID(analysis.ProjectID), analysis.ID, analysis.SourceManifest, analysis.Comparison.BaseManifest)
	item.SourceObjectCheck = check
	switch {
	case err != nil:
		item.Outcome, item.Reason = OutcomeFailed, failureReason(err)
	case check.Missing > 0:
		item.Outcome, item.Reason = OutcomeFailed, "missing"
	case check.Mismatched > 0:
		item.Outcome, item.Reason = OutcomeFailed, "mismatched"
	default:
		item.Outcome = OutcomeVerified
	}
	return item
}
