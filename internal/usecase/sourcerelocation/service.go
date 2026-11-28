// Package sourcerelocation moves captured Project source from the local backend to the object backend
// (#1559 section 3). A run is resumable and idempotent: it pages one tenant's analyses that still name
// the local backend, copies and verifies each capture, then switches the analysis's backend under
// compare-and-set with an audit entry. It never deletes local bytes.
package sourcerelocation

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/projectanalysis"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

// DefaultBatchSize bounds one page of candidates.
const DefaultBatchSize = 100

// Outcome of one analysis in a run.
const (
	OutcomeRelocated = "relocated"
	OutcomePending   = "pending"   // a dry run found it to copy
	OutcomeExpired   = "expired"   // past retention: both backends expire it, so it is not copied
	OutcomeDeleted   = "deleted"   // the analysis was deleted during the copy; the copy was discarded
	OutcomeFailed    = "failed"    // left on the local backend; Reason says why
	OutcomeChanged   = "changed"   // the analysis changed after it was listed; a later run sees it again
	OutcomeUncertain = "uncertain" // the switch's commit outcome is unknown; a later run settles it
	OutcomeSkipped   = "skipped"   // cannot be moved by any rerun; Reason says why
)

// Request selects one tenant's run.
type Request struct {
	TenantID shared.ID
	Actor    string
	// ResumeAfter skips analyses up to and including this ID, in the store's order.
	ResumeAfter string
	BatchSize   int
	DryRun      bool
}

// Item is one analysis's outcome. Reason is a fixed class, never error text, which can carry paths.
type Item struct {
	TenantID   string `json:"tenant_id"`
	AnalysisID string `json:"analysis_id"`
	ProjectID  string `json:"project_id,omitempty"`
	Outcome    string `json:"outcome"`
	Reason     string `json:"reason,omitempty"`
}

// Report counts one tenant's outcomes. Checkpoint is the last analysis the run looked at; the items
// themselves go to the caller as they happen, so memory does not grow with the tenant.
type Report struct {
	TenantID   string         `json:"tenant_id"`
	DryRun     bool           `json:"dry_run"`
	Counts     map[string]int `json:"counts"`
	Checkpoint string         `json:"checkpoint,omitempty"`
}

// Incomplete reports whether analyses the run listed still reference the local backend and could move:
// pending ones in a dry run, and failed, changed, or uncertain ones in a real run.
func (r Report) Incomplete() bool {
	return r.Counts[OutcomePending]+r.Counts[OutcomeFailed]+r.Counts[OutcomeChanged]+r.Counts[OutcomeUncertain] > 0
}

// Service runs relocations.
type Service struct {
	store     ports.ProjectSourceRelocationStore
	copier    ports.ProjectSourceCopier
	clock     ports.Clock
	retention time.Duration
}

// NewService builds a relocation service. retention is the source retention both backends apply; a
// non-positive value means captures never expire.
func NewService(store ports.ProjectSourceRelocationStore, copier ports.ProjectSourceCopier, clock ports.Clock, retention time.Duration) (*Service, error) {
	if store == nil || copier == nil || clock == nil {
		return nil, fmt.Errorf("%w: source relocation needs a store, a copier, and a clock", shared.ErrValidation)
	}
	return &Service{store: store, copier: copier, clock: clock, retention: retention}, nil
}

// Run relocates one tenant's local captures and passes each analysis's outcome to emit, in ID order. It
// returns the counts so far with an error only when it cannot go on (listing failed or ctx ended); a
// failure of one analysis is an item, not an error.
func (s *Service) Run(ctx context.Context, req Request, emit func(Item)) (Report, error) {
	report := Report{TenantID: req.TenantID.String(), DryRun: req.DryRun, Counts: map[string]int{}}
	if req.TenantID.IsZero() || (!req.DryRun && req.Actor == "") || emit == nil {
		return report, fmt.Errorf("%w: source relocation needs a tenant, an item sink and, unless dry, an actor", shared.ErrValidation)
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
		page, err := s.store.ListSourceRelocationCandidates(ctx, req.TenantID, cursor, batch)
		if err != nil {
			return report, fmt.Errorf("list source relocation candidates: %w", err)
		}
		for _, analysis := range page.Candidates {
			if err := ctx.Err(); err != nil {
				return report, err
			}
			item := s.relocate(ctx, req, analysis)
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

func (s *Service) relocate(ctx context.Context, req Request, analysis projectanalysis.Analysis) Item {
	item := Item{TenantID: req.TenantID.String(), AnalysisID: analysis.ID, ProjectID: analysis.ProjectID}
	// Expiry goes first: a capture past retention is gone on both backends whatever else is wrong with it.
	retainedFrom := RetainedFrom(analysis)
	if !analysis.CreatedAt.IsZero() && s.retention > 0 && retainedFrom.Before(s.clock.Now().Add(-s.retention)) {
		item.Outcome = OutcomeExpired
		return item
	}
	// The tenant comes from the request the store listed under, never from the payload. A payload that
	// cannot be decoded, names another tenant, or names none (written before tenants were backfilled
	// into the column) is never moved, and no rerun changes that, so it is skipped rather than failed.
	switch {
	case analysis.ProjectID == "" || analysis.CreatedAt.IsZero():
		item.Outcome, item.Reason = OutcomeSkipped, "invalid"
		return item
	case analysis.TenantID == "":
		item.Outcome, item.Reason = OutcomeSkipped, "legacy_tenant"
		return item
	case analysis.TenantID != req.TenantID.String():
		item.Outcome, item.Reason = OutcomeSkipped, "tenant_mismatch"
		return item
	}
	if req.DryRun {
		item.Outcome = OutcomePending
		return item
	}
	tenantID, projectID := req.TenantID, shared.ID(analysis.ProjectID)
	expect := ports.ExpectRelocation(analysis, projectanalysis.SourceBackendObject)
	if err := s.copier.CopyToObjects(ctx, tenantID, projectID, analysis.ID, analysis.SourceManifest, analysis.Comparison.BaseManifest, retainedFrom); err != nil {
		item.Outcome, item.Reason = OutcomeFailed, failureReason(err)
		return item
	}
	audit := ports.AuditEntry{
		Actor:  req.Actor,
		Action: ports.ProjectSourceRelocateAuditAction,
		Target: analysis.ID,
		Metadata: map[string]string{
			"project": analysis.ProjectID, "from_backend": expect.FromBackend, "to_backend": expect.ToBackend,
			"head_digest": expect.HeadDigest, "base_digest": expect.BaseDigest,
		},
		At: s.clock.Now().UTC(),
	}
	err := s.store.RelocateSource(ctx, tenantID, projectID, analysis.ID, expect, audit)
	switch {
	case err == nil:
		item.Outcome = OutcomeRelocated
	case errors.Is(err, ports.ErrSourceAlreadyRelocated):
		item.Outcome, item.Reason = OutcomeRelocated, "already"
	case errors.Is(err, shared.ErrNotFound):
		// Nothing references the copy any more. A failed discard leaves an orphan that retention reaps.
		item.Outcome = OutcomeDeleted
		if discardErr := s.copier.DiscardCopy(context.WithoutCancel(ctx), tenantID, projectID, analysis.ID); discardErr != nil {
			item.Reason = "discard_failed"
		}
	case errors.Is(err, shared.ErrConflict):
		item.Outcome = OutcomeChanged
	case errors.Is(err, ports.ErrProjectSourceCommitUncertain):
		// The switch may have committed, so the copy may be referenced: keep it.
		item.Outcome = OutcomeUncertain
	default:
		item.Outcome, item.Reason = OutcomeFailed, failureReason(err)
	}
	return item
}

// RetainedFrom is when the analysis's source was first retained: the analysis time, or the later
// publication time of source a contributor or CI published afterwards.
func RetainedFrom(analysis projectanalysis.Analysis) time.Time {
	at := analysis.CreatedAt
	if writer := analysis.SourceManifest.Writer; writer != nil && writer.PublishedAt.After(at) {
		at = writer.PublishedAt
	}
	return at
}

func failureReason(err error) string {
	for _, known := range []struct {
		err    error
		reason string
	}{
		{context.Canceled, "canceled"},
		{context.DeadlineExceeded, "deadline"},
		{projectanalysis.ErrSourceNotRetained, "local_missing"},
		{projectanalysis.ErrSourceIntegrity, "integrity"},
		{projectanalysis.ErrSourceTransient, "transient"},
		{projectanalysis.ErrSourceLimit, "limit"},
		{shared.ErrConflict, "object_conflict"},
		{shared.ErrValidation, "invalid"},
	} {
		if errors.Is(err, known.err) {
			return known.reason
		}
	}
	return "other"
}
