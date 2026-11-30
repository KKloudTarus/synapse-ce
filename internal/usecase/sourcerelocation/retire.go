package sourcerelocation

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/KKloudTarus/synapse-ce/internal/domain/projectanalysis"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

// Outcomes of a retirement.
const (
	OutcomeWouldRetire = "would_retire" // a dry run found the local capture lost; --apply retires it
	OutcomeRetired     = "retired"      // the source reads as not retained; Reason "already_unavailable" when it did before
	OutcomeRefused     = "refused"      // nothing changed; Reason says why
)

// MaxRetireReasonLength bounds the operator's reason recorded in the audit entry.
const MaxRetireReasonLength = 500

// ErrRetireRefused marks a retirement that changed nothing because the analysis is not eligible.
var ErrRetireRefused = errors.New("source retirement refused")

// RetireRequest names one analysis whose local capture an operator declares lost.
type RetireRequest struct {
	TenantID   shared.ID
	AnalysisID string
	Actor      string
	// Reason is the operator's explanation, recorded in the audit entry.
	Reason string
	// Apply changes the analysis; without it the run only checks and reports.
	Apply bool
}

// Validate requires the scope, an actor, and a short single-line reason.
func (r RetireRequest) Validate() error {
	reason := strings.TrimSpace(r.Reason)
	switch {
	case r.TenantID.IsZero() || strings.TrimSpace(r.AnalysisID) == "":
		return fmt.Errorf("%w: source retirement needs a tenant and an analysis", shared.ErrValidation)
	case strings.TrimSpace(r.Actor) == "":
		return fmt.Errorf("%w: source retirement needs an actor", shared.ErrValidation)
	case !auditText(strings.TrimSpace(r.Actor), MaxRetireActorLength):
		return fmt.Errorf("%w: the actor must be one line of at most %d characters without control or format characters", shared.ErrValidation, MaxRetireActorLength)
	case reason == "":
		return fmt.Errorf("%w: source retirement needs a reason", shared.ErrValidation)
	case !auditText(reason, MaxRetireReasonLength):
		return fmt.Errorf("%w: the reason must be one line of valid UTF-8, at most %d characters, without control or format characters", shared.ErrValidation, MaxRetireReasonLength)
	}
	return nil
}

// MaxRetireActorLength bounds the actor recorded in the audit entry.
const MaxRetireActorLength = 128

// auditText reports whether value is valid UTF-8 of at most limit runes with no control, format (such as
// bidirectional overrides) or line and paragraph separator characters, so an audit viewer shows it as one
// line, in the order it was typed.
func auditText(value string, limit int) bool {
	if !utf8.ValidString(value) || utf8.RuneCountInString(value) > limit {
		return false
	}
	return strings.IndexFunc(value, func(r rune) bool {
		return unicode.In(r, unicode.Cc, unicode.Cf, unicode.Zl, unicode.Zp)
	}) < 0
}

// Retirer retires the source of an analysis whose local capture is lost, so the backfill can finish
// (#1559 section 7). It never deletes bytes: the manifests stay on the analysis, the backend stays local,
// and only the source and highlighting capabilities change to not_retained, with an audit entry.
type Retirer struct {
	store   ports.ProjectSourceRetirementStore
	checker ports.ProjectSourceLocalChecker
	clock   ports.Clock
}

// NewRetirer builds a retirer.
func NewRetirer(store ports.ProjectSourceRetirementStore, checker ports.ProjectSourceLocalChecker, clock ports.Clock) (*Retirer, error) {
	if store == nil || checker == nil || clock == nil {
		return nil, fmt.Errorf("%w: source retirement needs a store, a local checker, and a clock", shared.ErrValidation)
	}
	return &Retirer{store: store, checker: checker, clock: clock}, nil
}

// Retire checks the analysis and, with req.Apply, retires its source. It returns the item with a nil
// error when the analysis was, or in a dry run would be, retired, or was already unavailable. An analysis
// that is not eligible returns an OutcomeRefused item with ErrRetireRefused: its capture is intact or
// could not be read, it is not on the local backend, or it changed after the check.
func (r *Retirer) Retire(ctx context.Context, req RetireRequest) (Item, error) {
	item := Item{TenantID: req.TenantID.String(), AnalysisID: req.AnalysisID}
	if err := req.Validate(); err != nil {
		return item, err
	}
	analysis, err := r.store.GetSourceAnalysis(ctx, req.TenantID, req.AnalysisID)
	if err != nil {
		return item, fmt.Errorf("read analysis %s: %w", req.AnalysisID, err)
	}
	item.ProjectID = analysis.ProjectID
	refuse := func(reason string) (Item, error) {
		item.Outcome, item.Reason = OutcomeRefused, reason
		return item, fmt.Errorf("%w: %s", ErrRetireRefused, reason)
	}
	switch {
	case analysis.ProjectID == "" || (analysis.TenantID != "" && analysis.TenantID != req.TenantID.String()):
		return refuse("invalid")
	case !analysis.Capabilities.Source.Available:
		item.Outcome, item.Reason = OutcomeRetired, "already_unavailable"
		return item, nil
	case analysis.SourceBackendOrLocal() != projectanalysis.SourceBackendLocal:
		return refuse("not_local")
	}
	expect := ports.ExpectRetirement(analysis)
	lost, err := r.localLoss(ctx, req.TenantID, analysis)
	if err != nil {
		return refuse(lost)
	}
	item.Reason = lost
	if !req.Apply {
		item.Outcome = OutcomeWouldRetire
		return item, nil
	}
	audit := ports.AuditEntry{
		Actor:  strings.TrimSpace(req.Actor),
		Action: ports.ProjectSourceRetireLostAuditAction,
		Target: analysis.ID,
		Metadata: map[string]string{
			"project": analysis.ProjectID, "backend": projectanalysis.SourceBackendLocal, "local_check": lost,
			"reason": strings.TrimSpace(req.Reason), "unavailable_reason": string(projectanalysis.UnavailableNotRetained),
			"head_digest": expect.HeadDigest, "base_digest": expect.BaseDigest,
		},
		At: r.clock.Now().UTC(),
	}
	err = r.store.RetireLostSource(ctx, req.TenantID, analysis.ID, expect, audit)
	switch {
	case err == nil:
		item.Outcome = OutcomeRetired
		return item, nil
	case errors.Is(err, ports.ErrSourceAlreadyRetired):
		item.Outcome, item.Reason = OutcomeRetired, "already_unavailable"
		return item, nil
	case errors.Is(err, shared.ErrNotFound):
		return refuse("deleted")
	case errors.Is(err, shared.ErrConflict):
		return refuse("changed")
	case errors.Is(err, ports.ErrProjectSourceCommitUncertain):
		item.Outcome, item.Reason = OutcomeUncertain, lost
		return item, err
	default:
		return item, err
	}
}

// localLoss reads the local capture and names how it is lost: "local_missing" when the capture is gone,
// "integrity" when a blob is missing or differs. An intact capture, or one that could not be read, is
// not lost: the error is then non-nil and the name says why ("intact", "transient", ...).
func (r *Retirer) localLoss(ctx context.Context, tenantID shared.ID, analysis projectanalysis.Analysis) (string, error) {
	err := r.checker.CheckLocal(ctx, tenantID, shared.ID(analysis.ProjectID), analysis.ID, analysis.SourceManifest, analysis.Comparison.BaseManifest)
	switch {
	case err == nil:
		return "intact", errors.New("the local capture is intact; run the backfill instead")
	case errors.Is(err, projectanalysis.ErrSourceNotRetained):
		return "local_missing", nil
	case errors.Is(err, projectanalysis.ErrSourceIntegrity):
		return "integrity", nil
	default:
		return failureReason(err), err
	}
}
