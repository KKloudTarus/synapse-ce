package postgres

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/jackc/pgx/v5"

	"github.com/KKloudTarus/synapse-ce/internal/domain/projectanalysis"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

var (
	_ ports.ProjectSourceVerificationStore = (*ProjectAnalysisStore)(nil)
	_ ports.ProjectSourceRetirementStore   = (*ProjectAnalysisStore)(nil)
)

// sourceFieldsProjection selects the fields a source backfill, verification or retirement reads from p,
// so a lookup never decodes snapshots or issue lists.
const sourceFieldsProjection = `jsonb_build_object(
    'id', p->'id', 'tenant_id', p->'tenant_id', 'project_id', p->'project_id',
    'created_at', p->'created_at', 'source_backend', p->'source_backend',
    'source_manifest', p->'source_manifest',
    'comparison', jsonb_build_object('base_manifest', p->'comparison'->'base_manifest'),
    'capabilities', jsonb_build_object('source', p->'capabilities'->'source'))`

// GetSourceAnalysis reads one analysis's source fields under the tenant. The project comes from the row,
// so an operator needs only the tenant and analysis IDs a backfill item prints.
func (r *ProjectAnalysisStore) GetSourceAnalysis(ctx context.Context, tenantID shared.ID, analysisID string) (projectanalysis.Analysis, error) {
	if tenantID.IsZero() || strings.TrimSpace(analysisID) == "" {
		return projectanalysis.Analysis{}, fmt.Errorf("%w: source lookup needs a tenant and an analysis", shared.ErrValidation)
	}
	var analysis projectanalysis.Analysis
	err := requireTenant(ctx, r.pool, tenantID, func(tx pgx.Tx) error {
		var projected []byte
		err := tx.QueryRow(ctx, `SELECT `+sourceFieldsProjection+` FROM (SELECT payload || '{}'::jsonb AS p FROM project_analyses WHERE tenant_id=$1 AND id=$2) row`, tenantID.String(), analysisID).Scan(&projected)
		if errors.Is(err, pgx.ErrNoRows) {
			return shared.ErrNotFound
		}
		if err != nil {
			return fmt.Errorf("read project analysis source fields: %w", err)
		}
		if err := json.Unmarshal(projected, &analysis); err != nil || analysis.ID != analysisID {
			return fmt.Errorf("decode project analysis source fields: %w", errors.Join(shared.ErrValidation, err))
		}
		return nil
	})
	return analysis, err
}

// retiredCapability is what a retirement writes into capabilities.source and capabilities.highlighting:
// the existing not_retained reason, so readers that already handle unretained source need no change.
var retiredCapability = projectanalysis.Capability{Available: false, Reason: projectanalysis.UnavailableNotRetained}

// RetireLostSource marks the source unavailable under the analysis's row lock, only while expect holds,
// and appends audit in the same transaction. Only the two capability fields change; the manifests, the
// backend and every other field are kept byte for byte, and no source bytes are touched.
func (r *ProjectAnalysisStore) RetireLostSource(ctx context.Context, tenantID shared.ID, analysisID string, expect ports.SourceRetirementExpectation, audit ports.AuditEntry) error {
	if tenantID.IsZero() || strings.TrimSpace(analysisID) == "" || strings.TrimSpace(expect.ProjectID) == "" {
		return fmt.Errorf("%w: source retirement scope is required", shared.ErrValidation)
	}
	if audit.Action != ports.ProjectSourceRetireLostAuditAction || audit.Target != analysisID || strings.TrimSpace(audit.Actor) == "" {
		return fmt.Errorf("%w: source retirement audit is invalid", shared.ErrValidation)
	}
	capability, err := json.Marshal(retiredCapability)
	if err != nil {
		return fmt.Errorf("marshal retired source capability: %w", err)
	}
	err = requireTenant(ctx, r.pool, tenantID, func(tx pgx.Tx) error {
		var payload []byte
		if err := tx.QueryRow(ctx, `SELECT payload FROM project_analyses WHERE tenant_id=$1 AND project_id=$2 AND id=$3 FOR UPDATE`, tenantID.String(), expect.ProjectID, analysisID).Scan(&payload); errors.Is(err, pgx.ErrNoRows) {
			return shared.ErrNotFound
		} else if err != nil {
			return fmt.Errorf("lock project analysis for source retirement: %w", err)
		}
		var analysis projectanalysis.Analysis
		if err := json.Unmarshal(payload, &analysis); err != nil {
			return fmt.Errorf("decode project analysis for source retirement: %w", err)
		}
		if !expect.HoldsFor(analysis) {
			if expect.SameCapture(analysis) && !analysis.Capabilities.Source.Available {
				return ports.ErrSourceAlreadyRetired
			}
			return shared.ErrConflict
		}
		if _, err := tx.Exec(ctx, `UPDATE project_analyses
SET payload=jsonb_set(jsonb_set(payload, '{capabilities,source}', $4::jsonb), '{capabilities,highlighting}', $4::jsonb)
WHERE tenant_id=$1 AND project_id=$2 AND id=$3`, tenantID.String(), expect.ProjectID, analysisID, capability); err != nil {
			return fmt.Errorf("retire project analysis source: %w", err)
		}
		return appendOn(ctx, tx, tenantID, true, audit)
	})
	if errors.Is(err, ErrTenantCommit) {
		return fmt.Errorf("%w: commit project analysis source retirement: %v", ports.ErrProjectSourceCommitUncertain, err)
	}
	return err
}
