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

var _ ports.ProjectSourceRelocationStore = (*ProjectAnalysisStore)(nil)

// ListSourceRelocationCandidates walks one tenant's analyses by primary key. The inner query is a pure
// keyset scan, so each page reads at most limit rows through the (tenant_id, id) index whatever the
// predicate matches; the outer filter mirrors SourceManifest.Stored on the head of an analysis whose
// source is available. A row whose payload names no backend predates the field and is local. Only the
// fields a relocation reads are projected, so a page never decodes snapshots or issue lists.
func (r *ProjectAnalysisStore) ListSourceRelocationCandidates(ctx context.Context, tenantID shared.ID, afterID string, limit int) (ports.SourceRelocationPage, error) {
	return r.listSourceAnalyses(ctx, tenantID, projectanalysis.SourceBackendLocal, afterID, limit)
}

// ListSourceObjectAnalyses is the same keyset walk as ListSourceRelocationCandidates, matching analyses
// whose available source is stored in the object backend.
func (r *ProjectAnalysisStore) ListSourceObjectAnalyses(ctx context.Context, tenantID shared.ID, afterID string, limit int) (ports.SourceRelocationPage, error) {
	return r.listSourceAnalyses(ctx, tenantID, projectanalysis.SourceBackendObject, afterID, limit)
}

// listSourceAnalyses walks one tenant's analyses and returns those with available, stored source in
// backend. A payload that names no backend predates the field and counts as local.
func (r *ProjectAnalysisStore) listSourceAnalyses(ctx context.Context, tenantID shared.ID, backend, afterID string, limit int) (ports.SourceRelocationPage, error) {
	if tenantID.IsZero() || limit <= 0 {
		return ports.SourceRelocationPage{}, fmt.Errorf("%w: source listing needs a tenant and a positive limit", shared.ErrValidation)
	}
	if backend != projectanalysis.SourceBackendLocal && backend != projectanalysis.SourceBackendObject {
		return ports.SourceRelocationPage{}, fmt.Errorf("%w: source listing needs a known backend", shared.ErrValidation)
	}
	var page ports.SourceRelocationPage
	err := requireTenant(ctx, r.pool, tenantID, func(tx pgx.Tx) error {
		// payload || '{}' detoasts each row once in the innermost query; its LIMIT keeps the planner from
		// flattening it, so the predicate and the projection read the detoasted value instead of
		// decompressing the stored payload once per key.
		rows, err := tx.Query(ctx, `SELECT scanned.id, scanned.candidate, CASE WHEN scanned.candidate THEN jsonb_build_object(
    'id', scanned.p->'id', 'tenant_id', scanned.p->'tenant_id', 'project_id', scanned.p->'project_id',
    'created_at', scanned.p->'created_at', 'source_backend', scanned.p->'source_backend',
    'source_manifest', scanned.p->'source_manifest',
    'comparison', jsonb_build_object('base_manifest', scanned.p->'comparison'->'base_manifest'),
    'capabilities', jsonb_build_object('source', scanned.p->'capabilities'->'source')) END
FROM (
  SELECT page.id, page.p,
    (CASE WHEN COALESCE(page.p->>'source_backend','') = '' THEN 'local' ELSE page.p->>'source_backend' END) = $4
    AND COALESCE(page.p->'capabilities'->'source'->>'available','') = 'true'
    AND (COALESCE(page.p->'source_manifest'->>'digest','') <> ''
         OR (jsonb_typeof(page.p->'source_manifest'->'files') = 'array' AND page.p->'source_manifest'->'files' <> '[]'::jsonb)
         OR COALESCE(page.p->'source_manifest'->>'truncated','') = 'true') AS candidate
  FROM (
    SELECT id, payload || '{}'::jsonb AS p
    FROM project_analyses
    WHERE tenant_id=$1 AND id > $2
    ORDER BY id
    LIMIT $3
  ) page
) scanned
ORDER BY scanned.id`, tenantID.String(), afterID, limit, backend)
		if err != nil {
			return fmt.Errorf("list source relocation candidates: %w", err)
		}
		defer rows.Close()
		for rows.Next() {
			var (
				id        string
				candidate bool
				projected []byte
			)
			if err := rows.Scan(&id, &candidate, &projected); err != nil {
				return fmt.Errorf("scan source relocation candidate: %w", err)
			}
			page.Scanned++
			page.LastScanned = id
			if !candidate {
				continue
			}
			var analysis projectanalysis.Analysis
			if err := json.Unmarshal(projected, &analysis); err != nil || analysis.ID != id {
				analysis = projectanalysis.Analysis{ID: id}
			}
			page.Candidates = append(page.Candidates, analysis)
		}
		return rows.Err()
	})
	return page, err
}

// RelocateSource switches the analysis's source backend under its row lock, only while the analysis still
// names expect.FromBackend and references the same head and base manifests, and appends audit in the same
// transaction.
func (r *ProjectAnalysisStore) RelocateSource(ctx context.Context, tenantID, projectID shared.ID, analysisID string, expect ports.SourceRelocationExpectation, audit ports.AuditEntry) error {
	if tenantID.IsZero() || projectID.IsZero() || strings.TrimSpace(analysisID) == "" {
		return fmt.Errorf("%w: source relocation scope is required", shared.ErrValidation)
	}
	if err := expect.Validate(); err != nil {
		return err
	}
	err := requireTenant(ctx, r.pool, tenantID, func(tx pgx.Tx) error {
		var payload []byte
		if err := tx.QueryRow(ctx, `SELECT payload FROM project_analyses WHERE tenant_id=$1 AND project_id=$2 AND id=$3 FOR UPDATE`, tenantID.String(), projectID.String(), analysisID).Scan(&payload); errors.Is(err, pgx.ErrNoRows) {
			return shared.ErrNotFound
		} else if err != nil {
			return fmt.Errorf("lock project analysis for source relocation: %w", err)
		}
		var analysis projectanalysis.Analysis
		if err := json.Unmarshal(payload, &analysis); err != nil {
			return fmt.Errorf("decode project analysis for source relocation: %w", err)
		}
		if !expect.HoldsFor(analysis) {
			moved := expect
			moved.FromBackend = expect.ToBackend
			if moved.HoldsFor(analysis) {
				return ports.ErrSourceAlreadyRelocated
			}
			return shared.ErrConflict
		}
		// Only source_backend changes; the rest of the payload is kept byte for byte, including fields this
		// binary does not know.
		if _, err := tx.Exec(ctx, `UPDATE project_analyses SET payload=jsonb_set(payload, '{source_backend}', to_jsonb($4::text)) WHERE tenant_id=$1 AND project_id=$2 AND id=$3`, tenantID.String(), projectID.String(), analysisID, expect.ToBackend); err != nil {
			return fmt.Errorf("relocate project analysis source: %w", err)
		}
		return appendOn(ctx, tx, tenantID, true, audit)
	})
	if errors.Is(err, ErrTenantCommit) {
		return fmt.Errorf("%w: commit project analysis source relocation: %v", ports.ErrProjectSourceCommitUncertain, err)
	}
	return err
}
