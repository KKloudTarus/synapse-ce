package postgres

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/KKloudTarus/synapse-ce/internal/domain/integration"
	"github.com/KKloudTarus/synapse-ce/internal/domain/projectanalysis"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

// ProjectAnalysisStore persists immutable Project analysis snapshots and, through the hotspot and
// issue files in this package, their projections. project_analyses and every projection table are
// RLS-protected (migration 0129), so each statement runs inside requireTenant and keeps its own
// tenant_id predicate.
//
// The pre-0129 reads branched to a tenant-free WHERE whenever the caller passed a zero tenant,
// which widened the query instead of denying it. Those branches are gone: a missing tenant is a
// validation error.
type ProjectAnalysisStore struct{ pool *pgxpool.Pool }

// wholeProject excludes the analyses Analysis.ChangedLinesOnly reports.
// It reads the payload, which can be hundreds of kilobytes, so a query that uses it walks an index from the
// newest analysis and stops at the first match.
const wholeProject = ` AND NOT payload` + wholePredicate
const wholeSummary = ` AND NOT list_summary` + wholePredicate
const wholePredicate = ` @> '{"rating":{"gaps":[{"missing":[{"check":"static_analysis","reason":"changed_lines"}]}]}}'`

const latestForProjectsSQL = `SELECT p.project_id, latest.payload FROM unnest($2::text[]) AS p(project_id)
	CROSS JOIN LATERAL (
		SELECT payload FROM project_analyses WHERE tenant_id=$1 AND project_id=p.project_id` + wholeProject + `
		ORDER BY created_at DESC, id COLLATE "C" DESC LIMIT 1
	) AS latest`

const latestSummariesSQL = `SELECT p.project_id, latest.list_summary FROM unnest($2::text[]) AS p(project_id)
	CROSS JOIN LATERAL (
		SELECT list_summary FROM project_analyses WHERE tenant_id=$1 AND project_id=p.project_id` + wholeSummary + `
		ORDER BY created_at DESC, id COLLATE "C" DESC LIMIT 1
	) AS latest`

func NewProjectAnalysisStore(pool *pgxpool.Pool) *ProjectAnalysisStore {
	return &ProjectAnalysisStore{pool: pool}
}

var _ ports.ProjectAnalysisStore = (*ProjectAnalysisStore)(nil)
var _ ports.ProjectAnalysisFileStore = (*ProjectAnalysisStore)(nil)
var _ ports.IntegrationAnalysisMatcher = (*ProjectAnalysisStore)(nil)

func (r *ProjectAnalysisStore) MatchIntegrationAnalysis(ctx context.Context, projectID shared.ID, revision string) (analysisID shared.ID, state integration.CorrelationState, err error) {
	tenantID, ok := shared.TenantFrom(ctx)
	revision = strings.TrimSpace(revision)
	if !ok || projectID.IsZero() || revision == "" {
		return "", integration.CorrelationMissing, nil
	}
	var matches []shared.ID
	err = WithContextTenant(ctx, r.pool, func(tx pgx.Tx) error {
		rows, queryErr := tx.Query(ctx, `SELECT id FROM project_analyses WHERE tenant_id=$1 AND project_id=$2
			AND ((payload->>'source_commit')=$3 OR (payload#>>'{source_revision,head}')=$3)
			ORDER BY created_at DESC,id COLLATE "C" DESC LIMIT 2`, tenantID.String(), projectID.String(), revision)
		if queryErr != nil {
			return fmt.Errorf("match integration analysis: %w", queryErr)
		}
		defer rows.Close()
		for rows.Next() {
			var id shared.ID
			if scanErr := rows.Scan(&id); scanErr != nil {
				return scanErr
			}
			matches = append(matches, id)
		}
		return rows.Err()
	})
	if err != nil {
		return "", "", err
	}
	switch len(matches) {
	case 0:
		return "", integration.CorrelationMissing, nil
	case 1:
		return matches[0], integration.CorrelationLinked, nil
	default:
		return "", integration.CorrelationAmbiguous, nil
	}
}

func (r *ProjectAnalysisStore) Save(ctx context.Context, analysis projectanalysis.Analysis) error {
	return r.SaveWithResult(ctx, analysis, nil)
}

func (r *ProjectAnalysisStore) SaveWithResult(ctx context.Context, analysis projectanalysis.Analysis, result []byte) error {
	payload, err := json.Marshal(analysis)
	if err != nil {
		return fmt.Errorf("marshal project analysis: %w", err)
	}
	return requireTenant(ctx, r.pool, shared.ID(analysis.TenantID), func(tx pgx.Tx) error {
		inserted, err := insertProjectAnalysis(ctx, tx, analysis, payload, result)
		if err != nil || !inserted {
			return err
		}
		_, err = indexBranchIssues(ctx, tx, analysis, result, nil)
		return err
	})
}

func insertProjectAnalysis(ctx context.Context, tx pgx.Tx, analysis projectanalysis.Analysis, payload, result []byte) (bool, error) {
	tag, err := tx.Exec(ctx, `INSERT INTO project_analyses (id, tenant_id, project_id, branch, created_at, payload, result, branch_indexed)
		VALUES ($1,$2,$3,$4,$5,$6,$7,true) ON CONFLICT (id) DO NOTHING`,
		analysis.ID, analysis.TenantID, analysis.ProjectID, analysis.Branch(), analysis.CreatedAt, payload, result)
	if err != nil {
		return false, fmt.Errorf("insert project analysis: %w", err)
	}
	return tag.RowsAffected() > 0, nil
}

func (r *ProjectAnalysisStore) LatestForProjects(ctx context.Context, tenantID shared.ID, projectIDs []shared.ID) (map[shared.ID]projectanalysis.Analysis, error) {
	return r.latestForProjects(ctx, tenantID, projectIDs, latestForProjectsSQL)
}

func (r *ProjectAnalysisStore) LatestProjectSummaries(ctx context.Context, tenantID shared.ID, projectIDs []shared.ID) (map[shared.ID]projectanalysis.Analysis, error) {
	return r.latestForProjects(ctx, tenantID, projectIDs, latestSummariesSQL)
}

func (r *ProjectAnalysisStore) latestForProjects(ctx context.Context, tenantID shared.ID, projectIDs []shared.ID, query string) (map[shared.ID]projectanalysis.Analysis, error) {
	ids := make([]string, len(projectIDs))
	for i, id := range projectIDs {
		ids[i] = id.String()
	}
	if len(ids) == 0 {
		return map[shared.ID]projectanalysis.Analysis{}, nil
	}
	out := map[shared.ID]projectanalysis.Analysis{}
	if err := requireTenant(ctx, r.pool, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, query, tenantID.String(), ids)
		if err != nil {
			return fmt.Errorf("list latest project analyses: %w", err)
		}
		defer rows.Close()
		for rows.Next() {
			var id string
			var payload []byte
			if err := rows.Scan(&id, &payload); err != nil {
				return fmt.Errorf("scan latest project analysis: %w", err)
			}
			var analysis projectanalysis.Analysis
			if err := json.Unmarshal(payload, &analysis); err != nil {
				return fmt.Errorf("decode project analysis: %w", err)
			}
			out[shared.ID(id)] = analysis
		}
		return rows.Err()
	}); err != nil {
		return nil, err
	}
	return out, nil
}

func (r *ProjectAnalysisStore) LatestWithResult(ctx context.Context, tenantID, projectID shared.ID, branch string) (projectanalysis.Analysis, []byte, error) {
	var (
		analysis projectanalysis.Analysis
		result   []byte
	)
	if err := requireTenant(ctx, r.pool, tenantID, func(tx pgx.Tx) error {
		var payload []byte
		query := `SELECT payload, result FROM project_analyses WHERE tenant_id=$1 AND project_id=$2 AND result IS NOT NULL` + wholeProject
		args := []any{tenantID.String(), projectID.String()}
		if branch != "" {
			query += ` AND branch=$3`
			args = append(args, branch)
		}
		query += ` ORDER BY created_at DESC, id COLLATE "C" DESC LIMIT 1`
		err := tx.QueryRow(ctx, query, args...).
			Scan(&payload, &result)
		if errors.Is(err, pgx.ErrNoRows) {
			return shared.ErrNotFound
		}
		if err != nil {
			return fmt.Errorf("latest project analysis: %w", err)
		}
		if err := json.Unmarshal(payload, &analysis); err != nil {
			return fmt.Errorf("decode project analysis: %w", err)
		}
		return nil
	}); err != nil {
		return projectanalysis.Analysis{}, nil, err
	}
	return analysis, result, nil
}

func (r *ProjectAnalysisStore) Latest(ctx context.Context, tenantID, projectID shared.ID, branch string) (projectanalysis.Analysis, error) {
	var analysis projectanalysis.Analysis
	if err := requireTenant(ctx, r.pool, tenantID, func(tx pgx.Tx) error {
		query := `SELECT payload FROM project_analyses WHERE tenant_id=$1 AND project_id=$2` + wholeProject
		args := []any{tenantID.String(), projectID.String()}
		if branch != "" {
			query += ` AND branch=$3`
			args = append(args, branch)
		}
		query += ` ORDER BY created_at DESC, id COLLATE "C" DESC LIMIT 1`
		found, err := scanProjectAnalysis(tx.QueryRow(ctx, query, args...))
		if errors.Is(err, pgx.ErrNoRows) {
			return shared.ErrNotFound
		}
		if err != nil {
			return fmt.Errorf("latest project analysis: %w", err)
		}
		analysis = found
		return nil
	}); err != nil {
		return projectanalysis.Analysis{}, err
	}
	return analysis, nil
}

func (r *ProjectAnalysisStore) List(ctx context.Context, tenantID, projectID shared.ID, branch string, limit int, beforeCreatedAt time.Time, beforeID shared.ID) ([]projectanalysis.Analysis, bool, error) {
	cursor := beforeCreatedAt
	if beforeCreatedAt.IsZero() {
		cursor = time.Date(9999, 12, 31, 23, 59, 59, 999999999, time.UTC)
	}
	out := make([]projectanalysis.Analysis, 0, limit+1)
	if err := requireTenant(ctx, r.pool, tenantID, func(tx pgx.Tx) error {
		query := `SELECT payload FROM project_analyses
			WHERE tenant_id=$1 AND project_id=$2 AND (created_at < $3 OR (created_at = $3 AND id COLLATE "C" < $4))`
		args := []any{tenantID.String(), projectID.String(), cursor, beforeID.String()}
		if branch != "" {
			args = append(args, branch)
			query += fmt.Sprintf(" AND branch=$%d", len(args))
		}
		args = append(args, limit+1)
		query += fmt.Sprintf(` ORDER BY created_at DESC, id COLLATE "C" DESC LIMIT $%d`, len(args))
		rows, err := tx.Query(ctx, query, args...)
		if err != nil {
			return fmt.Errorf("list project analyses: %w", err)
		}
		defer rows.Close()
		for rows.Next() {
			analysis, err := scanProjectAnalysis(rows)
			if err != nil {
				return err
			}
			out = append(out, analysis)
		}
		return rows.Err()
	}); err != nil {
		return nil, false, err
	}
	hasMore := len(out) > limit
	if hasMore {
		out = out[:limit]
	}
	return out, hasMore, nil
}

// Branches returns the distinct branch values recorded for the project, sorted.
// PruneBranchAnalyses deletes all but the newest keep analyses on one branch, tenant-scoped, and spares the
// newest whole-Project one. It uses the
// (tenant_id, project_id, branch, created_at DESC, id DESC) index from migration 0136, and orders id with
// COLLATE "C" to match that index and List's tie-break so exactly the newest keep rows survive.
func (r *ProjectAnalysisStore) PruneBranchAnalyses(ctx context.Context, tenantID, projectID shared.ID, branch string, keep int) (int, error) {
	if keep < 1 {
		return 0, nil
	}
	deleted := 0
	if err := requireTenant(ctx, r.pool, tenantID, func(tx pgx.Tx) error {
		ct, err := tx.Exec(ctx, `DELETE FROM project_analyses
			WHERE tenant_id=$1 AND project_id=$2 AND branch=$3
			  AND id NOT IN (
				SELECT id FROM project_analyses
				WHERE tenant_id=$1 AND project_id=$2 AND branch=$3
				ORDER BY created_at DESC, id COLLATE "C" DESC
				LIMIT $4
			  )
			  AND id NOT IN (
				SELECT id FROM project_analyses
				WHERE tenant_id=$1 AND project_id=$2 AND branch=$3`+wholeProject+`
				ORDER BY created_at DESC, id COLLATE "C" DESC
				LIMIT 1
			  )`, tenantID.String(), projectID.String(), branch, keep)
		if err != nil {
			return fmt.Errorf("prune project analysis branch: %w", err)
		}
		deleted = int(ct.RowsAffected())
		return nil
	}); err != nil {
		return 0, err
	}
	return deleted, nil
}

func (r *ProjectAnalysisStore) Branches(ctx context.Context, tenantID, projectID shared.ID) ([]string, error) {
	out := make([]string, 0)
	if err := requireTenant(ctx, r.pool, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT DISTINCT branch FROM project_analyses WHERE tenant_id=$1 AND project_id=$2 ORDER BY branch`, tenantID.String(), projectID.String())
		if err != nil {
			return fmt.Errorf("list project analysis branches: %w", err)
		}
		defer rows.Close()
		for rows.Next() {
			var branch string
			if err := rows.Scan(&branch); err != nil {
				return fmt.Errorf("scan project analysis branch: %w", err)
			}
			out = append(out, branch)
		}
		return rows.Err()
	}); err != nil {
		return nil, err
	}
	return out, nil
}

func (r *ProjectAnalysisStore) Get(ctx context.Context, tenantID, projectID, analysisID shared.ID) (projectanalysis.Analysis, error) {
	var analysis projectanalysis.Analysis
	if err := requireTenant(ctx, r.pool, tenantID, func(tx pgx.Tx) error {
		found, err := scanProjectAnalysis(tx.QueryRow(ctx, `SELECT payload FROM project_analyses WHERE tenant_id=$1 AND project_id=$2 AND id=$3`, tenantID.String(), projectID.String(), analysisID.String()))
		if errors.Is(err, pgx.ErrNoRows) {
			return shared.ErrNotFound
		}
		if err != nil {
			return fmt.Errorf("get project analysis: %w", err)
		}
		analysis = found
		return nil
	}); err != nil {
		return projectanalysis.Analysis{}, err
	}
	return analysis, nil
}

// analysisForFileSQL selects in the database, because decoding the whole payload grows with the project.
const analysisForFileSQL = `
SELECT (payload - ARRAY['snapshot','annotations','file_changes','coverage','duplication','internal_issues','coupling','behavioral_hotspots'])
  || jsonb_build_object(
    'snapshot', jsonb_build_object('nodes', jsonb_path_query_array(payload, '$.snapshot.nodes[*] ? (@.path == $path)', vars)),
    'annotations', jsonb_path_query_array(payload, '$.annotations[*] ? (@.location.file == $path)', vars),
    'file_changes', jsonb_path_query_array(payload, '$.file_changes[*] ? (@.new_path == $path || @.old_path == $path)', vars),
    'coverage', CASE WHEN payload #> ARRAY['coverage','lines',$4::text] IS NOT NULL
      THEN jsonb_build_object('lines', jsonb_build_object($4::text, payload #> ARRAY['coverage','lines',$4::text])) END,
    'duplication', jsonb_build_object('blocks', jsonb_path_query_array(payload, '$.duplication.blocks[*] ? (exists (@.occurrences[*] ? (@.file == $path)))', vars)))
FROM project_analyses, LATERAL (SELECT jsonb_build_object('path', $4::text) AS vars) v
WHERE tenant_id=$1 AND project_id=$2 AND id=$3`

// GetForFile satisfies ports.ProjectAnalysisFileStore.
func (r *ProjectAnalysisStore) GetForFile(ctx context.Context, tenantID, projectID, analysisID shared.ID, path string) (projectanalysis.Analysis, error) {
	var payload []byte
	if err := requireTenant(ctx, r.pool, tenantID, func(tx pgx.Tx) error {
		err := tx.QueryRow(ctx, analysisForFileSQL, tenantID.String(), projectID.String(), analysisID.String(), path).Scan(&payload)
		if errors.Is(err, pgx.ErrNoRows) {
			return shared.ErrNotFound
		}
		if err != nil {
			return fmt.Errorf("get project analysis for a file: %w", err)
		}
		return nil
	}); err != nil {
		return projectanalysis.Analysis{}, err
	}
	return decodeProjectAnalysis(payload)
}

func scanProjectAnalysis(row rowScanner) (projectanalysis.Analysis, error) {
	var payload []byte
	if err := row.Scan(&payload); err != nil {
		return projectanalysis.Analysis{}, err
	}
	return decodeProjectAnalysis(payload)
}

func decodeProjectAnalysis(payload []byte) (projectanalysis.Analysis, error) {
	var analysis projectanalysis.Analysis
	if err := json.Unmarshal(payload, &analysis); err != nil {
		return projectanalysis.Analysis{}, fmt.Errorf("decode project analysis: %w", err)
	}
	return analysis, nil
}
