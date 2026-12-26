-- +goose NO TRANSACTION
-- +goose Up
DROP INDEX CONCURRENTLY IF EXISTS project_analyses_pending_summary;
CREATE INDEX CONCURRENTLY project_analyses_pending_summary ON project_analyses(tenant_id)
    WHERE list_summary IS NULL;
DROP INDEX CONCURRENTLY IF EXISTS project_issues_pending_counts;
CREATE INDEX CONCURRENTLY project_issues_pending_counts ON project_issues(tenant_id)
    WHERE NOT counts_indexed;

-- +goose Down
DROP INDEX CONCURRENTLY IF EXISTS project_issues_pending_counts;
DROP INDEX CONCURRENTLY IF EXISTS project_analyses_pending_summary;
