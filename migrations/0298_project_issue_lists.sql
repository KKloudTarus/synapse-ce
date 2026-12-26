-- +goose Up
-- Portfolio reads need neither the findings nor the file tree. Keep the original
-- payload intact for history, source and baseline reads, including on old binaries.
ALTER TABLE project_analyses
    ADD COLUMN list_summary jsonb GENERATED ALWAYS AS
        (payload - ARRAY['internal_issues','annotations','source_manifest','file_changes',
                         'snapshot','delta','coverage','duplication','coupling','behavioral_hotspots']) STORED,
    ADD COLUMN branch_indexed boolean NOT NULL DEFAULT false,
    ADD COLUMN branch_rule_keys text[] NOT NULL DEFAULT '{}';

CREATE INDEX project_analyses_pending_branch ON project_analyses(tenant_id)
    WHERE NOT branch_indexed AND branch<>'' AND result IS NOT NULL;

-- Counts describe the current projection, not the immutable membership of a scan.
-- A rescan can move a key between analyses or change its type. Triage cannot.
CREATE TABLE project_issue_counts (
    tenant_id text NOT NULL,
    project_id text NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    last_seen_analysis_id text NOT NULL,
    last_seen_at timestamptz NOT NULL,
    issue_type text NOT NULL,
    total bigint NOT NULL,
    PRIMARY KEY (tenant_id, project_id, last_seen_analysis_id, last_seen_at, issue_type)
);
CALL synapse_enable_tenant_rls('project_issue_counts');

-- Apply one net delta per affected bucket, even when a scan updates thousands of keys.
-- Triage-only updates and unchanged retries produce no net delta and touch no count rows.
-- +goose StatementBegin
CREATE FUNCTION count_project_issues() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'INSERT' THEN
        INSERT INTO project_issue_counts
        SELECT tenant_id, project_id, last_seen_analysis_id, last_seen_at, issue_type, count(*)
        FROM new_issues GROUP BY 1,2,3,4,5
        ON CONFLICT (tenant_id, project_id, last_seen_analysis_id, last_seen_at, issue_type)
        DO UPDATE SET total = project_issue_counts.total + EXCLUDED.total;
    ELSIF TG_OP = 'DELETE' THEN
        UPDATE project_issue_counts c SET total = c.total - prev.n
        FROM (SELECT tenant_id, project_id, last_seen_analysis_id, last_seen_at, issue_type, count(*) AS n
              FROM old_issues GROUP BY 1,2,3,4,5) prev
        WHERE c.tenant_id = prev.tenant_id AND c.project_id = prev.project_id
          AND c.last_seen_analysis_id = prev.last_seen_analysis_id
          AND c.last_seen_at = prev.last_seen_at AND c.issue_type = prev.issue_type;
        IF FOUND THEN
            DELETE FROM project_issue_counts c
            USING (SELECT tenant_id, project_id, last_seen_analysis_id, last_seen_at, issue_type
                   FROM old_issues GROUP BY 1,2,3,4,5) prev
            WHERE c.tenant_id = prev.tenant_id AND c.project_id = prev.project_id
              AND c.last_seen_analysis_id = prev.last_seen_analysis_id
              AND c.last_seen_at = prev.last_seen_at AND c.issue_type = prev.issue_type
              AND c.total <= 0;
        END IF;
    ELSIF TG_OP = 'UPDATE' THEN
        WITH delta AS (
            SELECT tenant_id, project_id, last_seen_analysis_id, last_seen_at, issue_type, sum(d) AS d
            FROM (
                SELECT tenant_id, project_id, last_seen_analysis_id, last_seen_at, issue_type, -1::bigint AS d FROM old_issues
                UNION ALL
                SELECT tenant_id, project_id, last_seen_analysis_id, last_seen_at, issue_type, 1::bigint AS d FROM new_issues
            ) t
            GROUP BY 1,2,3,4,5
            HAVING sum(d) < 0
        )
        UPDATE project_issue_counts c SET total = c.total + delta.d
        FROM delta
        WHERE c.tenant_id = delta.tenant_id AND c.project_id = delta.project_id
          AND c.last_seen_analysis_id = delta.last_seen_analysis_id
          AND c.last_seen_at = delta.last_seen_at AND c.issue_type = delta.issue_type;
        IF FOUND THEN
            DELETE FROM project_issue_counts c
            USING (SELECT tenant_id, project_id, last_seen_analysis_id, last_seen_at, issue_type
                   FROM old_issues GROUP BY 1,2,3,4,5) prev
            WHERE c.tenant_id = prev.tenant_id AND c.project_id = prev.project_id
              AND c.last_seen_analysis_id = prev.last_seen_analysis_id
              AND c.last_seen_at = prev.last_seen_at AND c.issue_type = prev.issue_type
              AND c.total <= 0;
        END IF;
        WITH delta AS (
            SELECT tenant_id, project_id, last_seen_analysis_id, last_seen_at, issue_type, sum(d) AS d
            FROM (
                SELECT tenant_id, project_id, last_seen_analysis_id, last_seen_at, issue_type, -1::bigint AS d FROM old_issues
                UNION ALL
                SELECT tenant_id, project_id, last_seen_analysis_id, last_seen_at, issue_type, 1::bigint AS d FROM new_issues
            ) t
            GROUP BY 1,2,3,4,5
            HAVING sum(d) > 0
        )
        INSERT INTO project_issue_counts
        SELECT tenant_id, project_id, last_seen_analysis_id, last_seen_at, issue_type, d
        FROM delta
        ON CONFLICT (tenant_id, project_id, last_seen_analysis_id, last_seen_at, issue_type)
        DO UPDATE SET total = project_issue_counts.total + EXCLUDED.total;
    END IF;
    RETURN NULL;
END;
$$;
-- +goose StatementEnd
CREATE TRIGGER project_issue_count_insert AFTER INSERT ON project_issues
    REFERENCING NEW TABLE AS new_issues FOR EACH STATEMENT EXECUTE FUNCTION count_project_issues();
CREATE TRIGGER project_issue_count_update AFTER UPDATE ON project_issues
    REFERENCING OLD TABLE AS old_issues NEW TABLE AS new_issues FOR EACH STATEMENT EXECUTE FUNCTION count_project_issues();
CREATE TRIGGER project_issue_count_delete AFTER DELETE ON project_issues
    REFERENCING OLD TABLE AS old_issues FOR EACH STATEMENT EXECUTE FUNCTION count_project_issues();

-- +goose StatementBegin
DO $$
DECLARE
    tenant text;
BEGIN
    FOR tenant IN SELECT id FROM tenants WHERE id <> '' LOOP
        PERFORM set_config('app.current_tenant', tenant, true);
        INSERT INTO project_issue_counts
        SELECT tenant_id, project_id, last_seen_analysis_id, last_seen_at, issue_type, count(*)
        FROM project_issues WHERE tenant_id = tenant
        GROUP BY tenant_id, project_id, last_seen_analysis_id, last_seen_at, issue_type;
    END LOOP;
    PERFORM set_config('app.current_tenant', '', true);
END;
$$;
-- +goose StatementEnd

-- One immutable candidate per branch analysis and key. Only project_issues
-- owns triage and stable IDs. Retention removes the projection with its analysis.
CREATE TABLE project_branch_issues (
    tenant_id text NOT NULL,
    project_id text NOT NULL,
    analysis_id text NOT NULL,
    issue_key text NOT NULL,
    rule_key text NOT NULL,
    issue_type text NOT NULL,
    severity text NOT NULL,
    candidate jsonb NOT NULL,
    is_new boolean NOT NULL,
    issue_id text NOT NULL,
    PRIMARY KEY (tenant_id, project_id, analysis_id, issue_key),
    FOREIGN KEY (tenant_id, analysis_id) REFERENCES project_analyses(tenant_id, id) ON DELETE CASCADE
);
CREATE INDEX project_branch_issues_page ON project_branch_issues(tenant_id, project_id, analysis_id, issue_id COLLATE "C" DESC);
CALL synapse_enable_tenant_rls('project_branch_issues');

-- +goose Down
DROP INDEX project_branch_issues_page;
DROP TABLE project_branch_issues;
DROP TRIGGER project_issue_count_delete ON project_issues;
DROP TRIGGER project_issue_count_update ON project_issues;
DROP TRIGGER project_issue_count_insert ON project_issues;
DROP FUNCTION count_project_issues();
DROP TABLE project_issue_counts;
DROP INDEX project_analyses_pending_branch;
ALTER TABLE project_analyses DROP COLUMN branch_rule_keys, DROP COLUMN branch_indexed, DROP COLUMN list_summary;
