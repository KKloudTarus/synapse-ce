-- +goose Up
ALTER TABLE project_analyses
    ADD COLUMN list_summary jsonb,
    ADD COLUMN branch_indexed boolean NOT NULL DEFAULT false,
    ADD COLUMN branch_rule_keys text[] NOT NULL DEFAULT '{}';
ALTER TABLE project_issues ADD COLUMN counts_indexed boolean NOT NULL DEFAULT false;

-- +goose StatementBegin
CREATE FUNCTION update_project_list_summary() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    NEW.list_summary := NEW.payload - ARRAY['internal_issues','annotations','source_manifest','file_changes',
        'snapshot','delta','coverage','duplication','coupling','behavioral_hotspots'];
    RETURN NEW;
END;
$$;
-- +goose StatementEnd
CREATE TRIGGER project_analysis_summary BEFORE INSERT OR UPDATE OF payload ON project_analyses
    FOR EACH ROW EXECUTE FUNCTION update_project_list_summary();

-- +goose StatementBegin
CREATE FUNCTION mark_project_issue_counted() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    NEW.counts_indexed := true;
    RETURN NEW;
END;
$$;
-- +goose StatementEnd
CREATE TRIGGER project_issue_count_marker BEFORE INSERT OR UPDATE ON project_issues
    FOR EACH ROW EXECUTE FUNCTION mark_project_issue_counted();

CREATE TABLE project_list_backfill (singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton), ready boolean NOT NULL);
INSERT INTO project_list_backfill (singleton, ready) VALUES (true, false);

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

-- Preserve existing runtime writers during a migrate-first rollout.
-- +goose StatementBegin
DO $$
DECLARE grant_entry record;
BEGIN
    FOR grant_entry IN
        SELECT DISTINCT a.grantee FROM pg_class c
        CROSS JOIN LATERAL aclexplode(c.relacl) a
        WHERE c.oid='project_list_backfill'::regclass AND a.grantee <> c.relowner
          AND a.privilege_type IN ('INSERT','UPDATE','DELETE','TRUNCATE')
    LOOP
        EXECUTE format('REVOKE INSERT, UPDATE, DELETE, TRUNCATE ON project_list_backfill FROM %s',
            CASE WHEN grant_entry.grantee=0 THEN 'PUBLIC' ELSE quote_ident(pg_get_userbyid(grant_entry.grantee)) END);
    END LOOP;
    FOR grant_entry IN
        SELECT DISTINCT a.grantee FROM pg_class c
        CROSS JOIN LATERAL aclexplode(c.relacl) a
        WHERE c.oid='project_issue_counts'::regclass AND a.grantee <> c.relowner
    LOOP
        EXECUTE format('REVOKE ALL ON project_issue_counts FROM %s',
            CASE WHEN grant_entry.grantee=0 THEN 'PUBLIC' ELSE quote_ident(pg_get_userbyid(grant_entry.grantee)) END);
    END LOOP;
    FOR grant_entry IN
        SELECT a.grantee FROM pg_class c
        CROSS JOIN LATERAL aclexplode(c.relacl) a
        WHERE c.oid='project_issues'::regclass AND a.grantee <> c.relowner AND a.grantee <> 0
          AND a.privilege_type IN ('SELECT','INSERT','UPDATE','DELETE')
        GROUP BY a.grantee HAVING count(DISTINCT a.privilege_type)=4
    LOOP
        EXECUTE format('GRANT SELECT, INSERT, UPDATE, DELETE ON project_issue_counts TO %I', pg_get_userbyid(grant_entry.grantee));
        EXECUTE format('GRANT SELECT ON project_list_backfill TO %I', pg_get_userbyid(grant_entry.grantee));
    END LOOP;
END;
$$;
-- +goose StatementEnd


-- Apply one net delta per affected bucket, even when a scan updates thousands of keys.
-- Triage-only updates and unchanged retries produce no net delta and touch no count rows.
-- +goose StatementBegin
CREATE FUNCTION count_project_issues() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'INSERT' THEN
        INSERT INTO project_issue_counts
        SELECT tenant_id, project_id, last_seen_analysis_id, last_seen_at, issue_type, count(*)
        FROM new_issues WHERE counts_indexed GROUP BY 1,2,3,4,5
        ON CONFLICT (tenant_id, project_id, last_seen_analysis_id, last_seen_at, issue_type)
        DO UPDATE SET total = project_issue_counts.total + EXCLUDED.total;
    ELSIF TG_OP = 'DELETE' THEN
        UPDATE project_issue_counts c SET total = c.total - prev.n
        FROM (SELECT tenant_id, project_id, last_seen_analysis_id, last_seen_at, issue_type, count(*) AS n
              FROM old_issues WHERE counts_indexed GROUP BY 1,2,3,4,5) prev
        WHERE c.tenant_id = prev.tenant_id AND c.project_id = prev.project_id
          AND c.last_seen_analysis_id = prev.last_seen_analysis_id
          AND c.last_seen_at = prev.last_seen_at AND c.issue_type = prev.issue_type;
        IF FOUND THEN
            DELETE FROM project_issue_counts c
            USING (SELECT tenant_id, project_id, last_seen_analysis_id, last_seen_at, issue_type
                   FROM old_issues WHERE counts_indexed GROUP BY 1,2,3,4,5) prev
            WHERE c.tenant_id = prev.tenant_id AND c.project_id = prev.project_id
              AND c.last_seen_analysis_id = prev.last_seen_analysis_id
              AND c.last_seen_at = prev.last_seen_at AND c.issue_type = prev.issue_type
              AND c.total <= 0;
        END IF;
    ELSIF TG_OP = 'UPDATE' THEN
        WITH delta AS (
            SELECT tenant_id, project_id, last_seen_analysis_id, last_seen_at, issue_type, sum(d) AS d
            FROM (
                SELECT tenant_id, project_id, last_seen_analysis_id, last_seen_at, issue_type, -1::bigint AS d FROM old_issues WHERE counts_indexed
                UNION ALL
                SELECT tenant_id, project_id, last_seen_analysis_id, last_seen_at, issue_type, 1::bigint AS d FROM new_issues WHERE counts_indexed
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
                   FROM old_issues WHERE counts_indexed GROUP BY 1,2,3,4,5) prev
            WHERE c.tenant_id = prev.tenant_id AND c.project_id = prev.project_id
              AND c.last_seen_analysis_id = prev.last_seen_analysis_id
              AND c.last_seen_at = prev.last_seen_at AND c.issue_type = prev.issue_type
              AND c.total <= 0;
        END IF;
        WITH delta AS (
            SELECT tenant_id, project_id, last_seen_analysis_id, last_seen_at, issue_type, sum(d) AS d
            FROM (
                SELECT tenant_id, project_id, last_seen_analysis_id, last_seen_at, issue_type, -1::bigint AS d FROM old_issues WHERE counts_indexed
                UNION ALL
                SELECT tenant_id, project_id, last_seen_analysis_id, last_seen_at, issue_type, 1::bigint AS d FROM new_issues WHERE counts_indexed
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
DROP TABLE project_list_backfill;
DROP TRIGGER project_issue_count_marker ON project_issues;
DROP FUNCTION mark_project_issue_counted();
ALTER TABLE project_issues DROP COLUMN counts_indexed;
DROP TRIGGER project_analysis_summary ON project_analyses;
DROP FUNCTION update_project_list_summary();
ALTER TABLE project_analyses DROP COLUMN branch_rule_keys, DROP COLUMN branch_indexed, DROP COLUMN list_summary;
