-- +goose Up
-- Contract release for recon_runs. 0289 gave every row its tenant, and the store from that release
-- reads and writes recon_runs only inside a bound tenant. This release enforces it: tenant_id NOT NULL
-- and forced row-level security. The release that carries 0289 must be deployed before this one: a
-- binary from before 0289 reads recon_runs on the raw pool with no tenant bound, and forced row-level
-- security would hide every run from it.
--
-- 0289 left a row's tenant NULL when the 0144 bridge had no row for its engagement. The engagement still
-- exists (recon_runs.engagement_id cascades on delete), so it names the owner. This release reads
-- engagements directly, one tenant at a time, because engagements forces row-level security on its owner
-- too. The 0289 trigger refuses any write whose engagement has no bridge row, so it is disabled for that
-- pass only.
--
-- The composite key fk_recon_runs_engagement_tenant stays NOT VALID, as 0275 left the scan_runs one:
-- PostgreSQL validates a foreign key as the table owner outside row-level security, so validating it would
-- read every tenant's engagements with that table's forced policy lifted. The 0289 trigger already
-- refuses a run whose tenant disagrees with its engagement's, and the pass below takes each row's tenant
-- from its own engagement.
SET LOCAL lock_timeout = '5s';

ALTER TABLE recon_runs DISABLE TRIGGER trg_assign_recon_run_tenant;
-- +goose StatementBegin
DO $$
DECLARE
    t TEXT;
    v_resolved BIGINT := 0;
    v_rows BIGINT;
BEGIN
    FOR t IN SELECT id FROM tenants WHERE id <> '' LOOP
        PERFORM set_config('app.current_tenant', t, true);
        UPDATE recon_runs r
           SET tenant_id = e.tenant_id
          FROM engagements e
         WHERE e.id = r.engagement_id
           AND e.tenant_id = t
           AND (r.tenant_id IS NULL OR r.tenant_id = '');
        GET DIAGNOSTICS v_rows = ROW_COUNT;
        v_resolved := v_resolved + v_rows;
    END LOOP;
    PERFORM set_config('app.current_tenant', '', true);
    IF v_resolved > 0 THEN
        RAISE NOTICE 'migration 0294: attributed % recon_runs rows to the tenant of their engagement', v_resolved;
    END IF;
END $$;
-- +goose StatementEnd
ALTER TABLE recon_runs ENABLE TRIGGER trg_assign_recon_run_tenant;

-- engagements.tenant_id references tenants(id), so a row still without a tenant belongs to an engagement
-- on the legacy empty tenant that 0002 seeded and 0066 emptied. Row-level security denies the empty
-- tenant, so no bound tenant can read that engagement or this run, and forced row-level security would
-- keep the run unreadable. It is deleted rather than kept as unattributed history. The evidence a run
-- sealed lives in the evidence chain, not here.
-- +goose StatementBegin
DO $$
DECLARE
    v_orphans BIGINT;
BEGIN
    SELECT count(*) INTO v_orphans FROM recon_runs WHERE tenant_id IS NULL OR tenant_id = '';
    IF v_orphans > 0 THEN
        RAISE NOTICE 'migration 0294: deleting % recon_runs rows whose engagement has no tenant', v_orphans;
    END IF;
END $$;
-- +goose StatementEnd
DELETE FROM recon_runs WHERE tenant_id IS NULL OR tenant_id = '';
ALTER TABLE recon_runs ALTER COLUMN tenant_id SET NOT NULL;
CALL synapse_enable_tenant_rls('recon_runs');

-- +goose Down
-- Rows deleted on the way up are not restored: no tenant owned their engagement.
SET LOCAL lock_timeout = '5s';
DROP POLICY IF EXISTS recon_runs_tenant_isolation ON recon_runs;
ALTER TABLE recon_runs NO FORCE ROW LEVEL SECURITY;
ALTER TABLE recon_runs DISABLE ROW LEVEL SECURITY;
ALTER TABLE recon_runs ALTER COLUMN tenant_id DROP NOT NULL;
