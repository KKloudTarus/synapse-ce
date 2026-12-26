-- +goose Up
-- Contract release for recon_runs. 0289 gave every row its tenant, and the store from that release
-- reads and writes recon_runs only inside a bound tenant. This release enforces it: tenant_id NOT NULL
-- and forced row-level security. The release that carries 0289 must be deployed before this one: a
-- binary from before 0289 reads recon_runs on the raw pool with no tenant bound, and forced row-level
-- security would hide every run from it.
--
-- As in 0144, a NOSUPERUSER NOBYPASSRLS owner cannot validate the foreign key
-- while FORCE hides the parent rows. Lock the parent before the child, following
-- engagement delete order. NO FORCE exempts only the owner, inside this transaction.
-- The exclusive locks prevent other sessions from observing the temporary change.
SET LOCAL lock_timeout = '5s';
LOCK TABLE engagements IN ACCESS EXCLUSIVE MODE;
LOCK TABLE recon_runs IN ACCESS EXCLUSIVE MODE;
LOCK TABLE scan_run_engagement_tenants IN SHARE ROW EXCLUSIVE MODE;
ALTER TABLE engagements NO FORCE ROW LEVEL SECURITY;

-- The trigger looks up the same bridge that was missing during the 0289 backfill.
-- Recover unresolved rows from the authoritative parent without changing any
-- nonempty binding. A stale binding must fail validation before any deletion.
ALTER TABLE recon_runs DISABLE TRIGGER trg_assign_recon_run_tenant;
UPDATE recon_runs r
   SET tenant_id = e.tenant_id
  FROM engagements e
 WHERE r.engagement_id = e.id
   AND (r.tenant_id IS NULL OR r.tenant_id = '');
ALTER TABLE recon_runs ENABLE TRIGGER trg_assign_recon_run_tenant;
ALTER TABLE recon_runs ALTER COLUMN tenant_id SET NOT NULL;
ALTER TABLE recon_runs VALIDATE CONSTRAINT fk_recon_runs_engagement_tenant;
ALTER TABLE engagements FORCE ROW LEVEL SECURITY;

-- Rebuild missing bridge rows from validated bindings so later writes can resolve the
-- engagement. An inconsistent existing bridge also serves other stores. Stop for repair
-- instead of silently changing their ownership data.
INSERT INTO scan_run_engagement_tenants (engagement_id, tenant_id)
SELECT DISTINCT engagement_id, tenant_id FROM recon_runs WHERE tenant_id <> ''
ON CONFLICT (engagement_id) DO NOTHING;

-- +goose StatementBegin
DO $$
DECLARE
    v_orphans BIGINT;
BEGIN
    IF EXISTS (
        SELECT FROM recon_runs r
        JOIN scan_run_engagement_tenants b ON b.engagement_id = r.engagement_id
        WHERE b.tenant_id <> r.tenant_id
    ) THEN
        RAISE EXCEPTION 'migration 0301: engagement bridge disagrees with validated recon run ownership';
    END IF;
    DELETE FROM recon_runs WHERE tenant_id = '';
    GET DIAGNOSTICS v_orphans = ROW_COUNT;
    IF v_orphans > 0 THEN
        RAISE NOTICE 'migration 0301: deleted % recon_runs rows on the legacy empty tenant', v_orphans;
    END IF;
END $$;
-- +goose StatementEnd
CALL synapse_enable_tenant_rls('recon_runs');

-- +goose Down
-- Rows deleted on the way up are not restored: no tenant owned their engagement.
SET LOCAL lock_timeout = '5s';
DROP POLICY IF EXISTS recon_runs_tenant_isolation ON recon_runs;
ALTER TABLE recon_runs NO FORCE ROW LEVEL SECURITY;
ALTER TABLE recon_runs DISABLE ROW LEVEL SECURITY;
ALTER TABLE recon_runs ALTER COLUMN tenant_id DROP NOT NULL;
