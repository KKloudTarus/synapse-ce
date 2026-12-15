-- +goose Up
-- Expand release for recon_runs (#2007). The table predates tenant columns: its rows carried only an
-- engagement id, and the store read them by id or engagement on the raw pool with no tenant predicate.
-- The HTTP routes checked the engagement first, so service-level ownership held while the storage
-- layer itself answered any caller. This release gives every row its tenant, and the store now binds
-- and filters by it. Forced row-level security follows in a contract release, once no deployed binary
-- reads recon_runs outside a bound tenant; binaries before this release do so on the raw pool.
--
-- tenant_id stays nullable here. A binary from before this migration inserts without it; the trigger
-- below fills it from the owning engagement and refuses a row whose stated tenant disagrees. That also
-- stops a caller in one tenant moving another tenant's run through the id upsert.
SET LOCAL lock_timeout = '5s';

-- Engagements first, as an engagement delete locks it before cascading into recon_runs. Taking the two
-- tables in the other order could deadlock with that delete while the foreign key below is added.
LOCK TABLE engagements IN SHARE ROW EXCLUSIVE MODE;

ALTER TABLE recon_runs ADD COLUMN IF NOT EXISTS tenant_id TEXT;

-- The backfill reads the 0144 engagement-tenant bridge rather than engagements. The bridge mirrors every
-- engagement's tenant, is kept in sync by trigger, and has no row-level security, so this all-tenant join
-- needs no lifting of the forced policy on engagements. recon_runs.engagement_id cascades on engagement
-- delete, so every existing row has an engagement and therefore a bridge row.
UPDATE recon_runs r
   SET tenant_id = b.tenant_id
  FROM scan_run_engagement_tenants b
 WHERE b.engagement_id = r.engagement_id
   AND r.tenant_id IS NULL
   AND b.tenant_id IS NOT NULL AND b.tenant_id <> '';

-- Created after the backfill, so the backfill does not maintain it row by row. It serves the tenant-bound
-- engagement listing (newest first) and the contract release's policy.
CREATE INDEX IF NOT EXISTS idx_recon_runs_tenant_engagement ON recon_runs (tenant_id, engagement_id, started_at DESC);

-- +goose StatementBegin
CREATE OR REPLACE FUNCTION fn_assign_recon_run_tenant()
RETURNS TRIGGER
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
DECLARE
    owner_tenant TEXT;
BEGIN
    -- The 0144 bridge mirrors every engagement's tenant and is readable without a tenant bound,
    -- which an all-tenant lookup inside FORCE-RLS engagements is not.
    SELECT tenant_id INTO owner_tenant
      FROM public.scan_run_engagement_tenants
     WHERE engagement_id = NEW.engagement_id;
    IF owner_tenant IS NULL OR owner_tenant = '' THEN
        RAISE EXCEPTION 'recon_runs tenant cannot be resolved for engagement %', NEW.engagement_id;
    END IF;
    IF NEW.tenant_id IS NULL OR NEW.tenant_id = '' THEN
        NEW.tenant_id := owner_tenant;
    ELSIF NEW.tenant_id <> owner_tenant THEN
        RAISE EXCEPTION 'recon_runs tenant conflicts with engagement %', NEW.engagement_id;
    END IF;
    IF TG_OP = 'UPDATE' AND OLD.tenant_id IS NOT NULL AND OLD.tenant_id <> NEW.tenant_id THEN
        RAISE EXCEPTION 'recon_runs tenant is immutable for run %', OLD.id;
    END IF;
    RETURN NEW;
END;
$$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION fn_assign_recon_run_tenant() FROM PUBLIC;
DROP TRIGGER IF EXISTS trg_assign_recon_run_tenant ON recon_runs;
CREATE TRIGGER trg_assign_recon_run_tenant
BEFORE INSERT OR UPDATE ON recon_runs
FOR EACH ROW
EXECUTE FUNCTION fn_assign_recon_run_tenant();

-- The composite key ties every new row to its engagement's tenant, as 0275 does for scan_runs and 0286 for
-- detections. It is NOT VALID: PostgreSQL checks a foreign key as the table owner outside row-level
-- security, and validating it would read engagements across tenants with that table's forced policy
-- lifted. The backfill above already took each row's tenant from its own engagement. It cascades like the
-- existing engagement key, so deleting an engagement still removes its recon history.
ALTER TABLE recon_runs ADD CONSTRAINT fk_recon_runs_engagement_tenant
    FOREIGN KEY (tenant_id, engagement_id) REFERENCES engagements(tenant_id, id) ON DELETE CASCADE NOT VALID;

-- +goose Down
SET LOCAL lock_timeout = '5s';
ALTER TABLE recon_runs DROP CONSTRAINT IF EXISTS fk_recon_runs_engagement_tenant;
DROP TRIGGER IF EXISTS trg_assign_recon_run_tenant ON recon_runs;
DROP FUNCTION IF EXISTS fn_assign_recon_run_tenant();
DROP INDEX IF EXISTS idx_recon_runs_tenant_engagement;
ALTER TABLE recon_runs DROP COLUMN IF EXISTS tenant_id;
